// SPDX-License-Identifier: BSD-3-Clause

// bessd's control listener security (D-214): which gRPC URLs count as local,
// when a listener is refused, and an in-process ApiServer that serves only
// clients holding a certificate its CA signed, over TLS 1.3 -- with the
// hybrid post-quantum key exchange when the TLS library has it.

#include "control/control_security.h"

#include <grpcpp/grpcpp.h>
#include <grpcpp/version_info.h>
#include <gtest/gtest.h>
#include <stdlib.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <utility>

#include "api_server.h"
#include "packet_pool.h"
#include "pb/control_v2.grpc.pb.h"
#include "port.h"

namespace {

namespace v2 = bess::pb::v2;
using bess::control::ControlTls;
using bess::control::IsLocalGrpcUrl;
using bess::control::RefuseGrpcListener;
using bess::control::RefuseHttpListener;

// A non-empty file in the test's scratch directory.
std::string Scratch(const std::string &name) {
  const std::string path =
      testing::TempDir() + "/bess-control-security-" + name;
  std::ofstream(path) << "x\n";
  return path;
}

TEST(ControlSecurity, OnlyUnixSocketsAndLoopbackAreLocal) {
  for (const char *url :
       {"unix:/run/bess.sock", "unix:///run/bess.sock", "unix-abstract:bess",
        "localhost:10514", "LOCALHOST:10514", "127.0.0.1:10514", "127.9.9.9:1",
        "[::1]:10514", "ipv4:127.0.0.1:1,127.0.0.2:1", "ipv6:[::1]:1",
        "dns:///localhost:10514", "dns:localhost:1", "[::ffff:127.0.0.1]:1"}) {
    EXPECT_TRUE(IsLocalGrpcUrl(url)) << url;
  }
  for (const char *url :
       {"0.0.0.0:10514", "[::]:10514", ":10514", "10.0.0.1:10514",
        "bess.example:10514", "dns:///bess.example:1",
        "ipv4:127.0.0.1:1,10.0.0.1:1", "localhost.example:1", "vsock:3:10514",
        ""}) {
    EXPECT_FALSE(IsLocalGrpcUrl(url)) << url;
  }
}

TEST(ControlSecurity, RemoteListenerNeedsMutualTlsOrConsent) {
  const ControlTls none;
  const ControlTls server_only{Scratch("c.pem"), Scratch("k.pem"), ""};
  const ControlTls mutual{server_only.cert, server_only.key, Scratch("ca.pem")};
  EXPECT_EQ("", RefuseGrpcListener("127.0.0.1:10514", none, false));
  EXPECT_EQ("", RefuseGrpcListener("0.0.0.0:10514", mutual, false));
  EXPECT_EQ("", RefuseGrpcListener("0.0.0.0:10514", none, true));
  EXPECT_NE("", RefuseGrpcListener("0.0.0.0:10514", none, false));
  // Encryption alone lets anyone who connects control bessd.
  EXPECT_NE("", RefuseGrpcListener("10.0.0.1:10514", server_only, false));

  // HTTP has no TLS: only a loopback literal, or consent.
  for (const char *addr : {"127.0.0.1:8080", "localhost:8080", "[::1]:8080"}) {
    EXPECT_EQ("", RefuseHttpListener(addr, false)) << addr;
  }
  for (const char *addr : {"0.0.0.0:8080", "[::]:8080", "bess.example:8080"}) {
    EXPECT_NE("", RefuseHttpListener(addr, false)) << addr;
  }
  EXPECT_EQ("", RefuseHttpListener("0.0.0.0:8080", true));
}

TEST(ControlSecurity, InconsistentOrMissingFilesAreRefused) {
  const std::string present = Scratch("present.pem");
  for (const ControlTls &tls :
       {ControlTls{"", "", present}, ControlTls{present, "", ""},
        ControlTls{"", present, ""},
        ControlTls{"/nonexistent/c.pem", "/nonexistent/k.pem", ""},
        ControlTls{present, present, "/nonexistent/ca.pem"}}) {
    EXPECT_NE("", RefuseGrpcListener("unix:/run/bess.sock", tls, true))
        << tls.cert << " " << tls.key << " " << tls.client_ca;
  }
}

// -- an in-process listener over mutual TLS -----------------------------------

std::pair<int, std::string> Shell(const std::string &command) {
  std::string out;
  // A fixed openssl command over paths this test created.
  // NOLINTNEXTLINE(bugprone-command-processor)
  FILE *pipe = popen((command + " 2>&1").c_str(), "r");
  if (pipe == nullptr) {
    return {-1, out};
  }
  std::array<char, 4096> buf;
  while (size_t n = fread(buf.data(), 1, buf.size(), pipe)) {
    out.append(buf.data(), n);
  }
  return {pclose(pipe), out};
}

std::string Read(const std::filesystem::path &path) {
  std::ifstream file(path);
  std::stringstream s;
  s << file.rdbuf();
  return s.str();
}

struct Pki {
  std::filesystem::path dir;

  // A CA, a server certificate for "localhost" and a client certificate it
  // signed, and a client certificate another CA signed.
  bool Make() {
    char tmpl[] = "bess-tls-XXXXXX";
    const std::filesystem::path base =
        std::filesystem::path(testing::TempDir()) / tmpl;
    std::string path = base.string();
    if (mkdtemp(path.data()) == nullptr) {
      return false;
    }
    dir = path;
    const std::string req = "cd '" + dir.string() +
                            "' && openssl req -x509 -newkey ec -pkeyopt "
                            "ec_paramgen_curve:P-256 -nodes -days 1 ";
    for (const std::string &args :
         {std::string("-subj /CN=bess-test-ca -keyout ca.key -out ca.pem"),
          std::string(
              "-subj /CN=bess-test-other -keyout other.key -out other.pem"),
          std::string(
              "-subj /CN=localhost -addext subjectAltName=DNS:localhost "
              "-CA ca.pem -CAkey ca.key -keyout server.key -out server.pem"),
          std::string("-subj /CN=bess-test-client -CA ca.pem -CAkey ca.key "
                      "-keyout client.key -out client.pem")}) {
      if (const auto [rc, out] = Shell(req + args); rc != 0) {
        ADD_FAILURE() << "openssl req " << args << ":\n" << out;
        return false;
      }
    }
    return true;
  }

  std::string File(const char *name) const { return (dir / name).string(); }

  ~Pki() {
    if (!dir.empty()) {
      std::filesystem::remove_all(dir);
    }
  }
};

// Over a unix socket gRPC names the server by the socket path; the server's
// certificate is for "localhost", as a TCP client of loopback would name it.
std::shared_ptr<grpc::Channel> Channel(
    const std::string &target,
    const std::shared_ptr<grpc::ChannelCredentials> &credentials) {
  grpc::ChannelArguments args;
  args.SetSslTargetNameOverride("localhost");
  return grpc::CreateCustomChannel(target, credentials, args);
}

grpc::Status Capabilities(const std::shared_ptr<grpc::Channel> &channel,
                          uint64_t *epoch) {
  grpc::ClientContext context;
  context.set_deadline(std::chrono::system_clock::now() +
                       std::chrono::milliseconds(2000));
  v2::GetCapabilitiesResponse response;
  const grpc::Status status =
      v2::Control::NewStub(channel)->GetCapabilities(&context, {}, &response);
  *epoch = response.daemon_epoch();
  return status;
}

struct JoinsOnExit {
  std::thread &thread;
  ~JoinsOnExit() {
    if (thread.joinable()) {
      thread.join();
    }
  }
};

TEST(ControlSecurity, ServesOnlyClientsTheCaSigned) {
  Pki pki;
  ASSERT_TRUE(pki.Make());
  const ControlTls tls{pki.File("server.pem"), pki.File("server.key"),
                       pki.File("ca.pem")};
  ASSERT_EQ("", RefuseGrpcListener("unix:/run/bess.sock", tls, false));
  auto credentials = bess::control::ServerCredentials(tls);
  ASSERT_NE(nullptr, credentials);

  bess::PacketPool::CreateDefaultPools(32767);
  PortBuilder::InitDrivers();
  const std::string sock = pki.File("control.sock");
  const std::string target = "unix:" + sock;
  ApiServer server;
  server.Listen(target, credentials);
  std::thread run([&server] { server.Run(); });
  JoinsOnExit joiner{run};

  const auto client = [&](const char *cert, const char *key) {
    grpc::SslCredentialsOptions options;
    options.pem_root_certs = Read(pki.File("ca.pem"));
    if (cert != nullptr) {
      options.pem_cert_chain = Read(pki.File(cert));
      options.pem_private_key = Read(pki.File(key));
    }
    return Channel(target, grpc::SslCredentials(options));
  };
  const auto trusted = client("client.pem", "client.key");
  uint64_t epoch = 0;
  grpc::Status status;
  for (int i = 0; i < 100; i++) {
    status = Capabilities(trusted, &epoch);
    if (status.ok()) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  if (!status.ok()) {
    run.detach();  // nothing can reach Admin.Shutdown; the process ends with
                   // the test
    FAIL() << status.error_message();
  }

  uint64_t ignored = 0;
  EXPECT_FALSE(Capabilities(client(nullptr, nullptr), &ignored).ok())
      << "no client certificate";
  EXPECT_FALSE(Capabilities(client("other.pem", "other.key"), &ignored).ok())
      << "a client certificate another CA signed";
  EXPECT_FALSE(Capabilities(Channel(target, grpc::InsecureChannelCredentials()),
                            &ignored)
                   .ok())
      << "plaintext";

  // Exercise TLS 1.3 on every build. gRPC before 1.81 pins a classical
  // group even when the OpenSSL client can offer the hybrid group.
  const std::string s_client =
      "openssl s_client -unix '" + sock + "' -alpn h2 -brief -CAfile '" +
      pki.File("ca.pem") + "' -cert '" + pki.File("client.pem") + "' -key '" +
      pki.File("client.key") + "' </dev/null";
  {
    // The positive control: without it, a broken s_client invocation would
    // pass the TLS 1.2 check below.
    const auto [rc, out] = Shell(s_client + " -tls1_3");
    EXPECT_NE(std::string::npos, out.find("CONNECTION ESTABLISHED")) << out;
  }
  {
    // gRPC before 1.61 cannot set a minimum version: bessd warns that TLS 1.2
    // is accepted, and this checks that warning is true.
    const auto [rc, out] = Shell(s_client + " -tls1_2");
    EXPECT_EQ(bess::control::RefusesTls12(),
              out.find("CONNECTION ESTABLISHED") == std::string::npos)
        << "RefusesTls12() " << bess::control::RefusesTls12() << ":\n"
        << out;
  }
  if (Shell("openssl list -kem-algorithms | grep -q ML-KEM-768").first == 0) {
    constexpr bool grpc_uses_openssl_groups =
        GRPC_CPP_VERSION_MAJOR > 1 ||
        (GRPC_CPP_VERSION_MAJOR == 1 && GRPC_CPP_VERSION_MINOR >= 81);
    const auto [rc, out] = Shell(
        s_client + (grpc_uses_openssl_groups
                        ? " -tls1_3 -groups X25519MLKEM768"
                        : " -tls1_3 -groups X25519MLKEM768:P-256"));
    EXPECT_NE(std::string::npos, out.find("CONNECTION ESTABLISHED")) << out;
    if (grpc_uses_openssl_groups) {
      EXPECT_NE(std::string::npos,
                out.find("Negotiated TLS1.3 group: X25519MLKEM768"))
          << out;
    }
  } else {
    std::printf(
        "SKIPPED: this OpenSSL has no ML-KEM; the hybrid group is not "
        "checked\n");
  }

  grpc::ClientContext context;
  context.set_deadline(std::chrono::system_clock::now() +
                       std::chrono::milliseconds(2000));
  v2::ShutdownRequest request;
  request.set_daemon_epoch(epoch);
  v2::ShutdownResponse response;
  status = v2::Admin::NewStub(trusted)->Shutdown(&context, request, &response);
  EXPECT_TRUE(status.ok()) << status.error_message();
}

}  // namespace
