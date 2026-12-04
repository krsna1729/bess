// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_CONTROL_CONTROL_SECURITY_H_
#define BESS_CONTROL_CONTROL_SECURITY_H_

#include <memory>
#include <string>
#include <string_view>

namespace grpc {
class ServerCredentials;
}  // namespace grpc

namespace bess::control {

// True when only this machine reaches the gRPC listen URL: a unix socket, or
// a loopback literal ("localhost", 127.0.0.0/8, ::1), with or without gRPC's
// "ipv4:", "ipv6:" or "dns:" scheme. Anything else -- "0.0.0.0", "[::]", a
// routable address or a DNS name -- reaches the network (D-214).
bool IsLocalGrpcUrl(std::string_view url);

// The PEM files of bessd's gRPC listener (--grpc_tls_*). Empty cert and key:
// plaintext. A client CA makes the TLS mutual.
struct ControlTls {
  std::string cert;
  std::string key;
  std::string client_ca;

  bool mutual() const { return !client_ca.empty(); }
};

// Empty when bessd may serve gRPC on `grpc_url` with `tls`; otherwise why not:
// inconsistent, missing or empty files, or, off loopback, no mutual TLS while
// the operator did not accept anyone who reaches the port
// (`allow_insecure_remote`). Creates no gRPC object, so it can run before
// bessd forks.
std::string RefuseGrpcListener(std::string_view grpc_url, const ControlTls &tls,
                               bool allow_insecure_remote);

// Empty when bessd may serve HTTP on `http_addr` (HOST:PORT); otherwise why
// not: HTTP has no authentication or TLS, so a host other than a loopback
// literal needs `allow_insecure_remote`. Checked before -k stops a running
// bessd; the bind checks the bound address again.
std::string RefuseHttpListener(std::string_view http_addr,
                               bool allow_insecure_remote);

// The TLS listener's credentials, null for plaintext. TLS 1.3 only when
// `RefusesTls12()`, reading the files again every 60 s, and requiring and
// verifying a client certificate when `tls.mutual()`. Starts gRPC's threads,
// so build it after bessd forks; `RefuseGrpcListener` must have accepted
// `tls`.
std::shared_ptr<grpc::ServerCredentials> ServerCredentials(
    const ControlTls &tls);

// Whether the gRPC bessd was built against can set a minimum TLS version
// (1.61 and later). Older ones (Ubuntu 24.04 ships 1.51) also accept TLS 1.2.
bool RefusesTls12();

}  // namespace bess::control

#endif  // BESS_CONTROL_CONTROL_SECURITY_H_
