// SPDX-License-Identifier: BSD-3-Clause

#include "control/control_security.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <fstream>

#include <grpcpp/security/server_credentials.h>
#include <grpcpp/security/tls_certificate_provider.h>
#include <grpcpp/security/tls_credentials_options.h>
#include <grpcpp/version_info.h>

namespace bess::control {
namespace {

// How often the listener reads its PEM files again, so a renewed certificate
// or CA takes effect without a restart. A handshake uses the last good read.
constexpr unsigned int kCertificateRefreshSeconds = 60;

// TlsCredentialsOptions::set_min_tls_version appeared in gRPC 1.61.
#if GRPC_CPP_VERSION_MAJOR > 1 || \
    (GRPC_CPP_VERSION_MAJOR == 1 && GRPC_CPP_VERSION_MINOR >= 61)
#define BESS_GRPC_HAS_MIN_TLS_VERSION 1
constexpr bool kCanSetMinTlsVersion = true;
#else
constexpr bool kCanSetMinTlsVersion = false;
#endif

bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); i++) {
    if ((static_cast<unsigned char>(a[i]) | 0x20U) !=
        (static_cast<unsigned char>(b[i]) | 0x20U)) {
      return false;
    }
  }
  return true;
}

bool IsLoopbackHost(std::string_view host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  if (EqualsIgnoreCase(host, "localhost")) {
    return true;
  }
  const std::string literal(host);
  in_addr v4;
  if (inet_pton(AF_INET, literal.c_str(), &v4) == 1) {
    return (ntohl(v4.s_addr) >> 24U) == 127U;
  }
  in6_addr v6;
  if (inet_pton(AF_INET6, literal.c_str(), &v6) == 1) {
    return IN6_IS_ADDR_LOOPBACK(&v6) ||
           (IN6_IS_ADDR_V4MAPPED(&v6) && v6.s6_addr[12] == 127);
  }
  return false;
}

// "host:port", "[v6]:port" or a bare host: the host part.
std::string_view HostOf(std::string_view address) {
  if (address.starts_with('[')) {
    const size_t close = address.find(']');
    return close == std::string_view::npos ? address
                                           : address.substr(0, close + 1);
  }
  const size_t colon = address.rfind(':');
  return colon == std::string_view::npos ? address : address.substr(0, colon);
}

bool Readable(const std::string &path) {
  std::ifstream file(path);
  return file && file.peek() != std::ifstream::traits_type::eof();
}

}  // namespace

bool IsLocalGrpcUrl(std::string_view url) {
  if (url.starts_with("unix:") || url.starts_with("unix-abstract:")) {
    return true;
  }
  for (std::string_view scheme : {"ipv4:", "ipv6:"}) {
    if (url.starts_with(scheme)) {
      url.remove_prefix(scheme.size());
    }
  }
  if (url.starts_with("dns:")) {
    url.remove_prefix(4);
    if (url.starts_with("//")) {  // dns://[authority]/host:port
      const size_t slash = url.find('/', 2);
      url = slash == std::string_view::npos ? std::string_view()
                                            : url.substr(slash + 1);
    }
  }
  if (url.empty()) {
    return false;
  }
  // gRPC's ipv4:/ipv6: schemes take a comma-separated list: each must be local.
  while (!url.empty()) {
    const size_t comma = url.find(',');
    if (!IsLoopbackHost(HostOf(url.substr(0, comma)))) {
      return false;
    }
    url = comma == std::string_view::npos ? std::string_view()
                                          : url.substr(comma + 1);
  }
  return true;
}

std::shared_ptr<grpc::ServerCredentials> ServerCredentials(
    const ControlTls &tls) {
  if (tls.cert.empty()) {
    return nullptr;
  }
  using grpc::experimental::FileWatcherCertificateProvider;
  auto provider =
      tls.mutual()
          ? std::make_shared<FileWatcherCertificateProvider>(
                tls.key, tls.cert, tls.client_ca, kCertificateRefreshSeconds)
          : std::make_shared<FileWatcherCertificateProvider>(
                tls.key, tls.cert, kCertificateRefreshSeconds);
  grpc::experimental::TlsServerCredentialsOptions options(provider);
  options.watch_identity_key_cert_pairs();
#ifdef BESS_GRPC_HAS_MIN_TLS_VERSION
  options.set_min_tls_version(grpc_tls_version::TLS1_3);
#endif
  if (tls.mutual()) {
    options.watch_root_certs();
    options.set_cert_request_type(
        GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
  } else {
    options.set_cert_request_type(GRPC_SSL_DONT_REQUEST_CLIENT_CERTIFICATE);
  }
  return grpc::experimental::TlsServerCredentials(options);
}

bool RefusesTls12() {
  return kCanSetMinTlsVersion;
}

std::string RefuseGrpcListener(std::string_view grpc_url, const ControlTls &tls,
                               bool allow_insecure_remote) {
  if (tls.cert.empty() != tls.key.empty()) {
    return "--grpc_tls_cert and --grpc_tls_key go together";
  }
  if (tls.mutual() && tls.cert.empty()) {
    return "--grpc_tls_client_ca needs --grpc_tls_cert and --grpc_tls_key";
  }
  for (const auto &[flag, path] :
       {std::pair{"--grpc_tls_cert", &tls.cert},
        std::pair{"--grpc_tls_key", &tls.key},
        std::pair{"--grpc_tls_client_ca", &tls.client_ca}}) {
    if (!path->empty() && !Readable(*path)) {
      return std::string(flag) + " '" + *path + "': unreadable or empty";
    }
  }
  if (IsLocalGrpcUrl(grpc_url) || tls.mutual() || allow_insecure_remote) {
    return {};
  }
  return "gRPC on '" + std::string(grpc_url) +
         "' reaches beyond this machine without mutual TLS, so whoever reaches "
         "it controls this bessd: set --grpc_tls_cert, --grpc_tls_key and "
         "--grpc_tls_client_ca, listen on a unix socket or loopback, or pass "
         "--allow_insecure_remote_control";
}

std::string RefuseHttpListener(std::string_view http_addr,
                               bool allow_insecure_remote) {
  const size_t colon = http_addr.rfind(':');
  if (colon == std::string_view::npos || colon == 0 ||
      colon + 1 == http_addr.size()) {
    return {};  // not HOST:PORT: the bind names the expected form
  }
  if (allow_insecure_remote || IsLoopbackHost(HostOf(http_addr))) {
    return {};
  }
  return "--http_addr '" + std::string(http_addr) +
         "' reaches beyond this machine, and HTTP has no authentication or "
         "TLS: bind loopback, or pass --allow_insecure_remote_control";
}

}  // namespace bess::control
