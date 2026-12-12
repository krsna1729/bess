// SPDX-License-Identifier: BSD-3-Clause

#include "bpf_program.h"

#include <pcap.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include "dpdk.h"

namespace bess {
namespace utils {

namespace {

// What a matching classic program returns; any non-zero value is a match.
constexpr int kSnapLen = 0xffff;

}  // namespace

std::unique_ptr<BpfProgram> BpfProgram::Compile(const std::string &expression,
                                                std::string *error) {
  // rte_bpf_convert() allocates from DPDK's heap.
  if (!bess::IsDpdkInitialized()) {
    bess::InitDpdk();
  }

  pcap_t *pcap = pcap_open_dead(DLT_EN10MB, kSnapLen);
  if (pcap == nullptr) {
    *error = "failed to create a BPF compile context";
    return nullptr;
  }
  struct bpf_program classic;
  const int compiled = pcap_compile(pcap, &classic, expression.c_str(),
                                    /*optimize=*/1, PCAP_NETMASK_UNKNOWN);
  if (compiled == -1) {
    *error = std::string("BPF compilation error: ") + pcap_geterr(pcap);
    pcap_close(pcap);
    return nullptr;
  }
  pcap_close(pcap);

  struct rte_bpf_prm *prm = rte_bpf_convert(&classic);
  pcap_freecode(&classic);
  if (prm == nullptr) {
    *error = std::string("BPF conversion error: ") + rte_strerror(rte_errno);
    return nullptr;
  }
  struct rte_bpf *bpf = rte_bpf_load(prm);
  rte_free(prm);
  if (bpf == nullptr) {
    *error = std::string("BPF load error: ") + rte_strerror(rte_errno);
    return nullptr;
  }
  return std::unique_ptr<BpfProgram>(new BpfProgram(bpf));
}

BpfProgram::BpfProgram(struct rte_bpf *bpf) : bpf_(bpf), jit_(nullptr) {
  struct rte_bpf_jit jit = {};
  if (rte_bpf_get_jit(bpf_, &jit) == 0) {
    jit_ = jit.func;
  }
}

BpfProgram::~BpfProgram() { rte_bpf_destroy(bpf_); }

}  // namespace utils
}  // namespace bess
