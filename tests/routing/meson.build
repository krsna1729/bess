# SPDX-License-Identifier: BSD-3-Clause

# The Go route controller and Linux route bridge (docs/routing.md) against this
# build's bessd, with packets: each script makes its own user and network
# namespace (common.sh). `frr` and `host_frr` run only where
# frr-tree.sh fetched FRR.
foreach name, extra_env : {
  # Its largest Router's tables are mostly untouched. Under the MALLOC_PERTURB_
  # meson sets, glibc 2.39 (Ubuntu 24.04) writes them all: 924 MiB, not 363.
  'sdk': {'MALLOC_PERTURB_': '0'},
  'bridge': {},
  'veth': {},
  'frr': {},
  'host': {},
  'host_frr': {},
  'steer': {},
}
  test(
    'live_routing_' + name,
    files(name + '.sh'),
    depends: [bessd, bessctl_link],
    env: live_env + {'BESS_TEST_MEM_MB': test_memory_mb.get('live_routing_' + name, 0).to_string()} + extra_env,
    suite: 'live',
    is_parallel: false,
    timeout: 600,
  )
endforeach
