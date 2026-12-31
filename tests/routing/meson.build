# SPDX-License-Identifier: BSD-3-Clause

# The Go route controller and Linux route bridge (docs/routing.md) against this
# build's bessd, with packets: each script makes its own user and network
# namespace (common.sh). `frr` runs only where frr-tree.sh fetched FRR.
foreach name : ['sdk', 'bridge', 'veth', 'frr']
  test(
    'live_routing_' + name,
    files(name + '.sh'),
    depends: [bessd, bessctl_link],
    env: live_env + {'BESS_TEST_MEM_MB': test_memory_mb.get('live_routing_' + name, 0).to_string()},
    suite: 'live',
    is_parallel: false,
    timeout: 600,
  )
endforeach
