# The live performance clients, on the C++ SDK alone (no meson tests: they
# need a bessd on isolated CPUs; daemon_stop_test below needs none).
# live_perf (D-138): classified live performance tests; starts its own bessd
# per round (sudo -n).
live_perf = executable(
  'live_perf',
  'live_perf.cc',
  implicit_include_directories: false,
  include_directories: include_directories('.'),
  dependencies: [bess_sdk_dep],
)
# live_transaction_bench (D-139): packet rate while transactions change rules,
# against a running bessd.
live_transaction_bench = executable(
  'live_transaction_bench',
  'live_transaction_bench.cc',
  implicit_include_directories: false,
  include_directories: include_directories('.'),
  dependencies: [bess_sdk_dep],
)
# Matched client-only and idle control-plane workloads (sdk_comparison.py).
sdk_comparison = executable(
  'sdk_comparison',
  'sdk_comparison.cc',
  implicit_include_directories: false,
  include_directories: include_directories('.'),
  dependencies: [bess_sdk_dep],
)
# How live_perf stops a round's bessd (daemon_stop.h), against a stand-in
# daemon.
perf_daemon_stop_test = executable(
  'perf_daemon_stop_test',
  'daemon_stop_test.cc',
  implicit_include_directories: false,
  include_directories: include_directories('.'),
  dependencies: [gtest_dep, dependency('gtest_main', method: 'pkg-config')],
)
test('perf_daemon_stop_test', perf_daemon_stop_test,
     env: {'BESS_TEST_MEM_MB': test_memory_mb.get('perf_daemon_stop_test', 0).to_string()})
