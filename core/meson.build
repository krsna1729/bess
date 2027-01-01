core_include = include_directories('.')

rcu_sources = files(
  'rcu/rcu_domain.cc',
)

dataplane_core_sources = files(
  'dataplane/batch_tuning.cc',
  'dataplane/handoff.cc',
  'dataplane/packet_store.cc',
  'dataplane/transaction_engine.cc',
)

classifier_sources = files(
  'classifier/concurrent_exact.cc',
  'classifier/concurrent_masked.cc',
  'classifier/firewall_table.cc',
  'classifier/extract_plan.cc',
  'classifier/record_arena.cc',
  'classifier/result_plan.cc',
  'classifier/runtime_schema.cc',
  'classifier/table_schema.cc',
)

flow_sources = files(
  'flow/owner.cc',
  'flow/shared_exact_index.cc',
)

meter_sources = files(
  'meter/meter.cc',
  'meter/meter_resource.cc',
  'meter/meter_set.cc',
)

stats_sources = files(
  'stats/counter_set.cc',
  'stats/event_hub.cc',
  'stats/keyed_counters.cc',
  'stats/metric_registry.cc',
)

route_sources = files(
  'route/route_table.cc',
  'route/router.cc',
  'route/connected_routes.cc',
)
packet_sources = files(
  'packet.cc',
  'packet_reshape.cc',
  'packet_checksum.cc',
  'packet_tx_checksum.cc',
)

# The EAL layer: DPDK bring-up, memory, process options, thread placement.
# It sits below everything that touches rte_* memory (the classifier, meter,
# route and dataplane libraries bring the EAL up lazily through it) and must
# not reach up into Module, Worker or the registries (tools/check_includes.py
# enforces the includes, tools/check_link_graph.py the archive edges).
eal_sources = files(
  'runtime/thread_placement.cc',
  'runtime/malloc_policy.cc',
  'runtime/numa_placement.cc',
  'runtime/dpdk.cc',
  'runtime/opts.cc',
  'runtime/simd_width.cc',
  'runtime/path.cc',
  'runtime/startup.cc',
  'utils/dpdk_memory.cc',
  'framework/memory_scope.cc',
  'utils/bpf_program.cc',
)

control_sources = files(
  'control/admin_v2.cc',
  'control/api_v2.cc',
  'control/control_error.cc',
  'control/control_security.cc',
  'control/control_plane.cc',
  'control/http_server.cc',
  'control/link_follow.cc',
  'control/maintenance_loop.cc',
  'control/metrics_exposition.cc',
  'control/pressure_monitor.cc',
  'control/dataplane_transactions.cc',
  'control/pipeline_diff.cc',
  'control/pipeline_plan.cc',
  'control/pipeline_resources.cc',
  'control/pipeline_snapshot.cc',
  'control/pipeline_spec.cc',
  'control/pipeline_validator.cc',
  'control/transaction.cc',
)

framework_sources = files(
  'gate.cc',
  'message.cc',
  'metadata.cc',
  'module.cc',
  'module_graph.cc',
  'framework/module_init_context.cc',
  'framework/resource_bindings.cc',
  'framework/plugin_check.cc',
  'framework/plugin_loader.cc',
  'port.cc',
  'shared_obj.cc',
  'stats/worker_histogram.cc',
)

# Workers, tasks, the scheduler and traffic classes, plus the registries they
# publish through. Below bess_framework: nothing here may need a Module symbol
# (a strong one; calls go through Module's virtual interface), which
# tools/check_link_graph.py enforces as the absence of an
# execution -> framework edge.
execution_sources = files(
  'event.cc',
  'framework/instance_registry.cc',
  'framework/module_requests.cc',
  'framework/module_tick.cc',
  'packet_pool.cc',
  'resume_hook.cc',
  'runtime/runtime_state.cc',
  'runtime/worker_manager.cc',
  'task.cc',
  'traffic_class.cc',
  'worker.cc',
)

host_sources = files(
  'api_server.cc',
  'cli_mode.cc',
  'bessd.cc',
  'debug.cc',
)

driver_sources = files(
  'drivers/pmd.cc',
  'drivers/pcap.cc',
  'drivers/unix_socket.cc',
)

module_sources = files(
  'modules/acl.cc',
  'modules/firewall.cc',
  'modules/firewall_rules.cc',
  'modules/arp_responder.cc',
  'modules/bpf.cc',
  'modules/bridge.cc',
  'modules/buffer.cc',
  'modules/bypass.cc',
  'modules/conntrack.cc',
  'modules/drr.cc',
  'modules/dump.cc',
  'modules/ether_encap.cc',
  'modules/exact_match.cc',
  'modules/flowgen.cc',
  'modules/generic_decap.cc',
  'modules/generic_encap.cc',
  'modules/hash_lb.cc',
  'modules/host_punt.cc',
  'modules/ip_checksum.cc',
  'modules/ip_encap.cc',
  'modules/ipswap.cc',
  'modules/l2_forward.cc',
  'modules/l4_checksum.cc',
  'modules/macswap.cc',
  'modules/measure.cc',
  'modules/merge.cc',
  'modules/meter.cc',
  'modules/mpls_pop.cc',
  'modules/mttest.cc',
  'modules/nat.cc',
  'modules/noop.cc',
  'modules/packet_store.cc',
  'modules/port_inc.cc',
  'modules/port_out.cc',
  'modules/queue.cc',
  'modules/queue_inc.cc',
  'modules/queue_out.cc',
  'modules/random_split.cc',
  'modules/random_update.cc',
  'modules/replicate.cc',
  'modules/rewrite.cc',
  'modules/round_robin.cc',
  'modules/router.cc',
  'modules/set_metadata.cc',
  'modules/sink.cc',
  'modules/source.cc',
  'modules/split.cc',
  'modules/static_nat.cc',
  'modules/symmetric_inputs.cc',
  'modules/timestamp.cc',
  'modules/update.cc',
  'modules/update_ttl.cc',
  'modules/url_filter.cc',
  'modules/vlan_pop.cc',
  'modules/vlan_push.cc',
  'modules/vlan_split.cc',
  'modules/vif.cc',
  'modules/vxlan_decap.cc',
  'modules/vxlan_encap.cc',
  'modules/wildcard_match.cc',
  'modules/worker_split.cc',
)

utility_sources = files(
  'utils/bpf.cc',
  'utils/copy.cc',
  'utils/endian.cc',
  'utils/ether.cc',
  'utils/fifo_opener.cc',
  'utils/format.cc',
  'utils/http_parser.cc',
  'utils/ip.cc',
  'utils/netdev.cc',
  'utils/pcap_handle.cc',
  'utils/stacktrace.cc',
  'utils/syscallthread.cc',
  'utils/time.cc',
)

gate_hook_sources = files(
  'gate_hooks/pcapng.cc',
  'gate_hooks/tcpdump.cc',
  'gate_hooks/track.cc',
)

resume_hook_sources = files(
  'resume_hooks/metadata.cc',
  'resume_hooks/task_graph.cc',
)

# Static libraries take DPDK's compile flags only. dpdk_dep carries raw
# link_args, which Meson does not deduplicate: each static library that
# listed it passed all of DPDK's -l flags on to the final link again (13
# copies in one --start-group), and GNU ld 2.42 then ran for hours on some
# links (core/runtime_startup_test in the Clang CI lanes). Every executable
# and plugin links the full dpdk_dep once, through runtime_deps or directly;
# a plugin of a static-DPDK bessd links none (plugin_deps).
dpdk_compile_dep = dpdk_dep.partial_dependency(compile_args: true, includes: true)
# Decision D-217: what an in-tree plugin links. A library bessd links
# statically, bessd exports (-rdynamic) and a plugin takes only its compile
# flags: a second copy in the plugin runs its registrations again (DPDK's
# constructors panic at dlopen; a second protobuf runtime aborts).
plugin_deps = [dpdk_is_static ? dpdk_compile_dep : dpdk_dep]
plugin_deps += glog_is_static ? glog_dep.partial_dependency(compile_args: true, includes: true) : glog_dep
foreach dep : [protobuf_dep, grpcpp_dep]
  plugin_deps += is_static_deps ? dep.partial_dependency(compile_args: true, includes: true) : dep
endforeach
low_level_compile_deps = [dpdk_compile_dep, glog_dep]
runtime_compile_deps = low_level_compile_deps + [
  gflags_dep, protobuf_dep, bess_proto_headers_dep,
]
framework_compile_deps = runtime_compile_deps + [pcap_dep]
control_compile_deps = low_level_compile_deps + [
  gflags_dep, protobuf_dep, grpcpp_dep, bess_proto_headers_dep,
] + grpc_reflection_deps
host_compile_deps = low_level_compile_deps + [
  gflags_dep, protobuf_dep, grpcpp_dep, libunwind_dep, zlib_dep, pcap_dep,
  numa_dep, bess_proto_headers_dep,
]
driver_compile_deps = low_level_compile_deps + [
  protobuf_dep, pcap_dep, bess_proto_headers_dep,
]
module_compile_deps = low_level_compile_deps + [
  protobuf_dep, pcap_dep, bess_proto_headers_dep,
]
hook_compile_deps = module_compile_deps
resume_hook_compile_deps = low_level_compile_deps + [
  protobuf_dep, bess_proto_headers_dep,
]
utility_compile_deps = low_level_compile_deps + [pcap_dep]

# Decision D-095: route, the shared flow index and the classifier backend it
# uses, their dataplane core and RCU domain, and the EAL and utility archives
# they link against are installed (experimental, no ABI promise) with
# bess-dev-static.pc, so a program or a plugin's unit test can use them without
# bessd. Plugins never link them: bessd provides those symbols.
bess_archive_dir = get_option('libdir') / 'bess'
bess_utils = static_library(
  'bess_utils',
  utility_sources,
  include_directories: core_include,
  dependencies: utility_compile_deps,
  install: true,
  install_dir: bess_archive_dir,
)
bess_eal = static_library(
  'bess_eal',
  eal_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: runtime_compile_deps + [pcap_dep],
  link_with: [bess_utils],
  install: true,
  install_dir: bess_archive_dir,
)
bess_rcu = static_library(
  'bess_rcu',
  rcu_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  install: true,
  install_dir: bess_archive_dir,
)
bess_dataplane_core = static_library(
  'bess_dataplane_core',
  dataplane_core_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_eal, bess_rcu],
  install: true,
  install_dir: bess_archive_dir,
)
bess_classifier = static_library(
  'bess_classifier',
  classifier_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_dataplane_core, bess_eal, bess_rcu],
  install: true,
  install_dir: bess_archive_dir,
)
bess_flow = static_library(
  'bess_flow',
  flow_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_classifier, bess_dataplane_core, bess_rcu],
  install: true,
  install_dir: bess_archive_dir,
)
bess_meter = static_library(
  'bess_meter',
  meter_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_dataplane_core, bess_eal],
)
bess_stats = static_library(
  'bess_stats',
  stats_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_dataplane_core, bess_eal],
  install: true,
  install_dir: bess_archive_dir,
)
bess_route = static_library(
  'bess_route',
  route_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_dataplane_core, bess_eal, bess_rcu],
  install: true,
  install_dir: bess_archive_dir,
)
# Archives first, most dependent first; then DPDK's shared libraries, glog and
# protobuf (from bess-dev, or here for what bessd links statically and bess-dev
# therefore leaves out, D-217), bess-dev's other flags, and what the EAL
# archive needs (process options).
pkg.generate(
  name: 'bess-dev-static',
  filebase: 'bess-dev-static',
  description: 'BESS route, flow index, classifier, keyed counters, dataplane and RCU archives for programs without bessd (experimental)',
  version: meson.project_version(),
  libraries: ['-L${libdir}/bess', '-lbess_route', '-lbess_flow', '-lbess_classifier',
              '-lbess_stats', '-lbess_dataplane_core', '-lbess_eal', '-lbess_rcu', '-lbess_utils']
             + (dpdk_is_static ? dpdk_shared_libs : []),
  requires: ['bess-dev', 'gflags'] + plugin_static_pcs,
  requires_private: ['libpcap'],
  # A plugin must not link these: it would carry a second EAL and RCU state
  # (framework/plugin.h refuses to compile with this define).
  extra_cflags: ['-DBESS_STATIC_ARCHIVES=1'],
)
bess_dataplane_libs = [
  bess_dataplane_core,
  bess_classifier,
  bess_meter,
  bess_stats,
  bess_route,
]

bess_packet = static_library(
  'bess_packet',
  packet_sources,
  include_directories: core_include,
  dependencies: low_level_compile_deps,
  link_with: [bess_utils],
)

# The assembly-shape probe (roadmap Appendix J; docs/assembly-shape.md). Every
# kernel, in arch/ or in an owner's *_kernels.h (D-190), is inline in a header,
# so no archive carries a symbol to
# disassemble: this target compiles the noinline wrappers with the real flags
# in every lane, which keeps the probe compiling and gives clang-tidy the file's
# flags. Nothing links it into bessd and nothing installs it.
bess_arch_asm_shape = static_library(
  'bess_arch_asm_shape',
  'arch/asm_shape.cc',
  include_directories: core_include,
  dependencies: low_level_compile_deps,
)
bess_execution = static_library(
  'bess_execution',
  execution_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: runtime_compile_deps,
  link_with: bess_dataplane_libs + [bess_eal, bess_packet, bess_rcu, bess_utils],
)
bess_framework = static_library(
  'bess_framework',
  framework_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: framework_compile_deps,
  link_with: bess_dataplane_libs + [bess_execution, bess_eal, bess_packet, bess_rcu, bess_utils],
)
bess_gate_hooks = static_library(
  'bess_gate_hooks',
  gate_hook_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: hook_compile_deps,
  link_with: [bess_framework, bess_execution, bess_eal],
)
bess_control = static_library(
  'bess_control',
  control_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: control_compile_deps,
  # ListMetrics reads Track's per-gate totals (D-116); the HTTP adapter
  # parses requests with utils/http_parser (D-125).
  link_with: [bess_framework, bess_execution, bess_eal, bess_gate_hooks, bess_dataplane_core, bess_rcu,
              bess_utils],
)
bess_host = static_library(
  'bess_host',
  host_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: host_compile_deps,
  link_with: [bess_control, bess_framework, bess_execution, bess_eal, bess_dataplane_core, bess_rcu],
)
bess_drivers = static_library(
  'bess_drivers',
  driver_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: driver_compile_deps,
  link_with: [bess_framework, bess_execution, bess_eal],
)
bess_modules = static_library(
  'bess_modules',
  module_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: module_compile_deps,
  link_with: bess_dataplane_libs + [bess_framework, bess_execution, bess_eal, bess_rcu, bess_utils],
)
bess_resume_hooks = static_library(
  'bess_resume_hooks',
  resume_hook_sources + [proto_ready_marker],
  include_directories: core_include,
  dependencies: resume_hook_compile_deps,
  link_with: [bess_framework, bess_execution, bess_eal],
)

runtime_whole = [
  bess_proto_lib,
  bess_rcu,
  bess_flow,
  bess_packet,
  bess_dataplane_core,
  bess_classifier,
  bess_meter,
  bess_stats,
  bess_route,
  bess_eal,
  bess_execution,
  bess_framework,
  bess_control,
  bess_host,
  bess_utils,
  bess_drivers,
  bess_modules,
  bess_gate_hooks,
  bess_resume_hooks,
]
component_runtime_whole = [
  bess_proto_lib,
  bess_rcu,
  bess_flow,
  bess_dataplane_core,
  bess_classifier,
  bess_meter,
  bess_stats,
  bess_route,
  bess_eal,
  bess_execution,
  bess_framework,
  bess_utils,
  bess_packet,
]

module_graph_runtime_whole = component_runtime_whole + [bess_gate_hooks]
module_runtime_whole = module_graph_runtime_whole + [bess_modules]
driver_runtime_whole = component_runtime_whole + [bess_drivers]
gate_runtime_whole = component_runtime_whole + [bess_gate_hooks]

runtime_deps = common_deps + [bess_proto_dep]
runtime_rpath = dpdk_libdir
bessd_link_args = []
if static_binary_opt != 'none'
  # -static-libgcc and a static libunwind both define the libgcc unwinder entry
  # points (_Unwind_Resume, ...). Naming libgcc_eh in the target's own link
  # arguments, which precede the dependency libraries, makes the compiler
  # runtime win so libunwind's duplicate definitions are never pulled (D-043).
  bessd_link_args += ['-l:libgcc_eh.a']
endif
bessd_link_args += static_exe_link_args  # -fno-lto (D-055), the static runtime
if static_binary_opt == 'standalone'
  # Distribution libunwind.a is not position independent; link a non-PIE
  # executable (D-043).
  bessd_link_args += ['-no-pie']
endif

bessd = executable(
  'bessd',
  ['main.cc', version_h],
  include_directories: core_include,
  link_whole: runtime_whole,
  dependencies: runtime_deps + [bessctl_embedded_dep],
  export_dynamic: (static_binary_opt != 'fully_static'),
  build_rpath: runtime_rpath,
  link_args: bessd_link_args,
  install: true,
)
# bessd as bessctl (D-120), through the build directory's symlink and as
# `bessd ctl`: the client runs before any daemon setup, so it needs no
# hugepages or root and prints nothing of DPDK's.
if get_option('build_tests')
  test(
    'bessctl_multicall',
    find_program('sh'),
    args: ['-c', '''
      set -u
      err=$(mktemp) || exit 1
      trap "rm -f $err" EXIT
      check() {
        out=$("$@" 2>"$err") || { echo "$* exited with $?"; exit 1; }
        case "$out" in "usage: bessctl "*) ;; *) echo "$*: no usage on stdout"; exit 1;; esac
        case "$out" in *EAL*) echo "$*: EAL output"; exit 1;; esac
        if [ -s "$err" ]; then echo "$* wrote to stderr:"; cat "$err"; exit 1; fi
      }
      check "$1" --help
      check "$2" ctl --help
      ''', 'sh', bessctl_link.full_path(), bessd.full_path()],
    depends: [bessd, bessctl_link],
    env: {'LD_LIBRARY_PATH': dpdk_libdir,
          'BESS_TEST_MEM_MB': test_memory_mb.get('bessctl_multicall', 0).to_string()},
    suite: 'bessctl',
  )
endif
core_public_headers = files(
  'commands.h',
  'event.h',
  'gate.h',
  'message.h',
  'metadata.h',
  'module.h',
  'packet.h',
  'packet_checksum.h',
  'packet_cursor.h',
  'packet_handle.h',
  'packet_edit_plan.h',
  'packet_mutation.h',
  'packet_parse.h',
  'packet_pool.h',
  'packet_reshape.h',
  'packet_tx_checksum.h',
  'pktbatch.h',
  'port.h',
  'snbuf_layout.h',
  'task.h',
  'worker.h',
)
install_headers(core_public_headers, subdir: 'bess/core')

# Decision D-041 (docs/decisions.md): install a named API set; never recurse
# into core implementation subdirectories.
core_public_subdir_headers = {
  'arch': files(
    'arch/cpu.h',
    'arch/checksum_kernels.h',
    'arch/crc32c.h',
    'arch/fp_env.h',
    'arch/signal_context.h',
    'arch/simd_dispatch.h',
    'arch/tag_match.h',
  ),
  'utils': files(
    'utils/arp.h',
    'utils/checksum.h',
    'utils/common.h',
    'utils/copy.h',
    # D-123: the table headers default their socket to utils::MemoryNode().
    'utils/dpdk_memory.h',
    'utils/dpdk_slab.h',
    'utils/rte_ring_alloc.h',
    'utils/endian.h',
    'utils/ether.h',
    'utils/extended_priority_queue.h',
    'utils/icmp.h',
    'utils/inline_function.h',
    'utils/ip.h',
    'utils/logging.h',
    'utils/random.h',
    'utils/tcp.h',
    'utils/time.h',
    'utils/udp.h',
  ),
  'framework': files(
    'framework/instance_registry.h',
    'framework/memory_scope.h',
    'framework/module_requests.h',
    'framework/module_tick.h',
    'framework/threshold_table.h',
    'framework/module_init_context.h',
    'framework/packet_store_codec.h',
    'framework/plugin.h',
    'framework/resource_bindings.h',
    'framework/resource_codec.h',
    'framework/singleton_resource.h',
    'framework/table_batch.h',
    'framework/table_fields.h',
  ),
  'dataplane': files(
    'dataplane/action_id.h',
    'dataplane/batch_stages.h',
    'dataplane/batch_tuning.h',
    'dataplane/continuation.h',
    'dataplane/cpu_id.h',
    'dataplane/expiry_wheel.h',
    'dataplane/generation_handle.h',
    'dataplane/handoff.h',
    'dataplane/interface_id.h',
    'dataplane/member_select.h',
    'dataplane/object_table.h',
    'dataplane/packet_store.h',
    'dataplane/rebuild_resource.h',
    'dataplane/resource.h',
    'dataplane/resource_registry.h',
    'dataplane/scope.h',
    'dataplane/slot_resource.h',
    'dataplane/slot_table.h',
    'dataplane/strong_id.h',
    'dataplane/table_policy.h',
    'dataplane/tick_rate.h',
    'dataplane/worker_id.h',
  ),
  'classifier': files(
    'classifier/byte_key.h',
    'classifier/classifier.h',
    'classifier/concurrent_exact.h',
    'classifier/concurrent_masked.h',
    'classifier/exact_rule_resource.h',
    'classifier/extract_plan.h',
    'classifier/firewall_table.h',
    'classifier/mask_batch.h',
    'classifier/masked_rule_resource.h',
    'classifier/plan_copy.h',
    'classifier/range_backend.h',
    'classifier/record_arena.h',
    'classifier/result_plan.h',
    'classifier/rule_result.h',
    'classifier/runtime_schema.h',
    'classifier/table_schema.h',
  ),
  'l2': files(
    'l2/fdb.h',
    'l2/mac_table.h',
    'l2/mac_table_kernels.h',
    'l2/packed_mac_table.h',
  ),
  'nat': files(
    'nat/nat.h',
  ),
  'tunnel': files(
    'tunnel/tunnel.h',
  ),
  'conntrack': files(
    'conntrack/conntrack.h',
  ),
  'offload': files(
    'offload/fake_flow_backend.h',
    'offload/flow_rule_owner.h',
    'offload/rte_flow_backend.h',
  ),
  'flow': files(
    'flow/decision_cache.h',
    'flow/flow_index.h',
    'flow/flow_key.h',
    'flow/flow_observer.h',
    'flow/flow_storage.h',
    'flow/flow_types.h',
    'flow/owner.h',
    'flow/worker_flow_table.h',
    'flow/shared_exact_index.h',
    'flow/shared_flow_table.h',
  ),
  'meter': files(
    'meter/meter.h',
    'meter/meter_resource.h',
    'meter/meter_resource_codec.h',
    'meter/meter_set.h',
  ),
  'route': files(
    'route/route_table.h',
    'route/next_hop_id.h',
    'route/route_domain.h',
    'route/router.h',
    'route/l3_packet.h',
    'route/neighbor_key.h',
    'route/neighbor_table.h',
    'route/neighbor_resolver.h',
    'route/forward.h',
    'route/punt.h',
    'route/connected_route.h',
    'route/connected_routes.h',
  ),
  'rcu': files(
    'rcu/rcu_domain.h',
    'rcu/rcu_ptr.h',
  ),
  'stats': files(
    'stats/counter_set.h',
    'stats/crossing_notifier.h',
    'stats/event_hub.h',
    'stats/event_throttle.h',
    # Public counter primitive used by module.h (D-193).
    'stats/keyed_counters.h',
    'stats/metric_registry.h',
    'stats/worker_histogram.h',
    'stats/worker_local.h',
    'stats/worker_slots.h',
  ),
}
foreach subdir, headers : core_public_subdir_headers
  install_headers(headers, subdir: 'bess/core/' + subdir)
endforeach

unit_test_sources = [
  'arch/arch_test.cc',
  'arch/kernels_test.cc',
  'arch/signal_context_test.cc',
  'arch/simd_dispatch_test.cc',
  'flow/decision_cache_test.cc',
  'flow/decision_cache_model_test.cc',
  'flow/expiry_consumer_test.cc',
  'offload/flow_rule_owner_test.cc',
  'l2/fdb_test.cc',
  'l2/fdb_model_test.cc',
  'l2/packed_mac_table_test.cc',
  'l2/mac_table_kernels_test.cc',
  'l2/mac_table_resource_test.cc',
  'conntrack/conntrack_test.cc',
  'conntrack/conntrack_model_test.cc',
  'conntrack/shared_conntrack_test.cc',
  'nat/nat_test.cc',
  'nat/nat_model_test.cc',
  'nat/shared_nat_test.cc',
  'nat/nat_usage_test.cc',
  'tunnel/tunnel_test.cc',
  'flow/flow_index_test.cc',
  'flow/reference_apps_test.cc',
  'flow/worker_flow_table_test.cc',
  'flow/shared_flow_table_test.cc',
  'classifier/classifier_test.cc',
  'classifier/classifier_api_test.cc',
  'classifier/backend_test.cc',
  'classifier/runtime_schema_test.cc',
  'classifier/extract_plan_test.cc',
  'classifier/result_plan_test.cc',
  'classifier/table_schema_test.cc',
  'classifier/typed_exact_test.cc',
  'classifier/masked_exact_test.cc',
  'classifier/range_backend_test.cc',
  'classifier/firewall_table_test.cc',
  'classifier/firewall_kernels_test.cc',
  'classifier/generation_test.cc',
  'classifier/packed_value_store_test.cc',
  'classifier/cuckoo_exact_test.cc',
  'classifier/rte_hash_exact_test.cc',
  'classifier/concurrent_exact_test.cc',
  'classifier/concurrent_masked_test.cc',
  'classifier/masked_rule_memory_test.cc',
  'classifier/record_arena_test.cc',
  'classifier/small_exact_test.cc',
  'classifier/direct_exact_test.cc',
  'dataplane/batch_stages_test.cc',
  'dataplane/continuation_test.cc',
  'dataplane/expiry_wheel_test.cc',
  'dataplane/member_select_test.cc',
  'dataplane/handoff_test.cc',
  'dataplane/handoff_threads_test.cc',
  'dataplane/tick_rate_test.cc',
  'dataplane/identity_test.cc',
  'dataplane/object_table_test.cc',
  'dataplane/object_table_rcu_test.cc',
  'dataplane/object_table_publication_test.cc',
  'dataplane/transaction_engine_test.cc',
  'dataplane/resource_registry_test.cc',
  'dataplane/rebuild_resource_test.cc',
  'dataplane/packet_store_test.cc',
  'dataplane/transaction_lifecycle_test.cc',
  'dataplane/scope_snapshot_test.cc',
  'dataplane/slot_table_test.cc',
  'meter/meter_test.cc',
  'meter/meter_resource_test.cc',
  'meter/meter_set_test.cc',
  'stats/stats_test.cc',
  'stats/event_hub_test.cc',
  'stats/metric_registry_test.cc',
  'route/route_test.cc',
  'route/router_transaction_test.cc',
  'route/lpm_resource_test.cc',
  'route/route_domain_test.cc',
  'route/l3_test.cc',
  'route/neighbor_resolver_test.cc',
  'route/forward_test.cc',
  'route/connected_routes_test.cc',
  'rcu/rcu_test.cc',
  'rcu/rcu_ptr_test.cc',
  'rcu/rcu_worker_test.cc',
  'rcu/rcu_scheduler_test.cc',
  'control/admin_v2_test.cc',
  'control/api_v2_test.cc',
  'control/api_server_test.cc',
  'control/control_security_test.cc',
  'control/dataplane_transactions_test.cc',
  'control/transaction_cost_test.cc',
  'control/thread_placement_test.cc',
  'runtime/startup_test.cc',
  'runtime/malloc_policy_test.cc',
  'runtime/numa_placement_test.cc',
  'runtime/simd_width_test.cc',
  'framework/instance_registry_test.cc',
  'framework/module_requests_test.cc',
  'framework/module_tick_test.cc',
  'framework/threshold_table_test.cc',
  'modules/shared_instance_test.cc',
  'control/apply_pipeline_test.cc',
  'control/control_plane_test.cc',
  'control/link_follow_test.cc',
  'control/maintenance_loop_test.cc',
  'control/metrics_exposition_test.cc',
  'control/pipeline_resources_test.cc',
  'control/pressure_monitor_test.cc',
  'control/resource_fill_test.cc',
  'control/scheduling_constraints_test.cc',
  'cli_mode_test.cc',
  'bessd_test.cc',
  'gate_test.cc',
  'metadata_test.cc',
  'module_test.cc',
  'modules/acl_test.cc',
  'modules/firewall_test.cc',
  'modules/firewall_key_kernels_test.cc',
  'modules/arp_responder_test.cc',
  'modules/bridge_test.cc',
  'modules/bpf_test.cc',
  'modules/conntrack_test.cc',
  'modules/drr_test.cc',
  'modules/exact_match_migration_test.cc',
  'modules/exact_match_test.cc',
  'modules/generic_encap_test.cc',
  'modules/hash_lb_test.cc',
  'modules/meter_test.cc',
  'modules/exact_match_transaction_test.cc',
  'modules/transaction_conformance_test.cc',
  'modules/queue_out_test.cc',
  'modules/session_pipeline_test.cc',
  'modules/wildcard_match_test.cc',
  'modules/wildcard_match_transaction_test.cc',
  'modules/l2_forward_test.cc',
  'modules/nat_test.cc',
  'modules/vif_test.cc',
  'modules/host_punt_test.cc',
  'modules/packet_store_test.cc',
  'modules/measure_test.cc',
  'modules/timestamp_test.cc',
  'modules/port_inc_test.cc',
  'modules/queue_inc_test.cc',
  'modules/source_test.cc',
  'modules/flowgen_test.cc',
  'modules/bypass_test.cc',
  'modules/buffer_test.cc',
  'modules/generic_decap_test.cc',
  'modules/update_ttl_test.cc',
  'modules/macswap_test.cc',
  'modules/macswap_kernels_test.cc',
  'modules/ipswap_test.cc',
  'modules/static_nat_test.cc',
  'modules/ip_checksum_test.cc',
  'modules/l4_checksum_test.cc',
  'modules/replicate_test.cc',
  'modules/ether_encap_test.cc',
  'modules/ip_encap_test.cc',
  'modules/set_metadata_test.cc',
  'modules/vxlan_decap_test.cc',
  'modules/vxlan_encap_test.cc',
  'modules/vlan_split_test.cc',
  'modules/random_split_test.cc',
  'modules/split_test.cc',
  'modules/url_filter_test.cc',
  'modules/random_update_test.cc',
  'modules/rewrite_test.cc',
  'modules/router_test.cc',
  'modules/update_test.cc',
  'modules/queue_test.cc',
  'modules/round_robin_test.cc',
  'modules/vlan_push_test.cc',
  'modules/vlan_pop_test.cc',
  'modules/vlan_kernels_test.cc',
  'modules/mpls_pop_test.cc',
  'modules/dump_test.cc',
  'modules/worker_split_test.cc',
  'packet_cursor_test.cc',
  'packet_test.cc',
  'packet_pool_test.cc',
  'packet_checksum_test.cc',
  'packet_tx_checksum_test.cc',
  'packet_mutation_test.cc',
  'packet_parse_test.cc',
  'packet_edit_plan_test.cc',
  'packet_reshape_test.cc',
  'port_test.cc',
  'shared_obj_test.cc',
  'registry_test.cc',
  'traffic_class_test.cc',
  'drivers/pcap_test.cc',
  'drivers/pmd_test.cc',
  'drivers/steer_test.cc',
  'drivers/unix_socket_test.cc',
  'utils/bits_test.cc',
  'utils/inline_function_test.cc',
  'utils/bpf_program_test.cc',
  'utils/checksum_test.cc',
  'utils/copy_test.cc',
  'utils/dpdk_memory_test.cc',
  'utils/dpdk_slab_test.cc',
  'framework/memory_scope_test.cc',
  'utils/http_parser_kernels_test.cc',
  'utils/codel_test.cc',
  'utils/cuckoo_map_test.cc',
  'utils/endian_test.cc',
  'utils/ether_test.cc',
  'framework/exact_match_table_test.cc',
  'framework/resource_bindings_test.cc',
  'framework/plugin_check_test.cc',
  'utils/extended_priority_queue_test.cc',
  'utils/fifo_test.cc',
  'utils/histogram_test.cc',
  'utils/ip_test.cc',
  'utils/llqueue_test.cc',
  'utils/mcslock_test.cc',
  'utils/pcap_handle_test.cc',
  'utils/tcp_flow_reconstruct_test.cc',
  'utils/time_test.cc',
  'utils/trie_test.cc',
]

# Allocation counting and fail-Nth injection (testing/allocation_faults.h):
# the object replaces the global operator new and delete, so it is linked
# whole into the tests listed here and into nothing else.
allocation_faults_lib = static_library(
  'testing_allocation_faults',
  'testing/allocation_faults.cc',
  include_directories: core_include,
  dependencies: [gtest_dep],
  # TSan's runtime owns operator new/delete: no replacement there (D-072).
  cpp_args: get_option('b_sanitize').contains('thread') ? ['-DBESS_ALLOCATION_FAULTS_DISABLED'] : [],
)
# In-process module tests (testing/module_harness.h): registers the harness's
# injector and capture modules, so it is linked whole into modules/ tests.
module_harness_lib = static_library(
  'testing_module_harness',
  'testing/module_harness.cc',
  include_directories: core_include,
  dependencies: runtime_deps + [gtest_dep],
)
allocation_fault_tests = [
  'dataplane/continuation_test.cc',
  'dataplane/expiry_wheel_test.cc',
  'dataplane/handoff_test.cc',
  'dataplane/packet_store_test.cc',
  'dataplane/transaction_engine_test.cc',
  'dataplane/rebuild_resource_test.cc',
  'dataplane/transaction_lifecycle_test.cc',
  'modules/drr_test.cc',
  'modules/bridge_test.cc',
  'modules/arp_responder_test.cc',
  'modules/firewall_test.cc',
  'modules/transaction_conformance_test.cc',
  'control/transaction_cost_test.cc',
  'modules/url_filter_test.cc',
  'flow/shared_flow_table_test.cc',
  'flow/worker_flow_table_test.cc',
  'l2/fdb_test.cc',
  'meter/meter_resource_test.cc',
  'nat/nat_test.cc',
  'offload/flow_rule_owner_test.cc',
  'route/l3_test.cc',
  'route/neighbor_resolver_test.cc',
  'route/router_transaction_test.cc',
  'route/route_test.cc',
]

taskset_prog = find_program('taskset', required: false)
# GCC at -O3 (the gcc-release lane) reports false positives in test code: a
# PacketBatch filled after clear() (-Wmaybe-uninitialized), the ordering of
# std::vector<uint8_t> (-Wstringop-overread). In tests they stay warnings, not
# errors; the code under test keeps -Werror for them.
unit_test_cpp_args = cpp.get_id() == 'gcc' ? cpp.get_supported_arguments(
  '-Wno-error=maybe-uninitialized', '-Wno-error=stringop-overread') : []
foreach source : (get_option('build_tests') ? unit_test_sources : [])
  test_name = source.replace('.cc', '').replace('/', '_')
  integration_test = (
    source.startswith('control/') or
    source == 'bessd_test.cc' or
    source == 'registry_test.cc'
  )
  # Tests that only use library code link the libraries normally, so the
  # linker pulls just the objects they reference. A test that needs static
  # registration (ADD_MODULE and the driver, hook and port builders) links the
  # relevant libraries whole, or those constructors would be dropped.
  test_link_with = component_runtime_whole
  test_link_whole = []
  if source.startswith('modules/')
    test_link_whole = [module_runtime_whole, module_harness_lib]
    test_link_with = []
  elif source in [
    'dataplane/object_table_rcu_test.cc',
    'metadata_test.cc',
    'module_test.cc',
    'rcu/rcu_scheduler_test.cc',
  ]
    test_link_whole = module_graph_runtime_whole
    test_link_with = []
  elif source.startswith('drivers/')
    test_link_whole = driver_runtime_whole
    test_link_with = []
  elif source == 'cli_mode_test.cc'
    test_link_with = [bess_host]
  elif source == 'gate_test.cc'
    test_link_whole = gate_runtime_whole
    test_link_with = []
  elif integration_test
    test_link_whole = runtime_whole
    test_link_with = []
  endif
  if source in allocation_fault_tests
    test_link_whole = [test_link_whole, allocation_faults_lib]
  endif
  # The test main is ours (core/gtest_main.cc) rather than the packaged one:
  # it configures the death-test style and keeps expected-death children from
  # writing core dumps.
  unit_exe = executable(
    test_name,
    source,
    'gtest_main.cc',
    include_directories: core_include,
    cpp_args: unit_test_cpp_args,
    link_with: test_link_with,
    link_whole: test_link_whole,
    dependencies: runtime_deps + [gtest_dep],
    build_rpath: runtime_rpath,
  )
  test_workdir = meson.current_build_dir()
  if source == 'utils/tcp_flow_reconstruct_test.cc'
    test_workdir = meson.current_source_dir()
  endif
  test(
    test_name,
    unit_exe,
    is_parallel: false,
    workdir: test_workdir,
    env: {'LD_LIBRARY_PATH': dpdk_libdir,
          'BESS_TEST_MEM_MB': test_memory_mb.get(test_name, 0).to_string()},
  )
  # Placement as a container sees it: bessd started inside a two-CPU set
  # (D-027).
  if source == 'control/thread_placement_test.cc' and taskset_prog.found()
    test(
      test_name + '_in_two_cpus',
      taskset_prog,
      args: ['-c', '0-1', unit_exe.full_path()],
      depends: unit_exe,
      is_parallel: false,
      workdir: test_workdir,
      env: {'LD_LIBRARY_PATH': dpdk_libdir,
            'BESS_TEST_MEM_MB': test_memory_mb.get(test_name + '_in_two_cpus', 0).to_string()},
    )
  endif
endforeach
test(
  'check_layer_includes',
  python,
  args: [files('../tools/check_includes.py'), '--root', meson.project_source_root()],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_layer_includes', 0).to_string()},
)
test(
  'check_layer_includes_self_test',
  python,
  args: [files('../tools/check_includes.py'), '--self-test'],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_layer_includes_self_test', 0).to_string()},
)
# Every fixed limit has a row in docs/limits.md.
test(
  'check_limits',
  python,
  args: [files('../tools/check_limits.py'), '--root', meson.project_source_root()],
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_limits', 0).to_string()},
)
test(
  'check_limits_self_test',
  python,
  args: [files('../tools/check_limits.py'), '--self-test'],
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_limits_self_test', 0).to_string()},
)
# Growth that scales with entries names its bound (`// scale:`; DSA audit).
test(
  'check_scaling',
  python,
  args: [files('../tools/check_scaling.py'), '--root', meson.project_source_root()],
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_scaling', 0).to_string()},
)
test(
  'check_scaling_self_test',
  python,
  args: [files('../tools/check_scaling.py'), '--self-test'],
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_scaling_self_test', 0).to_string()},
)
# Architecture code stays in core/arch/ or in an owner's *_kernels.{h,cc} file
# (BESS_ARCH_* conditions only, with a portable branch); the allowlist
# grandfathers the rest and only shrinks (M21, D-071, D-190).
test(
  'check_arch',
  python,
  args: [files('../tools/check_arch.py'), '--root', meson.project_source_root()],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_arch', 0).to_string()},
)
test(
  'check_arch_self_test',
  python,
  args: [files('../tools/check_arch.py'), '--self-test'],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_arch_self_test', 0).to_string()},
)
test(
  'check_link_graph_self_test',
  python,
  args: [files('../tools/check_link_graph.py'), '--self-test'],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_link_graph_self_test', 0).to_string()},
)
# The real check reads the built archives; the dependency list makes
# `meson test` build them first.
test(
  'check_link_graph',
  python,
  args: [files('../tools/check_link_graph.py'), '--build-dir',
         meson.project_build_root()],
  depends: [bess_rcu, bess_dataplane_core, bess_classifier, bess_flow, bess_meter,
            bess_stats, bess_route, bess_utils, bess_packet, bess_eal, bess_execution,
            bess_framework, bess_control, bess_host, bess_drivers,
            bess_modules, bess_gate_hooks, bess_resume_hooks, bess_proto_lib,
            bess_sdk_embedded_lib, bess_ctl_lib],
  is_parallel: false,
  suite: 'architecture',
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_link_graph', 0).to_string()},
)

if get_option('build_benchmarks')
  benchmark_sources = {
    'classifier_firewall_table_bench': ['classifier/firewall_table_bench.cc', benchmark_main_dep],
    'fib_bench': ['fib_bench.cc', benchmark_dep],
    'mempool_bench': ['mempool_bench.cc', benchmark_dep],
    'packet_edit_plan_bench': ['packet_edit_plan_bench.cc', benchmark_main_dep],
    'packet_bench': ['packet_bench.cc', benchmark_dep],
    'packet_checksum_bench': ['packet_checksum_bench.cc', benchmark_main_dep],
    'packet_tx_checksum_bench': ['packet_tx_checksum_bench.cc', benchmark_main_dep],
    'pmd_bench': ['pmd_bench.cc', benchmark_dep],
    'ring_bench': ['ring_bench.cc', benchmark_dep],
    'rcu_bench': ['rcu/rcu_bench.cc', benchmark_main_dep],
    'classifier_bench': ['classifier/classifier_bench.cc', benchmark_main_dep],
    'classifier_typed_bench': ['classifier/typed_exact_bench.cc', benchmark_main_dep],
    'classifier_masked_bench': ['classifier/masked_bench.cc', benchmark_main_dep],
    'classifier_cuckoo_scale_bench': ['classifier/cuckoo_scale_bench.cc', benchmark_main_dep],
    'classifier_shared_writer_bench': ['classifier/shared_writer_bench.cc', benchmark_main_dep],
    'flow_bench': ['flow/flow_bench.cc', benchmark_main_dep],
    'expiry_bench': ['dataplane/expiry_bench.cc', benchmark_main_dep],
    'handoff_bench': ['dataplane/handoff_bench.cc', benchmark_main_dep],
    'member_select_bench': ['dataplane/member_select_bench.cc', benchmark_main_dep],
    'flow_expiry_bench': ['flow/flow_expiry_bench.cc', benchmark_main_dep],
    'conntrack_bench': ['conntrack/conntrack_bench.cc', benchmark_main_dep],
    'nat_bench': ['nat/nat_bench.cc', benchmark_main_dep],
    'tunnel_bench': ['tunnel/tunnel_bench.cc', benchmark_main_dep],
    'flow_decision_cache_bench': ['flow/decision_cache_bench.cc', benchmark_main_dep],
    'l2_fdb_bench': ['l2/fdb_bench.cc', benchmark_main_dep],
    'classifier_range_backend_bench': ['classifier/range_backend_bench.cc', benchmark_main_dep],
    'classifier_range_vs_firewall_bench': ['classifier/range_vs_firewall_bench.cc', benchmark_main_dep],
    'utils_memory_backing_bench': ['utils/memory_backing_bench.cc', benchmark_main_dep],
    'object_table_bench': ['dataplane/object_table_bench.cc', benchmark_main_dep],
    'transaction_bench': ['dataplane/transaction_bench.cc', benchmark_main_dep],
    'update_scale_bench': ['dataplane/update_scale_bench.cc', benchmark_dep],
    'ingress_bench': ['dataplane/ingress_bench.cc', benchmark_dep],
    'occupancy_bench': ['classifier/occupancy_bench.cc', benchmark_dep],
    'grace_period_bench': ['rcu/grace_period_bench.cc', benchmark_dep],
    'meter_bench': ['meter/meter_bench.cc', benchmark_main_dep],
    'stats_bench': ['stats/stats_bench.cc', benchmark_main_dep],
    'stats_counter_paths_bench': ['stats/counter_paths_bench.cc', benchmark_main_dep],
    'route_bench': ['route/route_bench.cc', benchmark_main_dep],
    'route_route_domain_bench': ['route/route_domain_bench.cc', benchmark_main_dep],
    'traffic_class_bench': ['traffic_class_bench.cc', benchmark_main_dep],
    'modules_url_filter_bench': ['modules/url_filter_bench.cc', benchmark_main_dep],
    'modules_exact_match_bench': ['modules/exact_match_bench.cc', benchmark_main_dep],
    'modules_exact_match_update_bench': ['modules/exact_match_update_bench.cc', benchmark_main_dep],
    'modules_exact_match_transaction_bench': ['modules/exact_match_transaction_bench.cc', benchmark_main_dep],
    'modules_firewall_path_bench': ['modules/firewall_path_bench.cc', benchmark_main_dep],
    'modules_firewall_update_bench': ['modules/firewall_update_bench.cc', benchmark_main_dep],
    'modules_wildcard_match_bench': ['modules/wildcard_match_bench.cc', benchmark_main_dep],
    'modules_wildcard_match_update_bench': ['modules/wildcard_match_update_bench.cc', benchmark_main_dep],
    'modules_match_path_bench': ['modules/match_path_bench.cc', benchmark_main_dep],
    'modules_table_scale_bench': ['modules/table_scale_bench.cc', benchmark_main_dep],
    'modules_router_bench': ['modules/router_bench.cc', benchmark_main_dep],
    'utils_checksum_bench': ['utils/checksum_bench.cc', benchmark_main_dep],
    'utils_copy_bench': ['utils/copy_bench.cc', benchmark_main_dep],
    'utils_cuckoo_map_bench': ['utils/cuckoo_map_bench.cc', benchmark_main_dep],
  }
  # `meson test` runs each benchmark as a smoke test, each case for at least
  # 0.001 s (--benchmark_min_time), within its memory declaration
  # (tests/memory/meson.build). The cases below are left out of that run, or
  # sized down, for their memory (each case's peak: docs/testing.md#memory);
  # the runs that measure (tools/bench_trend.py, tools/ab_bench.py) run the
  # binary itself, every case.
  benchmark_smoke = {
    # 16384, 32768 and 65536 classes: 395, 782 and 1555 MiB a case (each run
    # alone), and each set-up leaves more behind: with the 16384s, 713 MiB
    # alone and 1142 with meson's MALLOC_PERTURB_, which writes every block
    # glibc hands out and takes back.
    'traffic_class_bench': {'args': ['--benchmark_filter=-/(16384|32768|65536)(/|$)']},
    # 1M and 4M entries: up to 978 MiB a case, and each key and value
    # width's fixture stays built for the rest of the run.
    'classifier_cuckoo_scale_bench': {'args': ['--benchmark_filter=-/(1048576|4194304)/']},
    # 4 real route domains (64 MiB of tbl24 each), not 16, and no
    # 65536-route FIB: what each case leaves on the DPDK heap adds up.
    'route_route_domain_bench': {'args': ['--benchmark_filter=-^BM_Fib/65536$'],
                                 'env': {'BESS_DOMAIN_BENCH_MAX': '4'}},
    # Normal pages, not hugepages: a 1 GiB hugepage is charged whole to the
    # test's cgroup (memory_hugetlb_accounting). No hugepage cap with them.
    'flow_bench': {'env': {'BESSD_MEM_BACKING': 'normal', 'BESSD_MEM_HUGEPAGE_MB': '0'}},
    # 4M entries: 570 MiB, and the cases' fixtures add up.
    'modules_table_scale_bench': {'args': ['--benchmark_filter=-/4194304']},
    # 1M rules: 634 MiB.
    'modules_exact_match_transaction_bench': {
      'args': ['--benchmark_filter=-^BM_ModuleClassify/1000000/']},
  }
  benchmark_targets = []
  foreach benchmark_name, benchmark_spec : benchmark_sources
    benchmark_exe = executable(
      benchmark_name,
      benchmark_spec[0],
      include_directories: core_include,
      link_whole: runtime_whole,
      dependencies: runtime_deps + [benchmark_spec[1]],
      build_rpath: runtime_rpath,
    )
    benchmark_targets += benchmark_exe
    smoke = benchmark_smoke.get(benchmark_name, {})
    test(
      benchmark_name,
      benchmark_exe,
      args: ['--benchmark_min_time=0.001s'] + smoke.get('args', []),
      is_parallel: false,
      suite: 'benchmarks',
      timeout: 1800,
      env: {'LD_LIBRARY_PATH': dpdk_libdir,
            'BESS_TEST_MEM_MB': test_memory_mb.get(benchmark_name, 0).to_string()}
           + smoke.get('env', {}),
    )
  endforeach
  run_target(
    'benchmarks',
    command: [find_program('true')],
    depends: benchmark_targets,
  )
endif

# Fuzz harnesses (core/fuzz, docs/fuzzing.md). With Clang each links the
# libFuzzer engine; with GCC, which has no libFuzzer, it links a main that
# replays files. Either way the committed seed corpus is replayed as a test in
# the 'fuzz' suite. Sanitizers come from b_sanitize. Harnesses use only
# EAL-free code and link the libraries normally (link_with), so only the
# objects they reference are pulled in.
if get_option('build_fuzzers')
  fuzz_with_libfuzzer = cpp.get_id() == 'clang'
  if fuzz_with_libfuzzer and not get_option('cpp_args').contains('-fsanitize=fuzzer-no-link')
    warning('build_fuzzers: library code has no coverage instrumentation; ' +
            'configure with -Dcpp_args=-fsanitize=fuzzer-no-link (docs/fuzzing.md)')
  endif
  # name: extra libraries beyond component_runtime_whole.
  fuzz_targets = {
    'packet_cursor': [],
    'packet_mutation': [],
    'checksum_plan': [],
    'classifier_schema': [],
    'resource_codec': [],
    'route_prefix': [],
    'conntrack': [],
    'nat': [],
    'tunnel_decap': [],
    'control_transaction': [bess_control],
  }
  fuzz_executables = []
  foreach fuzz_name, fuzz_libs : fuzz_targets
    fuzz_sources = ['fuzz/' + fuzz_name + '_fuzz.cc']
    fuzz_cpp_args = []
    fuzz_link_args = []
    fuzz_test_args = []
    if fuzz_with_libfuzzer
      fuzz_cpp_args = ['-fsanitize=fuzzer']
      fuzz_link_args = ['-fsanitize=fuzzer']
      # libFuzzer's default error exit code, 77, means "skipped" to Meson.
      fuzz_test_args = ['-runs=0', '-error_exitcode=1']
      fuzz_sources += ['fuzz/libfuzzer_options.cc']
    else
      fuzz_sources += ['fuzz/replay_main.cc']
    endif
    fuzz_exe = executable(
      fuzz_name + '_fuzz',
      fuzz_sources,
      include_directories: core_include,
      cpp_args: fuzz_cpp_args,
      link_args: fuzz_link_args,
      link_with: fuzz_libs + component_runtime_whole,
      dependencies: runtime_deps,
      build_rpath: runtime_rpath,
    )
    fuzz_executables += fuzz_exe
    test(
      fuzz_name + '_fuzz_corpus',
      fuzz_exe,
      args: fuzz_test_args + [meson.current_source_dir() / 'fuzz' / 'corpus' / fuzz_name],
      suite: 'fuzz',
      timeout: 300,
      env: {'LD_LIBRARY_PATH': dpdk_libdir,
            'BESS_TEST_MEM_MB': test_memory_mb.get(fuzz_name + '_fuzz_corpus', 0).to_string()},
    )
  endforeach
  run_target(
    'fuzzers',
    command: [find_program('true')],
    depends: fuzz_executables,
  )
endif
