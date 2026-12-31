project(
  'bess',
  'cpp',
  version: '1.2.0',
  meson_version: '>=1.2.0',
  default_options: [
    'cpp_std=c++23',
    'warning_level=0',
    'buildtype=release',
    # Release builds define NDEBUG: no assert()/DCHECK and, since Meson 1.4, no
    # -D_GLIBCXX_ASSERTIONS (libstdc++ bounds checks), which cost CuckooMap
    # lookups 8-26%. debug/debugoptimized builds (the gating CI lanes, tests)
    # keep both; glog CHECK() stays on everywhere (D-061).
    'b_ndebug=if-release',
    # Static libraries are linked into executables (bessd, tests), so they are
    # compiled as the compiler's default position-independent executable code,
    # not -fPIC: under -fPIC every read of an external thread-local is a
    # __tls_get_addr call whose clobbered registers each caller saves (D-119).
    # Shared objects (plugins, the SDK library) are still compiled -fPIC.
    'b_staticpic=false',
  ],
)
if meson.project_source_root() == meson.project_build_root()
  error('In-source builds are disallowed. Please use a separate build directory, e.g. "meson setup build-meson".')
endif


cpp = meson.get_compiler('cpp')

if get_option('transaction_trace')
  if not cpp.has_header('sys/sdt.h')
    error('-Dtransaction_trace=true requires sys/sdt.h (systemtap-sdt-dev on Ubuntu)')
  endif
  add_project_arguments('-DBESS_TRANSACTION_TRACE', language: 'cpp')
endif

# Every profile links with mold: the fast loop, perf and release trees, and
# CI. GNU ld took 2.3-3.5 s per bessd or test link, mold 0.1-0.3 s (D-048,
# D-113). One linker everywhere: what CI links is what a developer links.
if not cpp.has_link_argument('-fuse-ld=mold')
  error('BESS links with mold (-fuse-ld=mold), and this compiler cannot use it. ' +
        'Install mold: env/install-deps.sh build (Ubuntu), pacman -S mold (Arch).')
endif
add_project_link_arguments('-fuse-ld=mold', language: 'cpp')

# protobuf's headers switch generated messages to a different global layout
# under AddressSanitizer; the system libprotobuf is not built that way, so
# descriptors come back null (Any::PackFrom crashes in TypeId::name). Every
# ASan build therefore compiles with the opt-out (M22, D-072).
if get_option('b_sanitize').contains('address')
  add_project_arguments('-DPROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT', language: 'cpp')
endif
python = import('python').find_installation('python3')
fs = import('fs')

# The ISA BESS (and every plugin built from bess-dev) is compiled for comes
# from these two options alone (M21). `cpu` is passed as -march=<cpu> on both
# supported architectures: native, or a named baseline (x86_64: x86-64-v3, the
# CI floor; aarch64: armv8.2-a, the CI floor); '' passes no flag (the
# compiler's default ISA). `arch_generic` makes core/arch/ and the owners'
# *_kernels files (D-190) take their portable paths so an x86 build compiles
# and tests what other architectures run.
cpu_family = host_machine.cpu_family()
if cpu_family not in ['x86_64', 'aarch64']
  warning('BESS is built and tested on x86_64 and aarch64; @0@ is unsupported'.format(cpu_family))
endif
bess_isa_args = []
cpu = get_option('cpu')
if cpu != ''
  if not cpp.has_argument('-march=' + cpu)
    error(('cpu=@0@: @1@ rejects -march=@0@ on @2@. Use native, a baseline of ' +
           'this architecture (x86_64: x86-64-v3; aarch64: armv8.2-a), or ' +
           'cpu= (empty) for the compiler default.').format(cpu, cpp.get_id(), cpu_family))
  endif
  bess_isa_args += '-march=' + cpu
endif
if get_option('arch_generic')
  bess_isa_args += '-DBESS_ARCH_GENERIC'
endif
add_project_arguments(bess_isa_args, language: 'cpp')

# `tune` picks the scheduling model (-mtune) without touching the ISA. It is
# not in bess_isa_args: -mtune changes no instruction a CPU must support and no
# ABI, so bess-dev.pc does not pass it to plugins. Empty (the default) passes
# no -mtune: the compiler's own choice for the -march. For -march=x86-64-v3
# GCC tunes `generic`, Clang its x86-64-v3 model (Haswell's scheduling and
# tuning, the same code as -mtune=haswell); -march=native tunes for the build
# machine (D-127).
tune = get_option('tune')
if tune != ''
  if not cpp.has_argument('-mtune=' + tune)
    error('tune=@0@: @1@ rejects -mtune=@0@ on @2@.'.format(tune, cpp.get_id(), cpu_family))
  endif
  add_project_arguments('-mtune=' + tune, language: 'cpp')
endif

# Whether flow tables check their owner thread (flow/owner.h). It changes a
# table's layout, so bessd and every plugin built from bess-dev must agree:
# one value, from bessd's build type, for both (a plugin's own NDEBUG does not
# decide it). Meson's if-release defines NDEBUG for release and plain builds.
bess_ndebug = get_option('b_ndebug') == 'true' or (
  get_option('b_ndebug') == 'if-release' and get_option('buildtype') in ['release', 'plain'])
bess_abi_args = ['-DBESS_FLOW_OWNER_CHECKS=@0@'.format(bess_ndebug ? 0 : 1)]
add_project_arguments(bess_abi_args, language: 'cpp')

add_project_arguments(
  '-D_GNU_SOURCE',
  '-DGLOG_USE_GLOG_EXPORT',
  '-include', 'cinttypes',
  '-Wall',
  '-Wextra',
  '-Werror',
  '-Wcast-align',
  # DPDK headers contain intentional unaligned casts; retain the warning without
  # making external-header diagnostics fail the build.
  '-Wno-error=cast-align',
  '-Wno-pedantic',
  '-Wno-error=deprecated-declarations',
  '-Wno-error=array-bounds',
  '-Wno-error=address-of-packed-member',
  '-Wno-error=unused-variable',
  '-Wno-error=unused-but-set-variable',
  '-Wno-unused-parameter',
  '-Wno-missing-field-initializers',
  language: 'cpp',
)
static_binary_opt = get_option('static_binary')
is_static_deps = (static_binary_opt != 'none')
dpdk_is_static = (get_option('dpdk_link') == 'static') or is_static_deps
# Link arguments of every installed executable in a static build (bessd adds
# its own, core/meson.build). Ubuntu builds its static archives as fat LTO
# objects with the distribution's GCC; the linker plugin fails whenever the
# compiler's major version differs ("generated with LTO version 13.1 instead of
# the expected 14.0"). BESS is not built with LTO: ignore the sections and link
# the machine code the fat objects also carry (D-055). A standalone binary
# carries its own C++ runtime.
static_exe_link_args = []
if is_static_deps
  assert(not get_option('b_lto'), 'static builds are linked with -fno-lto; b_lto must be off')
  static_exe_link_args += ['-fno-lto']
endif
if static_binary_opt == 'standalone'
  static_exe_link_args += ['-static-libgcc', '-static-libstdc++']
elif static_binary_opt == 'fully_static'
  static_exe_link_args += ['-static']
endif

# libdpdk's cflags carry the machine flags DPDK itself was built with (x86:
# -march=<cpu_instruction_set> -mrtm, sometimes -msse4; arm64: -march=armv8-a+crc
# or -mcpu=<core>, -moutline-atomics). BESS's ISA is the cpu option alone, so
# every -m flag is dropped. Kept: include paths, the forced rte_config.h
# include and defines. Any other kind of flag stops the configure, so a new
# DPDK flag is reviewed rather than silently inherited. (DPDK's libraries
# still run only on CPUs that have the ISA DPDK was built for; the bootstrap
# builds it for the same floor, tools/bootstrap_dpdk.py.)
dpdk_raw = dependency(
  'libdpdk',
  method: 'pkg-config',
  static: dpdk_is_static,
  required: true,
)
pkg_config = find_program('pkg-config', required: true)
pkg_config_env = environment()
pkg_config_paths = get_option('pkg_config_path')
if pkg_config_paths.length() > 0
  pkg_config_env.set('PKG_CONFIG_PATH', ':'.join(pkg_config_paths))
endif

# The pin (deps/dpdk.json) and no other DPDK: another version's headers may
# still compile most of the tree, or all of it with other behavior. Asked of
# pkg-config, as the flags below are: Meson keeps a dependency's version from
# the first configure. DPDK's version is <year>.<month>.<minor>; a first
# release's pin has no minor.
dpdk_pin = fs.read('deps/dpdk.json').split('"version": "')[1].split('"')[0]
dpdk_version = run_command(
  pkg_config, '--modversion', 'libdpdk',
  env: pkg_config_env,
  check: true,
).stdout().strip()
if dpdk_version != dpdk_pin and dpdk_version != dpdk_pin + '.0'
  error(('libdpdk is @0@, but deps/dpdk.json pins @1@: run ' +
         'tools/bootstrap_dpdk.py and set pkg_config_path to the path it ' +
         'prints.').format(dpdk_version, dpdk_pin))
endif

dpdk_compile_args = []
# The same flags for bess-dev.pc, with an option and its operand joined
# (-includerte_config.h): pkg.generate drops a repeated '-include' token.
dpdk_pc_cflags = []
dpdk_dropped_args = []
dpdk_flag_with_operand = ''
foreach arg : run_command(
  pkg_config, '--cflags', 'libdpdk',
  env: pkg_config_env,
  check: true,
).stdout().strip().split()
  if dpdk_flag_with_operand != ''
    dpdk_compile_args += [dpdk_flag_with_operand, arg]
    dpdk_pc_cflags += dpdk_flag_with_operand + arg
    dpdk_flag_with_operand = ''
  elif arg in ['-include', '-isystem', '-idirafter', '-iquote']
    dpdk_flag_with_operand = arg
  elif arg.startswith('-I') or arg.startswith('-D') or arg.startswith('-U') or arg.startswith('-isystem') or arg == '-pthread'
    dpdk_compile_args += arg
    dpdk_pc_cflags += arg
  elif arg.startswith('-m')
    dpdk_dropped_args += arg
  else
    error(('libdpdk cflag "@0@" is neither an include path, a define nor a ' +
           'machine flag. Decide whether BESS may inherit it (meson.build, ' +
           'DPDK cflag filter).').format(arg))
  endif
endforeach
if dpdk_flag_with_operand != ''
  error('libdpdk cflags end with "@0@" and no operand'.format(dpdk_flag_with_operand))
endif
# The guarantee itself, independent of how the filter above is written: no
# DPDK machine flag reaches BESS's compile or a plugin's.
foreach arg : dpdk_compile_args + dpdk_pc_cflags
  if arg.startswith('-m')
    error('DPDK machine flag @0@ would leak into BESS or bess-dev.pc'.format(arg))
  endif
endforeach
message('libdpdk machine flags dropped: @0@; BESS compiles with: @1@; tuned for: @2@'.format(
  dpdk_dropped_args.length() > 0 ? ' '.join(dpdk_dropped_args) : '(none)',
  bess_isa_args.length() > 0 ? ' '.join(bess_isa_args) : '(the compiler default ISA)',
  tune != '' ? '-mtune=' + tune : '(the compiler default for the -march)'))

dpdk_pkg_link_args = ['--libs', 'libdpdk']
if dpdk_is_static
  dpdk_pkg_link_args = ['--libs', '--static', 'libdpdk']
endif
# Static DPDK: its drivers and mempool handlers register in constructors, so
# pkg-config wraps their archives in --whole-archive. Meson reorders and
# de-duplicates `-l` arguments, which moved them out of that wrapper (a static
# bessd then had no mempool ops: rte_mempool_create failed with EINVAL). The
# wrapped group is passed as one `-Wl,` argument, which Meson keeps as is.
dpdk_link_args = []
dpdk_whole = []
dpdk_in_whole = false
foreach arg : run_command(
  pkg_config, dpdk_pkg_link_args,
  env: pkg_config_env,
  check: true,
).stdout().strip().split(' ')
  if arg == ''
    continue
  elif static_binary_opt == 'standalone' and (arg in ['-lnuma', '-l:libnuma.a', 'libnuma.a'] or arg.endswith('/libnuma.a'))
    # Replace DPDK's transitive NUMA link flag with the explicit shared input below.
    continue
  elif arg == '-Wl,--whole-archive'
    dpdk_in_whole = true
  elif arg == '-Wl,--no-whole-archive'
    if dpdk_whole.length() > 0
      dpdk_link_args += '-Wl,--whole-archive,' + ','.join(dpdk_whole) + ',--no-whole-archive'
    endif
    dpdk_whole = []
    dpdk_in_whole = false
  elif dpdk_in_whole and arg.startswith('-l')
    dpdk_whole += arg
  elif dpdk_in_whole and arg.startswith('-L')
    dpdk_link_args += arg
  elif dpdk_in_whole
    dpdk_whole += arg
  else
    dpdk_link_args += arg
  endif
endforeach
dpdk_dep = declare_dependency(
  compile_args: dpdk_compile_args,
  link_args: dpdk_link_args,
)

dpdk_libdir = run_command(
  pkg_config, '--variable=libdir', 'libdpdk',
  env: pkg_config_env,
  check: true,
).stdout().strip()

if get_option('af_xdp') == 'required'
  dependency('libxdp', version: '>=1.2.2', method: 'pkg-config', required: true)
  dependency('libbpf', method: 'pkg-config', required: true)
  if not cpp.has_header('xdp/xsk.h') or not cpp.has_header('bpf/bpf.h')
    error('AF_XDP is required but libxdp/libbpf headers are unavailable')
  endif
  foreach artifact : ['librte_net_af_xdp.so', 'librte_net_af_xdp.a']
    if not fs.is_file(join_paths(dpdk_libdir, artifact))
      error('AF_XDP is required but DPDK is missing ' + join_paths(dpdk_libdir, artifact))
    endif
  endforeach
endif

# Ubuntu's static glog hides its logging symbols even with -rdynamic. Use
# one shared glog for bessd and its plugins; fully_static cannot load plugins.
glog_is_static = (static_binary_opt == 'fully_static')
glog_dep = dependency('libglog', method: 'pkg-config', static: glog_is_static, required: true)
# Match glog's linkage to avoid double registration in gflags.
gflags_dep = dependency('gflags', method: 'pkg-config', static: glog_is_static, required: true)
protobuf_dep = dependency('protobuf', method: 'pkg-config', static: is_static_deps, required: true)
grpcpp_dep = dependency('grpc++', method: 'pkg-config', static: is_static_deps, required: true)
libunwind_dep = dependency('libunwind', method: 'pkg-config', static: is_static_deps, required: true)
zlib_dep = dependency('zlib', method: 'pkg-config', static: is_static_deps, required: true)
pcap_dep = dependency('libpcap', method: 'pkg-config', static: is_static_deps, required: true)
numa_dep = dependency('numa', method: 'pkg-config', static: static_binary_opt == 'fully_static', required: true)
if static_binary_opt == 'standalone'
  # A shared preference can fall back to an archive. Standalone bessd must
  # use the same glog and gflags libraries as its plugins, and shared NUMA.
  standalone_deps = {}
  foreach name, dep : {'glog': glog_dep, 'gflags': gflags_dep, 'numa': numa_dep}
    shared = dep.get_variable(pkgconfig: 'libdir') / ('lib' + name + '.so')
    if not fs.is_file(shared)
      error('Standalone builds require the shared ' + name + ' development library: ' + shared)
    endif
    standalone_deps += {name: declare_dependency(
      dependencies: dep.partial_dependency(compile_args: true, includes: true),
      link_args: [shared],
    )}
  endforeach
  glog_dep = standalone_deps['glog']
  gflags_dep = standalone_deps['gflags']
  numa_dep = standalone_deps['numa']
endif

common_deps = [
  dpdk_dep,
  glog_dep,
  gflags_dep,
  protobuf_dep,
  grpcpp_dep,
  libunwind_dep,
  zlib_dep,
  pcap_dep,
  numa_dep,
]

# gRPC server reflection (grpcurl and similar tools work without the protos,
# D-026). Shipped with grpc++ but without a pkg-config file; optional. Linked
# the way protobuf is: a static bessd with a shared libgrpc++_reflection loads a
# second protobuf runtime (the shared one) and aborts at start-up on its empty
# descriptor pool. No static archive: no reflection in a static bessd.
grpc_reflection_lib = cpp.find_library('grpc++_reflection', required: false,
                                       static: is_static_deps)
grpc_reflection_deps = []
if grpc_reflection_lib.found()
  grpc_reflection_deps = [declare_dependency(
    dependencies: grpc_reflection_lib,
    compile_args: ['-DBESS_GRPC_REFLECTION'],
  )]
  common_deps += grpc_reflection_deps
endif
if not grpc_reflection_lib.found()
  message('grpc++_reflection not found' + (is_static_deps ? ' as a static archive' : '') +
          ': bessd builds without gRPC server reflection')
endif

gtest_dep = dependency('gtest', method: 'pkg-config', required: true)
benchmark_dep = dependency('benchmark', method: 'pkg-config', required: true)
benchmark_main_dep = dependency('benchmark_main', method: 'pkg-config',
                                required: false)
if not benchmark_main_dep.found()
  benchmark_main_dep = declare_dependency(
    dependencies: [
      benchmark_dep,
      cpp.find_library('benchmark_main', required: true),
    ],
  )
endif

protoc = find_program('protoc', required: true)
grpc_cpp_plugin = find_program('grpc_cpp_plugin', required: true)

version_h = custom_target(
  'version.h',
  output: 'version.h',
  command: [python, files('tools/write_version.py'), '@OUTPUT@'],
  build_always_stale: true,
)

# Decision D-041: plugin compile dependencies exclude daemon-only gRPC.
# Plugins compile for bessd's ISA (M21): libdpdk is not a `requires`, because
# pkg-config would emit DPDK's own -march/-mrtm after BESS's flags and the
# last -march wins. Instead the package carries BESS's ISA flags, the DPDK
# cflags BESS itself compiles with (filtered above) and, when bessd links
# DPDK's shared libraries, their link flags. The DPDK prefix is therefore
# fixed at BESS's build time, as it already was inside libdpdk.pc.
# Decision D-217: a library bessd links statically gets no link flags in
# bess-dev. bessd exports what it contains (-rdynamic), and a plugin that also
# loaded the shared copy ran its registrations a second time: librte_*.so's
# constructors (rte_panic at dlopen), a second protobuf runtime. A symbol such
# a bessd does not contain fails the plugin's dlopen as undefined. Standalone
# bessd takes DPDK and protobuf statically and shares glog with its plugins.
# gflags is not part of bess-dev. For a program without bessd, bess-dev-static
# carries the libraries that bess-dev omits.
# (A fully_static bessd exports no symbols, so no plugin resolves against it.)
dpdk_shared_libs = run_command(
  pkg_config, '--libs', 'libdpdk',
  env: pkg_config_env,
  check: true,
).stdout().strip().split()
dpdk_plugin_libs = dpdk_is_static ? [] : dpdk_shared_libs
plugin_shared_pcs = []
plugin_static_pcs = []
foreach pc, linked_statically : {'libglog': glog_is_static, 'protobuf': is_static_deps}
  if linked_statically
    plugin_static_pcs += pc
  else
    plugin_shared_pcs += pc
  endif
endforeach
plugin_runtime_cflags = []
if plugin_static_pcs.length() > 0
  plugin_runtime_cflags = run_command(
    pkg_config, '--cflags', '--static', plugin_static_pcs,
    env: pkg_config_env,
    check: true,
  ).stdout().strip().split()
endif
pkg = import('pkgconfig')
pkg.generate(
  name: 'bess-dev',
  filebase: 'bess-dev',
  description: 'BESS dataplane plugin and module development headers',
  version: meson.project_version(),
  subdirs: ['bess', 'bess/core'],
  extra_cflags: bess_isa_args + bess_abi_args + dpdk_pc_cflags + plugin_runtime_cflags +
                ['-D_GNU_SOURCE', '-DGLOG_USE_GLOG_EXPORT', '-include', 'cinttypes'],
  libraries: dpdk_plugin_libs,
  requires: plugin_shared_pcs,
)

# Every test declares its memory (tests/memory/meson.build: test_memory_mb)
# and runs under tools/run_capped.py, which holds it to that: a cgroup of its
# own at 1.5x the declaration, and a failure when its peak is above it
# (docs/testing.md#memory).
subdir('tests/memory')
add_test_setup('capped', exe_wrapper: find_program('tools/run_capped.py'), is_default: true)

subdir('protobuf')
subdir('sdk/cpp')
subdir('bessctl')
subdir('core')
# bessctl is bessd (D-120): the binary runs the client under this name.
install_symlink('bessctl', pointing_to: 'bessd', install_dir: get_option('bindir'))
if get_option('build_tests')
  subdir('tests/live')
  subdir('tests/routing')
  subdir('tests/perf')
endif
# Every test declares memory; the scheduled declaration sum at -j1 and -j3
# is within 2048 MiB (not a gross cgroup cap; docs/testing.md#the-suite).
test(
  'check_test_memory',
  python,
  args: [files('tools/check_test_memory.py'), '--build-dir', meson.project_build_root()],
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_test_memory', 0).to_string()},
  suite: 'architecture',
)
test(
  'check_test_memory_self_test',
  python,
  args: [files('tools/check_test_memory.py'), '--self-test'],
  env: {'BESS_TEST_MEM_MB': test_memory_mb.get('check_test_memory_self_test', 0).to_string()},
  suite: 'architecture',
)

# What this build is made of (M26): version, commit, compilers, options, the
# DPDK pin and every dependency's version, and an SPDX SBOM from the same
# facts. Regenerated on every build (cheap), installed with bessd.
custom_target(
  'build_info',
  output: ['build-info.json', 'bess.spdx.json'],
  command: [python, files('tools/build_info.py'),
            '--build-dir', meson.project_build_root(),
            '--source-dir', meson.project_source_root(),
            '--info', '@OUTPUT0@', '--sbom', '@OUTPUT1@'],
  build_by_default: true,
  build_always_stale: true,
  install: true,
  install_dir: [join_paths(get_option('datadir'), 'bess'),
                join_paths(get_option('datadir'), 'doc', 'bess')],
)
if get_option('build_sample_plugin')
  subdir('sample_plugin')
endif
# The runtime's data (D-135): sample manifests and the protobuf schema. The
# vhost VM/container harness runs from a source checkout (it copies the
# bootstrap's dpdk-testpmd), so it is not installed. dpdk-devbind.py is an ops
# tool (Python: the bess-tools package).
bess_data_dir = join_paths(get_option('datadir'), 'bess')
install_subdir('bessctl/conf', install_dir: bess_data_dir,
               exclude_directories: ['port/vhost'])
install_data('bin/dpdk-devbind.py', install_dir: get_option('bindir'),
             install_mode: 'rwxr-xr-x')
install_subdir('protobuf', install_dir: bess_data_dir)
