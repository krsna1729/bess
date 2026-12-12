#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build and verify BESS exactly the way the gating CI jobs do.

CI (.github/workflows/ci.yml) and a developer's machine run this one script, so
the configuration cannot drift: the Meson options, the DPDK build (profile,
CPU floor, AF_XDP, the compiler that builds it) and the verification steps are
defined here and nowhere else.

    tools/ci_profile.py all --compiler gcc       # what the "gcc" lane does
    tools/ci_profile.py all --compiler clang     # what the "clang" lane does
    tools/ci_profile.py all --compiler gcc --arch-generic   # the "gcc-generic" lane
    tools/ci_profile.py info --compiler clang    # resolved setup and divergences
    tools/ci_profile.py build --compiler gcc     # one step (they are re-runnable)
    tools/ci_profile.py check-cpu                # does this CPU meet the floor?
    tools/ci_profile.py bench-build --compiler gcc --name bench --release-semantics \
        --bench-targets $(tools/bench_trend.py targets)   # one benchmark subset
    tools/ci_profile.py test --compiler gcc --root /path/to/tree  # another tree

Steps, in CI order: bootstrap (DPDK), configure, build, verify-dpdk, layers,
test, verify-install, clean-tree. `all` runs them in that order. clean-tree
fails if the build or the tests left the source tree changed (a modified or
untracked, non-ignored file): a build writes only to its build directory. Run
alone it requires a clean tree; under `all` it compares with the tree as `all`
found it, so uncommitted work of your own is not blamed on the build.
`bench-build` (not part of `all`) configures and compiles only the named
benchmark targets; the nightly benchmark workflow uses it for each commit
(docs/benchmark-trends.md). `--root` points every path at another working
tree, so a stable copy of this script can drive that loop while the tree
under it is checked out to older commits.

The CPU floor is per architecture (CPU_FLOOR): the machine's architecture picks
it, for BESS (-Dcpu) and for DPDK (tools/bootstrap_dpdk.py). `--arch` shows
another architecture's commands with --dry-run or info; it cannot cross-build.

What this cannot reproduce on a developer machine, and `info` says so:
  * the exact compiler versions, when gcc-14 / clang-19 are not installed (the
    nearest installed compiler is used and flagged);
  * the GitHub runner's 512 reserved hugepages (tests here use the no-hugepage
    mode);
  * the runner's CPU (the code is built for the floor, but a CPU that lacks it
    cannot run the result; check-cpu says whether this one has it).

Local runs never exceed 8 build jobs (docs: MODERNIZATION.md "Build profiles").
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The compiler pin of each lane family. The arm64, generic and sanitizer lanes
# (<family>-arm64, ...) use their family's pin; `check-pins` checks LANES
# against it, and CI runs it.
PINS = {
    'gcc': ('gcc-14', 'g++-14'),
    'clang': ('clang-19', 'clang++-19'),
}
LANE_SUFFIXES = ('-arm64', '-generic', '-asan', '-tsan', '-release')
# Sanitizer lanes (M22, D-072): --sanitize picks the build and the test step.
SANITIZERS = {'address': '-asan', 'thread': '-tsan'}
# TSan needs DPDK's C11 atomics and no x86 inline asm in the headers BESS
# inlines, or it reports the ring and spinlock code as races.
TSAN_DPDK_ARGS = '-DRTE_USE_C11_MEM_MODEL -DRTE_FORCE_INTRINSICS'
# The CI lanes: the build-and-test matrix of .github/workflows/ci.yml, which
# reads it from `ci_profile.py lanes`. The ubuntu-24.04 x86 pair gates. The
# others are experimental and must not block a merge: the ubuntu-26.04 lanes
# show toolchain and library drift (GCC 15, Clang 22) before it reaches the
# gating lanes; the arm64 lanes gate and run on pull requests (develop requires
# them), while the generic lane is experimental.
# `push_only` lanes run on pushes to develop/master and tags,
# not on pull requests: they catch drift and portability breaks a release
# later, and leaving them out halves a pull request's runner time. The
# sanitizer lanes run on pull requests. A `cxx_pull_requests` lane runs on a
# pull request only when it changes what the C++ build compiles (changes_cxx),
# and on every push.
LANES = [
    # GCC 14 (Ubuntu 24.04 noble-updates): the distro default is 13, which
    # lacks C++23 features the codebase may use (deducing this).
    {'name': 'gcc', 'os': 'ubuntu-24.04', 'cc': 'gcc-14', 'cxx': 'g++-14'},
    # Clang 19 updates __cpp_concepts for libstdc++'s C++23 <expected>.
    {'name': 'clang', 'os': 'ubuntu-24.04', 'cc': 'clang-19', 'cxx': 'clang++-19'},
    # x86 with -Darch_generic=true: core/arch/ and the owners' *_kernels files
    # take the portable paths every other architecture runs, so they are built
    # (benchmarks included) and tested; the gating lanes keep testing the x86
    # paths that ship.
    {'name': 'gcc-generic', 'os': 'ubuntu-24.04', 'cc': 'gcc-14', 'cxx': 'g++-14',
     'lane_args': '--arch-generic', 'experimental': True, 'push_only': True},
    # arm64: GitHub's ubuntu-24.04-arm runners (Azure Cobalt 100, Neoverse
    # N2), the same compilers, DPDK bootstrap and steps as the gating pair,
    # built for the armv8.2-a floor. AF_XDP stays required: Ubuntu 24.04 ships
    # libxdp-dev/libbpf-dev for arm64.
    # Gating since their first green run (d040ec6d; user decision, D-093), and
    # they run on pull requests too, because `develop` requires them: a
    # required check that a pull request never runs can never be satisfied, so
    # every pull request sits blocked until an admin overrides the policy
    # (2026-10-18). The runners are free on a public repository and the lanes
    # run in parallel with the rest, so a pull request's wall clock is
    # unchanged.
    {'name': 'gcc-arm64', 'os': 'ubuntu-24.04-arm', 'cc': 'gcc-14', 'cxx': 'g++-14'},
    {'name': 'clang-arm64', 'os': 'ubuntu-24.04-arm', 'cc': 'clang-19', 'cxx': 'clang++-19'},
    # Sanitizers (M22, D-072): ASan+UBSan over the unit, architecture, plugin
    # and fuzz-corpus suites; TSan over the concurrency tests in
    # tools/sanitizers/tsan_tests.txt. Experimental until green, then gating:
    # TSan gates (user decision, 2026-10-05; a required check on develop);
    # ASan since its first fully green run (5c409d37).
    {'name': 'clang-asan', 'os': 'ubuntu-24.04', 'cc': 'clang-19', 'cxx': 'clang++-19',
     'lane_args': '--sanitize address'},
    {'name': 'clang-tsan', 'os': 'ubuntu-24.04', 'cc': 'clang-19', 'cxx': 'clang++-19',
     'lane_args': '--sanitize thread'},
    # Release semantics: the tests and benchmarks built as a release ships
    # (-O3, NDEBUG: no assert(), no _GLIBCXX_ASSERTIONS, flow-owner checks
    # off; meson.build), so a test that passes only because a check stops it,
    # or code that misbehaves only at -O3, shows before a release. Separate
    # from packaging (`release`, no tests), which builds with the same g++ at
    # -O3 and so fails with it. It gates a pull request that changes C++: a
    # push-only release lane let g++ 14's -O3 diagnostics break develop from
    # 9b68a07f to 459a18f4 with every pull request green.
    {'name': 'gcc-release', 'os': 'ubuntu-24.04', 'cc': 'gcc-14', 'cxx': 'g++-14',
     'lane_args': '--release-semantics', 'cxx_pull_requests': True},
    {'name': 'gcc-u26', 'os': 'ubuntu-26.04', 'cc': 'gcc-15', 'cxx': 'g++-15',
     'experimental': True, 'push_only': True},
    {'name': 'clang-u26', 'os': 'ubuntu-26.04', 'cc': 'clang-22', 'cxx': 'clang++-22',
     'experimental': True, 'push_only': True},
]
FALLBACK = {
    'gcc': ('gcc', 'g++'),
    'clang': ('clang', 'clang++'),
}

# The portable floor per architecture (`uname -m`), passed as -march=<cpu>.
#   x86_64   x86-64-v3 (AVX2, BMI1/2, FMA, MOVBE; D-016). GitHub's x64 runners
#            (AMD EPYC, Zen 3+) have it; v4 (AVX-512) they do not.
#   aarch64  armv8.2-a (LSE atomics, CRC32, RDM): Neoverse N1 (Graviton2,
#            Ampere Altra) and everything newer, including GitHub's arm64
#            runners (Azure Cobalt 100, Neoverse N2). Not Cortex-A72
#            (Graviton1, Raspberry Pi 4), which is armv8.0.
CPU_FLOOR = {
    'x86_64': 'x86-64-v3',
    'aarch64': 'armv8.2-a',
}
# Official standalone daemons use GCC's Haswell target on x86_64, not the
# verification floor. GCC 14 adds these features above x86-64-v3; HLE's
# prefixes are safe without TSX, and GCC 14's Haswell target does not add AES.
HASWELL_FEATURES = ('fsgsbase', 'pclmulqdq', 'rdrand', 'xsave', 'xsaveopt')
# The /proc/cpuinfo features -march=armv8.2-a lets the compiler use.
ARM64_FLOOR_FEATURES = ('fp', 'asimd', 'crc32', 'atomics', 'asimdrdm')
# The architecture's base ISA, for the standalone client (D-136): it runs on an
# operator's machine, not only where bessd's floor holds.
CLIENT_ISA = {
    'x86_64': 'x86-64',
    'aarch64': 'armv8-a',
}
# What a standalone (static dependencies, static libstdc++) executable still
# loads: glibc and the kernel's vDSO.
CLIENT_SHARED_OBJECTS = ('linux-vdso.so', 'libc.so.', 'libm.so.', 'ld-linux')
# Instructions above the client's base ISA, for BESS's own objects: x86-64-v2
# (SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B), v3 (BMI1/2, LZCNT, MOVBE, and
# every VEX/EVEX mnemonic is v...), and on aarch64 the ARMv8.1 LSE atomics
# (armv8-a calls libgcc's outline helpers instead). Not tzcnt: GCC writes
# __builtin_ctz as `rep bsf`, which objdump prints as tzcnt and a CPU without
# BMI runs as bsf. Not SSE2's pminub/pmaxub/pminsw/pmaxsw. Static libraries
# from the distribution are not scanned: OpenSSL and abseil pick their AVX
# paths at run time.
ABOVE_CLIENT_ISA = {
    'x86_64': re.compile(
        # v3
        r'v[a-z0-9]+|lzcnt|andn|bextr|blsi|blsr|blsmsk|bzhi|shlx|shrx|sarx|rorx|pdep|pext|'
        r'movbe|'
        # SSSE3
        r'pshufb|palignr|pabs[bwd]|ph(add|sub)(w|d|sw)|psign[bwd]|pmaddubsw|pmulhrsw|'
        # SSE4.1
        r'ptest|pmulld|pmuldq|pmin(s[bd]|u[wd])|pmax(s[bd]|u[wd])|pinsr[bdq]|pextr[bdq]|'
        r'pblendw|blendp[sd]|p?blendv[bp]?[sd]?|round[sp][sd]|dpp[sd]|insertps|extractps|'
        r'mpsadbw|phminposuw|movntdqa|pcmpeqq|pmovzx[bwd][wdq]|pmovsx[bwd][wdq]|packusdw|'
        # SSE4.2, POPCNT, CMPXCHG16B
        r'pcmpgtq|pcmp[ei]str[im]|crc32[bwlq]?|popcnt[wlq]?|cmpxchg16b'),
    'aarch64': re.compile(r'ld(add|clr|eor|set|smax|smin|umax|umin)[al]*[bh]?|'
                          r'st(add|clr|eor|set|smax|smin|umax|umin)l?[bh]?|casp?[al]*[bh]?|'
                          r'swp[al]*[bh]?'),
}
DPDK_PROFILE = 'bess'
STANDALONE_PLUGINS = ('standalone_pass', 'standalone_macswap',
                      'standalone_range_gate', 'standalone_flow_count',
                      'standalone_appliance', 'standalone_requests',
                      'standalone_rule_tables')
# Libraries a static bessd links in (D-217); a plugin must not load a shared
# copy of one bessd does not itself load (release-verify).
STATIC_RUNTIMES = ('librte_', 'libprotobuf', 'libutf8_', 'libabsl_', 'libglog', 'libgrpc')
LOCAL_JOB_CAP = 8


def host_arch():
    return platform.machine()


def cpu_floor(arch):
    if arch not in CPU_FLOOR:
        raise SystemExit(f'no CPU floor for {arch}: BESS builds on {", ".join(CPU_FLOOR)}')
    return CPU_FLOOR[arch]


def release_cpu(arch):
    return 'haswell' if arch == 'x86_64' else cpu_floor(arch)


def meson_options(s):
    options = [
        f'-Dcpu={s.cpu}',
        '-Daf_xdp=required',
        # release: -O3 and b_ndebug=if-release (NDEBUG), as shipped.
        '-Dbuildtype=release' if s.release_semantics else '-Dbuildtype=debugoptimized',
        '-Dbuild_sample_plugin=true',
        # build_benchmarks stays at its default (true): CI compiles the
        # benchmarks, so every other build of this profile must as well.
    ]
    if s.arch_generic:
        options.append('-Darch_generic=true')
    # The fuzz harnesses (M22, D-072): the gating gcc lane replays every
    # committed corpus through replay_main; the ASan lane links libFuzzer and
    # replays them under ASan and UBSan (suite `fuzz`, run by `meson test`).
    if s.name == 'gcc' or s.sanitize == 'address':
        options.append('-Dbuild_fuzzers=true')
    # The TransactionChannel USDT markers (-Dtransaction_trace, sys/sdt.h from
    # systemtap-sdt-dev) are off by default; the gating gcc lane builds and
    # tests with them so the traced build cannot rot unseen.
    if s.name == 'gcc':
        options.append('-Dtransaction_trace=true')
    if s.sanitize == 'address':
        # Benchmarks are timing code: built and run in the other lanes.
        options += ['-Db_sanitize=address,undefined', '-Db_lundef=false',
                    '-Dbuild_benchmarks=false']
    elif s.sanitize == 'thread':
        options += ['-Db_sanitize=thread', '-Db_lundef=false',
                    '-Dbuild_benchmarks=false',
                    f'-Dcpp_args={TSAN_DPDK_ARGS}', f'-Dc_args={TSAN_DPDK_ARGS}']
    return options


class Setup:
    def __init__(self, args):
        self.dry_run = args.dry_run
        self.in_ci = os.environ.get('GITHUB_ACTIONS') == 'true'
        self.notes = []
        self.tree_before = {}  # the tree as `all` found it; empty means "must be clean"
        self.arch = args.arch or host_arch()
        if self.arch != host_arch() and not (args.dry_run or args.step == 'info'):
            raise SystemExit(f'--arch {self.arch} on a {host_arch()} machine: only '
                             '--dry-run and info can show another architecture')
        release = args.step == 'release' or args.step.startswith('release-')
        self.cpu = release_cpu(self.arch) if release else cpu_floor(self.arch)
        self.arch_generic = args.arch_generic
        self.release_semantics = args.release_semantics
        self.sanitize = args.sanitize
        if self.release_semantics and self.sanitize:
            raise SystemExit('--release-semantics and --sanitize are separate lanes')
        family = args.compiler
        if args.cc or args.cxx:
            if not (args.cc and args.cxx and args.name):
                raise SystemExit('--cc, --cxx and --name go together')
            self.cc, self.cxx, self.name = args.cc, args.cxx, args.name
            self.family = 'clang' if 'clang' in args.cxx else 'gcc'
        else:
            if family is None:
                raise SystemExit('give --compiler gcc|clang (or --cc/--cxx/--name)')
            self.family = family
            pinned = PINS[family]
            if shutil.which(pinned[1]) and shutil.which(pinned[0]):
                self.cc, self.cxx = pinned
            else:
                self.cc, self.cxx = FALLBACK[family]
                self.notes.append(
                    f'CI uses {pinned[0]}/{pinned[1]}; they are not installed, '
                    f'so {self.cxx} ({self.version(self.cxx)}) is used instead. '
                    'A diagnostic that exists in only one compiler version can '
                    'still differ from CI.')
            self.name = args.name or (f'ci-{family}' + ('-generic' if self.arch_generic else '')
                                      + ('-standalone' if release else '')
                                      + ('-release' if self.release_semantics else '')
                                      + SANITIZERS.get(self.sanitize, ''))
        self.root = Path(args.root).resolve() if args.root else ROOT
        self.build_dir = self.root / 'build' / self.name
        self.stage = self.root / 'build' / f'stage-{self.name}'
        self.standalone = self.root / 'build' / f'standalone-{self.name}'
        self.sdk_client = self.root / 'build' / f'sdk-client-{self.name}'
        self.stage_pkgconfig = self.root / 'build' / f'stage-pkgconfig-{self.name}'
        self.bench_targets = args.bench_targets or []
        self.variant = self.name
        jobs = args.jobs or (4 if self.in_ci else min(LOCAL_JOB_CAP, os.cpu_count() or 1))
        if not self.in_ci and jobs > LOCAL_JOB_CAP:
            raise SystemExit(f'refusing --jobs {jobs}: local builds are capped at '
                             f'{LOCAL_JOB_CAP}')
        self.jobs = jobs
        launcher = ''
        # Local runs use ccache when installed; CI when the workflow restores
        # a cache directory (CCACHE_DIR). It does not change the generated code.
        if (not args.no_ccache and shutil.which('ccache')
                and (not self.in_ci or os.environ.get('CCACHE_DIR'))):
            launcher = 'ccache '
        self.env = os.environ.copy()
        self.env['CC'] = launcher + self.cc
        self.env['CXX'] = launcher + self.cxx
        self.env['CPU'] = self.cpu
        self.env['AF_XDP'] = 'required'

    @staticmethod
    def version(tool):
        try:
            out = subprocess.run([tool, '--version'], capture_output=True,
                                 text=True, check=True).stdout
            return out.splitlines()[0]
        except (OSError, subprocess.CalledProcessError):
            return 'not installed'

    def run(self, command, env=None, cwd=None, **kwargs):
        shown = ' '.join(str(c) for c in command)
        print(f'+ {shown}', flush=True)
        if self.dry_run:
            return subprocess.CompletedProcess(command, 0, '', '')
        return subprocess.run([str(c) for c in command], env=env or self.env,
                              cwd=cwd or self.root, check=True, **kwargs)

    def dpdk_pkgconfig(self):
        out = subprocess.run(
            [sys.executable, self.root / 'tools' / 'bootstrap_dpdk.py',
             '--variant', self.variant, '--print-pkg-config-path'],
            capture_output=True, text=True, check=True, env=self.env)
        return out.stdout.strip()

    def dpdk_libdir(self):
        if self.dry_run:
            return ''
        return subprocess.run(['pkg-config', '--variable=libdir', 'libdpdk'],
                              capture_output=True, text=True, check=True,
                              env=self.env_with_dpdk()).stdout.strip()

    def env_with_dpdk(self, *extra):
        env = self.env.copy()
        paths = [*extra, self.dpdk_pkgconfig()]
        if env.get('PKG_CONFIG_PATH'):
            paths.append(env['PKG_CONFIG_PATH'])
        env['PKG_CONFIG_PATH'] = os.pathsep.join(paths)
        return env


def step_bootstrap(s):
    s.run([sys.executable, s.root / 'tools' / 'bootstrap_dpdk.py',
           '--af-xdp', 'required', '--cpu', s.cpu, '--profile', DPDK_PROFILE,
           '--variant', s.variant, '-j', s.jobs])


def step_configure(s):
    command = ['meson', 'setup']
    if (s.build_dir / 'meson-private' / 'coredata.dat').exists():
        command.append('--reconfigure')
    command += [s.build_dir, *meson_options(s)]
    s.run(command, env=s.env_with_dpdk())


def step_build(s):
    s.run(['meson', 'compile', '-C', s.build_dir, '-j', s.jobs],
          env=s.env_with_dpdk())


def step_bench_build(s):
    """Configure and compile only the benchmark targets one run measures.

    The nightly benchmark workflow and its per-commit loop configure with this
    script's compiler and Meson options (the same authority as a lane) but
    compile the selected executable targets, not the whole tree:
    `tools/bench_trend.py targets` prints them. A target an older commit does
    not have (the commit predates that benchmark) is skipped with a warning:
    the run records fewer instances instead of losing the whole timeline.
    """
    step_configure(s)
    targets = list(s.bench_targets or ['benchmarks'])
    if s.bench_targets and not s.dry_run:
        targets_json = subprocess.run(
            ['meson', 'introspect', str(s.build_dir), '--targets'],
            capture_output=True, text=True, check=True, env=s.env_with_dpdk()).stdout
        known = {target['name'] for target in json.loads(targets_json)}
        present = [t for t in targets if t.rsplit('/', 1)[-1] in known]
        missing = sorted(set(targets) - set(present))
        if missing:
            print(f'bench-build: not defined by this commit: {", ".join(missing)}',
                  file=sys.stderr)
        targets = present
    if not targets:
        print('bench-build: no requested target exists in this commit')
        return
    s.run(['meson', 'compile', '-C', s.build_dir, '-j', s.jobs, *targets],
          env=s.env_with_dpdk())


def step_verify_dpdk(s):
    env = s.env_with_dpdk()
    if s.dry_run:
        print('+ pkg-config --variable=libdir libdpdk; test librte_net_af_xdp.{so,a}')
        return
    libdir = Path(subprocess.run(['pkg-config', '--variable=libdir', 'libdpdk'],
                                 capture_output=True, text=True, check=True,
                                 env=env).stdout.strip())
    for name in ('librte_net_af_xdp.so', 'librte_net_af_xdp.a'):
        if not (libdir / name).is_file():
            raise SystemExit(f'missing {libdir / name}')
    print('AF_XDP artifacts: present')


def step_layers(s):
    s.run([sys.executable, s.root / 'tools' / 'check_includes.py', '--self-test'])
    s.run([sys.executable, s.root / 'tools' / 'check_includes.py'])
    s.run([sys.executable, s.root / 'tools' / 'check_arch.py', '--self-test'])
    s.run([sys.executable, s.root / 'tools' / 'check_arch.py'])
    s.run([sys.executable, s.root / 'tools' / 'check_limits.py', '--self-test'])
    s.run([sys.executable, s.root / 'tools' / 'check_limits.py'])
    # Every test declares memory; scheduled declarations fit 2048 MiB at
    # -j1 and -j3 (not a gross cgroup cap; docs/testing.md#the-suite).
    # Read the configured build's test list.
    s.run([sys.executable, s.root / 'tools' / 'check_test_memory.py', '--self-test'])
    s.run([sys.executable, s.root / 'tools' / 'check_test_memory.py',
           '--build-dir', s.build_dir])
    # The local DPDK patch series (D-131): names, trailers, and that it
    # applies in order to a pristine extraction.
    s.run([sys.executable, s.root / 'tools' / 'bootstrap_dpdk.py', '--check-patches'])


def symbolizer():
    # Sanitizer reports name frames only through llvm-symbolizer, and the TSan
    # suppressions match on function names: without it they match nothing.
    for path in (shutil.which('llvm-symbolizer'), '/usr/lib/llvm-19/bin/llvm-symbolizer',
                 shutil.which('llvm-symbolizer-19')):
        if path and os.access(path, os.X_OK):
            return path
    raise SystemExit('llvm-symbolizer not found (env/install-deps.sh installs llvm-19)')


def step_test(s):
    if s.sanitize == 'address':
        # Every unit, architecture, plugin and fuzz-corpus test under ASan and
        # UBSan, halting on the first report. Explicit exclusions: benchmarks
        # (not built) and the daemon suite `live`
        # (bessd under ASan is not yet a supported mode; D-072).
        env = s.env_with_dpdk()
        env['ASAN_OPTIONS'] = ('detect_leaks=1:halt_on_error=1:abort_on_error=1'
                               ':external_symbolizer_path=' + symbolizer())
        # tools/lsan.supp suppresses one benign class of report: protobuf's
        # process-lifetime descriptor tables for a dlopen()ed plugin (D-142).
        # Leak suppressions are LSan's, and ASan rejects a file that has them
        # ("failed to parse suppressions"), so they go in LSAN_OPTIONS.
        env['LSAN_OPTIONS'] = ('suppressions=' + str(s.root / 'tools' / 'lsan.supp'))
        env['UBSAN_OPTIONS'] = 'halt_on_error=1:print_stacktrace=1:external_symbolizer_path=' + symbolizer()
        # The declarations are the uninstrumented builds' (the other lanes
        # hold every test to them); ASan's shadow and quarantine are its own,
        # so here each peak is recorded and printed, not failed on.
        env['BESS_TEST_MEM_MEASURE'] = '1'
        try:
            s.run(['meson', 'test', '-C', s.build_dir, '--no-rebuild', '--print-errorlogs',
                   '--no-suite', 'live',
                   '--timeout-multiplier', '6'], env=env)
        finally:
            print_test_peaks(s)
        return
    if s.sanitize == 'thread':
        step_test_tsan(s)
        return
    # Benchmarks are built in every lane but never run here: the benchmark
    # trend job (.github/workflows/nightly-bench.yml) owns the timings, and at
    # 0.001 s per case a push's run measured nothing anyway (their setup was
    # 80% of the test step). A local `test` still runs them, as it always has.
    skip = (['--no-suite', 'benchmarks']
            if os.environ.get('GITHUB_ACTIONS') == 'true' else [])
    try:
        s.run(['meson', 'test', '-C', s.build_dir, '--no-rebuild', '--print-errorlogs', *skip],
              env=s.env_with_dpdk())
    finally:
        print_test_peaks(s)


def print_test_peaks(s, build_dir=None):
    """Each test's declared memory and measured peak (tools/run_capped.py)."""
    if not s.dry_run:
        subprocess.run([sys.executable, s.root / 'tools' / 'check_test_memory.py',
                        '--peaks', build_dir or s.build_dir], cwd=s.root)


def step_test_tsan(s):
    env = s.env_with_dpdk()
    env['TSAN_OPTIONS'] = ('suppressions=' + str(s.root / 'tools/sanitizers/tsan.supp')
                           + ' halt_on_error=1 second_deadlock_stack=1'
                           + ' external_symbolizer_path=' + symbolizer())
    env['LD_LIBRARY_PATH'] = os.pathsep.join(
        filter(None, [s.dpdk_libdir(), env.get('LD_LIBRARY_PATH')]))
    tests = []
    for line in (s.root / 'tools/sanitizers/tsan_tests.txt').read_text().splitlines():
        line = line.split('#', 1)[0].strip()
        if line:
            name, *rest = line.split()
            tests.append((name, rest[0] if rest else '*'))
    s.run(['meson', 'compile', '-C', s.build_dir, '-j', s.jobs,
           *[f'core/{name}' for name, _ in tests]], env=env)
    # Each through tools/run_capped.py, as meson would run it, its peak
    # recorded: TSan's shadow memory is its own, so not held to the
    # uninstrumented builds' declarations (as the ASan lane).
    for name, test_filter in tests:
        s.run([sys.executable, s.root / 'tools' / 'run_capped.py',
               s.build_dir / 'core' / name, f'--gtest_filter={test_filter}'],
              env=dict(env, BESS_TEST_MEM_MEASURE='1'),
              cwd=s.build_dir / 'core')


def stage_install(s, env):
    """Installs the build into s.stage and points env's pkg-config at it.

    Returns the staged prefix (None in a dry run)."""
    # meson install never removes what an earlier install left: a header since
    # moved or dropped would still be checked (and fail, or pass) as installed.
    if not s.dry_run:
        shutil.rmtree(s.stage, ignore_errors=True)
    s.run(['meson', 'install', '-C', s.build_dir, '--destdir', s.stage], env=env)
    if s.dry_run:
        return None
    # The installed .pc files name the real prefix
    # (/usr/local). Consumers here must see the stage and nothing else: copies
    # whose prefix is the stage's, first on the path, so a BESS install already
    # on the machine cannot supply a header (its older Module layout once made
    # every installed-tree plugin corrupt bessd's heap on a developer machine)
    # or an archive.
    staged_pc = s.stage_pkgconfig
    staged_pc.mkdir(parents=True, exist_ok=True)
    stage_prefix = None
    for name in ('bess-dev.pc', 'bess-dev-static.pc', 'bess-sdk.pc'):
        pc = next(s.stage.rglob(name), None)
        if pc is None:
            raise SystemExit(f'{name} was not installed')
        text = pc.read_text()
        prefix = next((line.split('=', 1)[1] for line in text.splitlines()
                       if line.startswith('prefix=')), None)
        if prefix is None:
            raise SystemExit(f'{pc} has no prefix= line')
        stage_prefix = s.stage / prefix.lstrip('/')
        (staged_pc / name).write_text(
            text.replace(f'prefix={prefix}', f'prefix={stage_prefix}', 1))
    env['PKG_CONFIG_PATH'] = os.pathsep.join([str(staged_pc), env['PKG_CONFIG_PATH']])
    env['CXX'] = s.env['CXX']
    return stage_prefix


def build_standalone_plugins(s, env):
    """Builds examples/standalone_plugin against the staged bess-dev; returns the plugins."""
    # A fresh builddir: a configured one keeps the bess-dev it resolved before.
    shutil.rmtree(s.standalone, ignore_errors=True)
    s.run(['meson', 'setup', s.standalone, 'examples/standalone_plugin'], env=env)
    s.run(['meson', 'compile', '-C', s.standalone], env=env)
    plugins = []
    for plugin in STANDALONE_PLUGINS:
        so = s.standalone / f'lib{plugin}.so'
        if not so.is_file():
            raise SystemExit(f'{so} was not built')
        symbols = subprocess.run(['nm', '-D', '--defined-only', so],
                                 capture_output=True, text=True, check=True).stdout
        if 'bess_plugin_descriptor_v1' not in symbols:
            raise SystemExit(f'{so} does not export bess_plugin_descriptor_v1')
        plugins.append(so)
    return plugins


def step_verify_install(s):
    if s.sanitize:
        print('skipped: a sanitizer lane installs nothing (the gating lanes verify the install)')
        return
    env = s.env_with_dpdk()
    stage_prefix = stage_install(s, env)
    if s.dry_run:
        print('+ check installed headers, build standalone plugins, the SDK client and the static '
              'router, check bessd')
        return
    include = stage_prefix / 'include/bess'
    s.run([sys.executable, s.root / 'tools' / 'check_installed_headers.py',
           '--include-dir', include / 'core', '--march', s.cpu], env=env)
    build_standalone_plugins(s, env)
    # The C++ control SDK from its installed headers, archive and bess-sdk.pc.
    shutil.rmtree(s.sdk_client, ignore_errors=True)
    s.run(['meson', 'setup', s.sdk_client, 'examples/sdk_client'], env=env)
    s.run(['meson', 'compile', '-C', s.sdk_client], env=env)
    if not (s.sdk_client / 'list_resources').is_file():
        raise SystemExit(f'{s.sdk_client}/list_resources was not built')
    bessd = list(s.stage.glob('**/bin/bessd'))
    plugins = list(s.stage.glob('**/bess/modules/libsequential_update.so'))
    if len(bessd) != 1 or len(plugins) != 1 or not os.access(bessd[0], os.X_OK):
        raise SystemExit(f'unexpected install: bessd={bessd} plugins={plugins}')
    # The C++ bessctl: a symlink to bessd (D-120), which runs it.
    bessctl = list(s.stage.glob('**/bin/bessctl'))
    if len(bessctl) != 1 or not bessctl[0].is_symlink() or os.readlink(bessctl[0]) != 'bessd':
        raise SystemExit(f'unexpected install: bessctl={bessctl} (a symlink to bessd)')
    # bessd links DPDK's shared libraries except in a static build.
    s.run([bessctl[0], '--help'],
          env={**env, 'LD_LIBRARY_PATH': os.pathsep.join(
              filter(None, [s.dpdk_libdir(), env.get('LD_LIBRARY_PATH')]))})
    # No Python in the runtime install (D-135, D-140): the daemon, bessctl and
    # the shared data hold none, and the only .py that installs is the ops
    # tool dpdk-devbind.py (the bess-tools package).
    python_files = sorted(p.name for p in s.stage.rglob('*')
                          if p.suffix in ('.py', '.pyc') or p.name == '__pycache__')
    if python_files != ['dpdk-devbind.py']:
        raise SystemExit(f'install holds unexpected Python: {python_files}')
    # Release metadata (M26): the install says what it is made of.
    info_files = list(s.stage.glob('**/share/bess/build-info.json'))
    sbom_files = list(s.stage.glob('**/share/doc/bess/bess.spdx.json'))
    if len(info_files) != 1 or len(sbom_files) != 1:
        raise SystemExit(f'missing release metadata: {info_files} {sbom_files}')
    info = json.loads(info_files[0].read_text())
    for key in ('version', 'commit', 'plugin_api_version', 'compilers', 'options', 'dpdk',
                'dependencies'):
        if key not in info:
            raise SystemExit(f'build-info.json lacks {key}')
    if not isinstance(info['plugin_api_version'], int) or not info['dpdk'].get('sha256') \
            or not isinstance(info['dpdk'].get('patches'), list):
        raise SystemExit(f"build-info.json is incomplete: plugin_api_version="
                         f"{info['plugin_api_version']!r} dpdk={info['dpdk']!r}")
    if os.environ.get('GITHUB_ACTIONS') and info['commit'] == 'unknown':
        raise SystemExit('build-info.json has no commit in a git checkout (git failed?)')
    sbom = json.loads(sbom_files[0].read_text())
    if sbom.get('spdxVersion') != 'SPDX-2.3' or not any(
            p['name'] == 'dpdk' and p.get('checksums') for p in sbom.get('packages', [])):
        raise SystemExit('bess.spdx.json is not an SPDX 2.3 document with the DPDK pin')
    # The installed-tree plugins load into the staged bessd and move packets,
    # driven through the C++ SDK (M23; tests/live/standalone_plugins_test.cc).
    def check_plugins(plugin_dir, test):
        s.run([s.build_dir / 'tests' / 'live' / 'live_standalone_plugins',
               f'--gtest_filter=StandalonePlugins.{test}'],
              env={**env, 'BESSD': str(bessd[0]), 'BESS_PLUGIN_DIR': str(plugin_dir),
                   # bessd links DPDK's shared libraries, which are not installed
                   'LD_LIBRARY_PATH': os.pathsep.join(
                       filter(None, [s.dpdk_libdir(), env.get('LD_LIBRARY_PATH')]))})
    check_plugins(s.standalone, 'ConformancePlugins')
    # The reference appliances (M24), built from the installed tree as plugins;
    # their graph path moves packets and their direct path passes self_test.
    appliances = s.root / 'build' / f'appliances-{s.name}'
    shutil.rmtree(appliances, ignore_errors=True)
    s.run(['meson', 'setup', appliances, 'examples/appliances'], env=env)
    s.run(['meson', 'compile', '-C', appliances], env=env)
    check_plugins(appliances, 'Appliances*')
    # A third-party library on the installed primitives, built and tested
    # without bessd (M23, persona E).
    battery = s.root / 'build' / f'battery-{s.name}'
    shutil.rmtree(battery, ignore_errors=True)
    s.run(['meson', 'setup', battery, 'examples/sdk_battery'], env=env)
    # Their own projects, so the wrapper is given here: each test declares
    # its memory (BESS_TEST_MEM_MB) and runs under tools/run_capped.py.
    capped = ['--wrapper', str(s.root / 'tools' / 'run_capped.py')]
    s.run(['meson', 'test', '-C', battery, '--print-errorlogs', *capped], env=env)
    print_test_peaks(s, battery)
    # R1's application as a program without bessd, linked from the installed
    # route, dataplane and RCU archives and DPDK (D-095); it forwards a frame.
    static_router = s.root / 'build' / f'static-router-{s.name}'
    shutil.rmtree(static_router, ignore_errors=True)
    s.run(['meson', 'setup', static_router, 'examples/static_router'], env=env)
    s.run(['meson', 'test', '-C', static_router, '--print-errorlogs', *capped],
          env={**env, 'LD_LIBRARY_PATH': os.pathsep.join(
              filter(None, [s.dpdk_libdir(), env.get('LD_LIBRARY_PATH')]))})
    print_test_peaks(s, static_router)
    # API samples, one per public library, compiled from the install (M23).
    samples = s.root / 'build' / f'samples-{s.name}'
    shutil.rmtree(samples, ignore_errors=True)
    s.run(['meson', 'setup', samples, 'examples/sdk_samples'], env=env)
    s.run(['meson', 'compile', '-C', samples], env=env)


def tree_state(root=ROOT):
    """{path: content hash} of every modified or untracked non-ignored file."""
    out = subprocess.run(
        ['git', 'status', '--porcelain=v1', '-z', '--untracked-files=all'],
        cwd=root, capture_output=True, check=True).stdout.decode()
    state = {}
    fields = out.split('\0')
    i = 0
    while i < len(fields):
        entry = fields[i]
        i += 1
        if not entry:
            continue
        path = entry[3:]
        if entry[0] in 'RC':
            i += 1  # the origin path of a rename or copy follows
        file = root / path
        state[path] = (hashlib.sha256(file.read_bytes()).hexdigest()
                       if file.is_file() else 'absent')
    return state


def step_clean_tree(s):
    if s.dry_run:
        print('+ git status --porcelain (fails if the build changed the source tree)')
        return
    now = tree_state(s.root)
    changed = {path for path in now.keys() | s.tree_before.keys()
               if now.get(path) != s.tree_before.get(path)}
    if changed:
        listing = '\n'.join(f'  {path}' for path in sorted(changed))
        raise SystemExit(
            'the source tree differs from how the run found it (alone: from HEAD); '
            'a build and its tests must write only to the build directory. Fix '
            'the rule that wrote these, or ignore the generated file:\n' + listing)
    print('source tree unchanged')


def step_tidy(s):
    # The curated clang-tidy gate (D-072) needs a clang compile database: it
    # runs in the clang ASan lane, the one clang build with every library.
    if s.sanitize != 'address':
        print('skipped: clang-tidy runs in the clang-asan lane')
        return
    s.run([sys.executable, s.root / 'tools' / 'check_tidy.py', '--self-test'])
    files = []
    changed = pull_request_changes(s.root)
    if changed is not None:
        if any(path.endswith(('.h', '.hh', '.hpp')) for path in changed) or any(
                Path(path).name in ('meson.build', '.clang-tidy', 'tidy_baseline.json',
                                    'check_tidy.py') for path in changed):
            print('tidy: a header or the tidy configuration changed: every source')
        else:
            sources = [path for path in changed if path.endswith(('.cc', '.cpp'))]
            if not sources:
                print('skipped: the pull request changes no C++ source')
                return
            print(f'tidy: the {len(sources)} changed source(s) only (pushes check all)')
            files = ['--files', '|'.join(re.escape(path) + '$' for path in sources)]
    s.run([sys.executable, s.root / 'tools' / 'check_tidy.py', '--build-dir', s.build_dir,
           '--jobs', s.jobs, '--strict', *files], env=s.env_with_dpdk())


def pull_request_changes(root=ROOT):
    """The files a pull request changes, or None outside one. CI checks out
    the merge commit, whose first parent is the base branch tip."""
    if os.environ.get('GITHUB_EVENT_NAME') != 'pull_request':
        return None
    out = subprocess.run(['git', 'diff', '--name-only', 'HEAD^1', 'HEAD'], cwd=root,
                         capture_output=True, text=True)
    if out.returncode != 0:
        # stderr: the Lanes step writes stdout to $GITHUB_OUTPUT.
        print('could not list the pull request\'s changes; checking everything',
              file=sys.stderr)
        return None
    return [line for line in out.stdout.splitlines() if line]


# What the C++ build compiles or is configured by: a pull request changing
# none of these cannot change a C++ lane's result.
CXX_SUFFIXES = ('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.inc', '.proto')
CXX_NAMES = ('meson.build', 'meson.options', 'meson_options.txt')
CXX_PREFIXES = ('deps/', 'env/', 'tools/ci_profile.py', '.github/workflows/ci.yml')


def changes_cxx(changed):
    """Whether a pull request's changed files (None: unknown) touch CXX_INPUTS;
    unknown counts as changed."""
    return changed is None or any(
        path.endswith(CXX_SUFFIXES) or Path(path).name in CXX_NAMES
        or path.startswith(CXX_PREFIXES) for path in changed)


STEPS = [
    ('bootstrap', step_bootstrap),
    ('configure', step_configure),
    ('build', step_build),
    ('verify-dpdk', step_verify_dpdk),
    ('layers', step_layers),
    ('tidy', step_tidy),
    ('test', step_test),
    ('verify-install', step_verify_install),
    ('clean-tree', step_clean_tree),
]

# Report-only live performance (tests/perf/live_perf, D-092, D-138): the
# lane's own build, one round of every F and M test on two runner CPUs, saved
# for the workflow to upload. A shared runner is no isolated machine, so the
# result is a trend to compare between runs (the artifacts), never a gate. Not
# in `all`.
def step_live_perf(s):
    out = s.build_dir / 'live-perf.json'
    cmd = [s.build_dir / 'tests' / 'perf' / 'live_perf', '--build', 'current',
           '--rounds', '1', '--cpu', '2,3', '--save', out]
    env = dict(s.env_with_dpdk(), BESS_DPDK_LIB=str(s.dpdk_libdir()))
    if s.dry_run:
        print('+ ' + ' '.join(str(c) for c in cmd))
        return
    result = subprocess.run([str(c) for c in cmd], env=env, cwd=s.root)
    if result.returncode != 0:
        print(f'live-perf: exited {result.returncode} (report-only, not a failure)')


EXTRA_STEPS = [('live-perf', step_live_perf), ('bench-build', step_bench_build)]


# The packaging job (package-release in ci.yml): a static standalone bessd
# built with the gating gcc compiler, the release CPU target, and the `full`
# DPDK profile. No benchmarks or sample plugin; not part of `all`.
def release_meson_options(s):
    return [
        f'-Dcpu={s.cpu}',
        '-Dbuildtype=release',
        '-Dstatic_binary=standalone',
        '-Daf_xdp=required',
        '-Dbuild_benchmarks=false',
        '-Dbuild_sample_plugin=false',
        # `meson install` (package_release.py deb) builds every default
        # target: the release ships no tests, so it builds none (GCC 14 at -O3
        # flagged false bounds in test code under -Werror).
        '-Dbuild_tests=false',
    ]


def step_release_bootstrap(s):
    s.run([sys.executable, s.root / 'tools' / 'bootstrap_dpdk.py',
           '--af-xdp', 'required', '--cpu', s.cpu, '--profile', 'full',
           '--variant', s.variant, '-j', s.jobs])


def step_release_configure(s):
    command = ['meson', 'setup']
    if (s.build_dir / 'meson-private' / 'coredata.dat').exists():
        command.append('--reconfigure')
    command += [s.build_dir, *release_meson_options(s)]
    s.run(command, env=s.env_with_dpdk())


def step_release_build(s):
    # The shipped executable and its bessctl symlink (D-120): `meson install`
    # (package_release.py) links the rest, but bessd is what a static build
    # can fail to link.
    s.run(['meson', 'compile', '-C', s.build_dir, '-j', s.jobs, 'core/bessd', 'bessctl/bessctl'],
          env=s.env_with_dpdk())


def step_release_verify(s):
    bessd = s.build_dir / 'core' / 'bessd'
    bessctl = s.build_dir / 'bessctl' / 'bessctl'
    if s.dry_run:
        print(f'+ ldd {bessd} must name no librte_* and no libbess-sdk')
        print(f'+ {bessctl} must be a symlink to {bessd} and run')
        print('+ meson install to the stage; standalone plugins built from its bess-dev must '
              'need no library bessd links statically (DPDK, protobuf, glog, ...) and resolve '
              'every import from bessd, its libraries or their own')
        return
    if not bessd.is_file():
        raise SystemExit(f'{bessd} was not built')
    linked = subprocess.run(['ldd', bessd], capture_output=True, text=True).stdout
    dynamic_dpdk = [l for l in linked.splitlines() if 'librte' in l.lower()]
    if dynamic_dpdk:
        raise SystemExit('bessd has unexpected dynamic DPDK dependencies:\n'
                         + '\n'.join(dynamic_dpdk))
    print('bessd links no dynamic DPDK library')
    # bessctl is bessd (D-120): the client and the SDK are linked in, not
    # loaded from libbess-sdk, and it runs under the name it ships as.
    sdk = [l for l in linked.splitlines() if 'libbess-sdk' in l]
    if sdk:
        raise SystemExit('bessd loads the SDK library:\n' + '\n'.join(sdk))
    if not bessctl.is_symlink() or bessctl.resolve() != bessd.resolve():
        raise SystemExit(f'{bessctl} is not a symlink to {bessd}')
    s.run([bessctl, '--help'], env=s.env_with_dpdk())
    print('bessctl is bessd, with the SDK linked in, and runs')
    # A plugin for this bessd resolves what bessd links statically from it
    # (-rdynamic, D-217): a shared copy it also loaded would run its
    # registrations a second time (DPDK's constructors panic at dlopen, a second
    # protobuf runtime aborts), and a symbol bessd lacks would fail the dlopen.
    env = s.env_with_dpdk()
    stage_install(s, env)
    defined = {}

    def exports(path):
        if path not in defined:
            defined[path] = {line.split()[-1].split('@')[0] for line in subprocess.run(
                ['nm', '-D', '--defined-only', path], capture_output=True, text=True,
                check=True).stdout.splitlines()}
        return defined[path]

    def loads(path):
        listing = subprocess.run(['ldd', path], capture_output=True, text=True,
                                 check=True).stdout
        if 'not found' in listing:
            raise SystemExit(f'{path} needs a library that is not found:\n{listing}')
        return [token for token in listing.split() if token.startswith('/')]

    def needed(path):
        return re.findall(r'\(NEEDED\).*\[([^]]+)\]', subprocess.run(
            ['readelf', '-d', path], capture_output=True, text=True, check=True).stdout)

    scope = [bessd, *loads(bessd)]
    bessd_loads = {Path(path).name for path in scope}
    for so in build_standalone_plugins(s, env):
        doubled = [lib for lib in needed(so)
                   if lib.startswith(STATIC_RUNTIMES) and lib not in bessd_loads]
        if doubled:
            raise SystemExit(f'{so} links shared copies of libraries bessd links statically: '
                             f'{doubled}')
        available = set().union(*(exports(path) for path in scope + loads(so)))
        undefined = {fields[-1].split('@')[0] for fields in map(str.split, subprocess.run(
            ['nm', '-D', '--undefined-only', so], capture_output=True, text=True,
            check=True).stdout.splitlines()) if fields[-2] == 'U'}
        missing = sorted(undefined - available)
        if missing:
            raise SystemExit(f'{so} imports symbols neither bessd nor a library resolves: '
                             f'{missing}')
    print('the standalone plugins link no second copy of what bessd links statically and '
          'resolve every import')


def client_build_dir(s):
    return s.root / 'build' / f'client-{s.name}'


def step_release_client(s):
    """The standalone bessctl for the release (D-136): one file, base ISA."""
    build = client_build_dir(s)
    options = [o for o in release_meson_options(s) if not o.startswith('-Dcpu=')]
    command = ['meson', 'setup']
    if (build / 'meson-private' / 'coredata.dat').exists():
        command.append('--reconfigure')
    env = s.env_with_dpdk()
    # grpc.pc links -lcares; Debian and Ubuntu name the archive
    # libcares_static.a, so a static lookup of libcares.a falls back to the
    # shared library. A directory first on the compiler's search path names it
    # libcares.a.
    libs = build.parent / f'{build.name}-libs'
    if s.dry_run:
        print(f'+ ln -sf $({s.cxx} -print-file-name=libcares_static.a) {libs}/libcares.a '
              f'(when it exists); LIBRARY_PATH={libs}:$LIBRARY_PATH for the next two commands')
    else:
        cares = subprocess.run([s.cxx, '-print-file-name=libcares_static.a'],
                               capture_output=True, text=True, check=True).stdout.strip()
        if os.path.isabs(cares):
            libs.mkdir(parents=True, exist_ok=True)
            (libs / 'libcares.a').unlink(missing_ok=True)
            (libs / 'libcares.a').symlink_to(cares)
            env['LIBRARY_PATH'] = os.pathsep.join(filter(None, [str(libs),
                                                                env.get('LIBRARY_PATH')]))
    s.run(command + [build, *options, f'-Dcpu={CLIENT_ISA[s.arch]}'], env=env)
    s.run(['meson', 'compile', '-C', build, '-j', s.jobs, 'bessctl/bessctl-standalone'], env=env)
    client = build / 'bessctl' / 'bessctl-standalone'
    if s.dry_run:
        print(f'+ BESS objects in {build}: no instruction above -march={CLIENT_ISA[s.arch]}; '
              f'ldd {client}: glibc only; {client} --help must run')
        return
    above = ABOVE_CLIENT_ISA[s.arch]
    objects = sorted(build.rglob('*.o'))
    if not objects:
        raise SystemExit(f'no objects under {build}')
    for obj in objects:
        listing = subprocess.run(['objdump', '-d', '--no-show-raw-insn', obj], capture_output=True,
                                 text=True, check=True).stdout
        for line in listing.splitlines():
            fields = line.split('\t')
            if len(fields) > 1 and fields[1].split() and above.fullmatch(fields[1].split()[0]):
                raise SystemExit(f'{obj}: {line.strip()} is above -march={CLIENT_ISA[s.arch]}')
    linked = subprocess.run(['ldd', client], capture_output=True, text=True,
                            check=True).stdout.splitlines()
    extra = [l.strip() for l in linked
             if l.strip() and not any(g in l for g in CLIENT_SHARED_OBJECTS)]
    if extra:
        raise SystemExit(f'{client} loads more than glibc:\n' + '\n'.join(extra))
    # The oldest glibc it runs on: the newest symbol version it binds.
    dynamic = subprocess.run(['objdump', '-T', client], capture_output=True, text=True,
                             check=True).stdout
    glibc = max((tuple(int(p) for p in v.split('.'))
                 for v in re.findall(r'GLIBC_(\d+(?:\.\d+)+)', dynamic)), default=())
    # No DPDK environment: the client needs none.
    s.run([client, '--help'], stdout=subprocess.DEVNULL)
    print(f'{client}: {len(objects)} BESS objects at -march={CLIENT_ISA[s.arch]} or below; '
          f'loads glibc (>= {".".join(map(str, glibc))}) only; runs')


RELEASE_STEPS = [
    ('release-bootstrap', step_release_bootstrap),
    ('release-configure', step_release_configure),
    ('release-build', step_release_build),
    ('release-verify', step_release_verify),
    ('release-client', step_release_client),
]


def info(s):
    print(f'lane            {s.name} ({s.family})')
    print(f'compiler        {s.cxx}: {s.version(s.cxx)}')
    print(f'                {s.cc}: {s.version(s.cc)}')
    print(f'architecture    {s.arch}, cpu floor {s.cpu}'
          + (', BESS_ARCH_GENERIC' if s.arch_generic else '')
          + (', release semantics (-O3, NDEBUG)' if s.release_semantics else '')
          + (f', sanitizer {s.sanitize}' if s.sanitize else ''))
    print(f'build dir       {s.build_dir}')
    print(f'DPDK            profile {DPDK_PROFILE}, cpu {s.cpu}, variant {s.variant}')
    print(f'meson options   {" ".join(meson_options(s))}'
          + ('' if s.sanitize else ' (benchmarks on, default)'))
    print(f'jobs            {s.jobs}')
    divergences = list(s.notes)
    try:
        huge = int(Path('/proc/sys/vm/nr_hugepages').read_text())
    except OSError:
        huge = 0
    if huge < 512 and not s.in_ci:
        divergences.append(f'{huge} hugepages reserved (CI reserves 512); tests '
                           'run in the no-hugepage mode')
    print('divergences from CI:' + ('' if divergences else ' none'))
    for d in divergences:
        print(f'  - {d}')


def ci_lanes(event, changed=None):
    """The build-and-test matrix for a GitHub event, as the workflow's
    `matrix=` output. `changed` is a pull request's changed files (None:
    unknown)."""
    def runs(lane):
        if event != 'pull_request':
            return True
        if lane.get('push_only'):
            return False
        return not lane.get('cxx_pull_requests') or changes_cxx(changed)
    include = [{k: v for k, v in lane.items() if k not in ('push_only', 'cxx_pull_requests')}
               for lane in LANES if runs(lane)]
    for lane in include:
        lane.setdefault('lane_args', '')
        lane.setdefault('experimental', False)
    return 'matrix=' + json.dumps({'include': include}, separators=(',', ':'))


def check_pins():
    lanes = {m['name']: (m['cc'], m['cxx']) for m in LANES}
    gating = {m['name'] for m in LANES if not m.get('experimental')}
    bad = []
    for family, pair in PINS.items():
        if family not in gating or lanes[family] != pair:
            bad.append(f'{family}: PINS has {pair}, the gating lane has '
                       f'{lanes.get(family) if family in gating else None}')
        for suffix in LANE_SUFFIXES:
            name = family + suffix
            if name in lanes and lanes[name] != pair:
                bad.append(f'{name}: PINS has {pair}, the lane has {lanes[name]}')
    known = {family + suffix for family in PINS for suffix in ('',) + LANE_SUFFIXES}
    extra = gating - known
    if extra:
        bad.append(f'gating lanes without a pin: {sorted(extra)}')
    if bad:
        raise SystemExit('LANES and PINS disagree:\n  ' + '\n  '.join(bad))
    pinned = sorted(lanes.keys() & known)
    print('pins match the CI lanes:', ', '.join(pinned),
          f'(gating: {", ".join(sorted(gating))})')


def check_cpu(arch):
    """Fail unless this machine's CPU has the architecture's floor."""
    cpu = cpu_floor(arch)
    prefix = '::error::' if os.environ.get('GITHUB_ACTIONS') == 'true' else ''
    if arch == 'x86_64':
        # glibc's loader lists the x86-64 ISA levels and which this CPU has.
        out = subprocess.run(['/lib64/ld-linux-x86-64.so.2', '--help'],
                             capture_output=True, text=True, check=True).stdout
        print('\n'.join(l for l in out.splitlines() if 'x86-64-v' in l))
        if f'{cpu} (supported' not in out:
            raise SystemExit(f'{prefix}this CPU does not support {cpu}')
    else:
        # glibc has no ISA levels for aarch64; the kernel lists the features.
        features = set()
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.startswith('Features'):
                features = set(line.split(':', 1)[1].split())
                break
        print('Features:', ' '.join(sorted(features)))
        missing = [f for f in ARM64_FLOOR_FEATURES if f not in features]
        if missing:
            raise SystemExit(f'{prefix}this CPU lacks {" ".join(missing)}, '
                             f'which {cpu} needs')
    print(f'this CPU supports the {arch} floor {cpu}')


def check_release_cpu(arch):
    check_cpu(arch)
    if arch != 'x86_64':
        return
    flags = next((line.split(':', 1)[1].split()
                  for line in Path('/proc/cpuinfo').read_text().splitlines()
                  if line.startswith('flags')), [])
    missing = [flag for flag in HASWELL_FEATURES if flag not in flags]
    if missing:
        prefix = '::error::' if os.environ.get('GITHUB_ACTIONS') == 'true' else ''
        raise SystemExit(f'{prefix}this CPU lacks {", ".join(missing)}, which haswell needs')
    print('this CPU supports the GCC 14 haswell release target')


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('step', choices=[n for n, _ in STEPS + RELEASE_STEPS + EXTRA_STEPS]
                        + ['all', 'release', 'info', 'check-pins', 'check-cpu',
                           'check-release-cpu', 'cpu', 'release-cpu', 'lanes'])
    parser.add_argument('--compiler', choices=sorted(PINS))
    parser.add_argument('--cc')
    parser.add_argument('--cxx')
    parser.add_argument('--name', help='lane name (build/<name>)')
    parser.add_argument('--root',
                        help='working tree to configure and build (default: the one '
                             'containing this script); bench-build uses it to drive a '
                             'per-commit benchmark loop from a stable copy of the tool')
    parser.add_argument('--bench-targets', nargs='+',
                        help='bench-build: Meson target names (default: the whole '
                             'benchmarks run_target)')
    parser.add_argument('--arch', choices=sorted(CPU_FLOOR),
                        help='show another architecture (only with --dry-run or info)')
    parser.add_argument('--arch-generic', action='store_true',
                        help='configure -Darch_generic=true (the gcc-generic lane)')
    parser.add_argument('--release-semantics', action='store_true',
                        help='build and test as a release ships: -Dbuildtype=release '
                        '(-O3, NDEBUG; the gcc-release lane)')
    parser.add_argument('--sanitize', choices=sorted(SANITIZERS),
                        help='a sanitizer lane: address (ASan+UBSan) or thread (TSan)')
    parser.add_argument('--jobs', type=int)
    parser.add_argument('--no-ccache', action='store_true',
                        help='ccache is used when installed (CI: when CCACHE_DIR is set); it does not '
                        'change the generated code')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--event', help='lanes: the GitHub event (pull_request, push)')
    args = parser.parse_args()
    if args.step == 'lanes':
        print(ci_lanes(args.event, pull_request_changes()))
        return 0
    if args.step == 'check-pins':
        check_pins()
        return 0
    if args.step == 'cpu':
        print(cpu_floor(args.arch or host_arch()))
        return 0
    if args.step == 'release-cpu':
        print(release_cpu(args.arch or host_arch()))
        return 0
    if args.step == 'check-release-cpu':
        check_release_cpu(host_arch())
        return 0
    if args.step == 'check-cpu':
        check_cpu(host_arch())
        return 0
    s = Setup(args)
    for note in s.notes:
        print(f'NOTE: {note}', file=sys.stderr)
    if args.step == 'info':
        info(s)
        return 0
    if args.step == 'all' and not args.dry_run:
        s.tree_before = tree_state(s.root)
    if args.step == 'release':
        s.run([sys.executable, s.root / 'tools' / 'ci_profile.py', 'check-release-cpu'])
    groups = {'all': STEPS, 'release': RELEASE_STEPS}
    for name, function in STEPS + RELEASE_STEPS + EXTRA_STEPS:
        if args.step == name or name in [n for n, _ in groups.get(args.step, [])]:
            print(f'== {name}', flush=True)
            function(s)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
