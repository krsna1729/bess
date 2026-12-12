[![CI](https://github.com/krsna1729/bess/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/krsna1729/bess/actions/workflows/ci.yml)

## BESS (Berkeley Extensible Software Switch)

BESS (formerly known as [SoftNIC](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2015/EECS-2015-155.html)) is a modular framework for software switches. BESS itself is *not* a virtual switch; it is neither pre-configured nor hardcoded to provide particular functionality, such as Ethernet bridging or OpenFlow-driven switching. Instead, you (or an external controller) can *configure* your own packet processing datapath by composing small "modules". While the basic concept is similar to [Click](http://read.cs.ucla.edu/click/click), BESS does not sacrifice performance for programmability.

BESS was created by Sangjin Han and is developed at the University of California, Berkeley and at Nefeli Networks. [Contributors to BESS](https://github.com/NetSys/bess/blob/master/CONTRIBUTING.md) include students, researchers, and developers who care about networking with high performance and high customizability. BESS is open-source under a BSD license.

## Quickstart on Ubuntu 24.04

Choose a tag on [GitHub Releases](https://github.com/krsna1729/bess/releases).
If there is no tagged release yet, [build from source](#build-with-meson).
Official Linux amd64 daemon packages, tarballs and images target GCC's
`-march=haswell` (Haswell-class CPUs and compatible newer CPUs). The arm64
daemon still requires Armv8.2-A. On amd64, check from the host or guest where
the daemon will run, before starting it:

```bash
/lib64/ld-linux-x86-64.so.2 --help | grep -F 'x86-64-v3 (supported'
awk -F: '/^flags[[:space:]]*:/ {
    for (i = 1; i <= split($2, flags, " "); i++) have[flags[i]] = 1
    n = split("fsgsbase pclmulqdq rdrand xsave xsaveopt", needed, " ")
    for (i = 1; i <= n; i++)
        if (!(needed[i] in have)) { print "Missing: " needed[i]; missing = 1 }
    found = 1; exit
} END { exit !found || missing }' /proc/cpuinfo
```

Both commands must succeed. The GCC 14 target does not require AES or TSX.
If either check fails, [build from source for an older CPU](#older-amd64-cpus).
The separate `bessctl-<tag>-linux-x86_64` download uses the base x86-64 ISA;
the `bessctl` bundled with the daemon shares its CPU requirements.

For this example, use a machine with at least two available CPUs on one
NUMA node and no other BESS daemon on port 10514. No NIC binding, hugepage
setup or Python installation is needed.

With `curl` and [Cosign 3](https://docs.sigstore.dev/cosign/system_config/installation/)
installed, run the following in an empty directory, replacing `vX.Y.Z`
with the release tag:

```bash
tag=vX.Y.Z
verify_asset() {
    local asset="$1" base="https://github.com/krsna1729/bess/releases/download/$tag"
    curl --fail-early -fLS -O "$base/$asset" -O "$base/$asset.sigstore.json" &&
    cosign verify-blob --bundle "$asset.sigstore.json" \
        --certificate-identity "https://github.com/krsna1729/bess/.github/workflows/ci.yml@refs/tags/$tag" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com "$asset"
}
deb="bess_${tag#v}_$(dpkg --print-architecture).deb"
verify_asset "$deb" && sudo apt install "./$deb"
```

Run the daemon in the foreground using ordinary memory:

```bash
bessd -f --mem_backing=normal --skip_root_check
```

In another terminal, apply the installed sample, start its synthetic traffic,
and inspect the pipeline. Stop the daemon with Ctrl-C in the first terminal.

```bash
bessctl apply /usr/local/share/bess/conf/samples/exactmatch.yaml &&
bessctl resume &&
bessctl get -o yaml
```

Other assets on the same release:

- `bess-<tag>-linux-<machine>.tar.gz` (and its `.sha256`): relocatable `bin/` and `share/bess/`.
  Install the runtime libraries with `sudo bash env/install-deps.sh runtime`
  from the matching source tag, then use the same commands with paths relative
  to the extracted directory.
- `bess-image-<tag>-<machine>.tar.gz`: Docker image archive (`docker load -i`).
- `bessctl-<tag>-linux-<machine>`: standalone controller for Linux with
  glibc 2.38 or newer (`chmod +x` after verifying); see the
  [remote control settings](docs/running-in-containers.md).
- `bess-tools`, `bess-dev` and `bess-sdk` Debian packages: DPDK device tool,
  plugin development files and C++ control SDK, respectively.
- `bess_sdk-<version>-py3-none-any.whl`: optional [Python control SDK](sdk/python/README.md).

`<machine>` is `x86_64` or `aarch64`. Each asset has its own Sigstore bundle;
each architecture also has a signed `SHA256SUMS-<machine>` manifest.
Verify the manifest signature first if using it for bulk `sha256sum -c`
verification. See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## Build with Meson

The supported developer build uses Meson and Ninja.  DPDK is pinned in
`deps/dpdk.json`; the bootstrap helper verifies its SHA256 before extracting
or building it, then applies the local patches in `deps/dpdk-patches/`, if any
(D-131; see the README there).

```bash
sudo bash env/install-deps.sh runtime
sudo bash env/install-deps.sh build
tools/bootstrap_dpdk.py --af-xdp auto --cpu x86-64-v3   # aarch64: --cpu armv8.2-a
export PKG_CONFIG_PATH="$(tools/bootstrap_dpdk.py --print-pkg-config-path):${PKG_CONFIG_PATH}"
meson setup build-meson -Dcpu=x86-64-v3 -Daf_xdp=auto   # aarch64: -Dcpu=armv8.2-a
meson compile -C build-meson -j4
meson test -C build-meson --no-rebuild --print-errorlogs
```
Routine compilation is incremental. Meson's `-j4` caps each invocation at four
workers. Locally, run GCC and Clang builds sequentially because Meson does not
coordinate separate build directories. GitHub Actions schedules its compiler
matrix according to hosted-worker capacity. Use a fresh build directory for
release verification instead of cleaning the day-to-day build.

CI uses `--af-xdp required`; this checks the libxdp/libbpf development
packages, headers, and DPDK `net_af_xdp` shared and static artifacts.  Use
`-Daf_xdp=required` locally for the same check.  `-Dcpu` is passed as
`-march=<cpu>` on x86_64 and aarch64. `native` is the default; for
distributable builds use the CI floor of the architecture: `x86-64-v3` (AVX2,
BMI1/2) or `armv8.2-a` (LSE atomics, CRC32; Neoverse N1 and newer).
`-Dcpu=` (empty) passes no `-march`. BESS's ISA comes from this option alone:
the `-march`/`-mcpu`/`-m*` flags in DPDK's pkg-config cflags are dropped, and
`bess-dev.pc` gives plugins bessd's `-march`. `tools/bootstrap_dpdk.py --cpu`
builds DPDK for the same floor (on aarch64 DPDK's generic arm64 target).
`-Dtune=<name>` passes `-mtune=<name>` (the scheduling model, not the ISA:
plugins do not inherit it). The default, empty, passes none: GCC tunes
`-march=x86-64-v3` for `generic`, Clang for Haswell, and `-march=native`
tunes for the build machine. Releases keep the default; D-127 has the
measurements behind that.
`-Darch_generic=true` makes `core/arch/` and the owner kernel files use their
portable code paths instead of x86/arm64 intrinsics and asm, to build and test
on x86 what other architectures run. Architecture-specific code belongs in
`core/arch/` (the platform layer and shared primitives) or in the owner's
`<owner>_kernels.h`/`.cc` next to the module or library that uses it, which
tests ISA features only through `arch/cpu.h`'s `BESS_ARCH_*` macros and keeps
a portable branch (D-190, `tools/check_arch.py`). For benchmarking, see
[docs/benchmarking.md](docs/benchmarking.md). Every fixed limit (gates,
workers, fields, masks, table sizes) and what happens past it is in
[docs/limits.md](docs/limits.md); `tools/check_limits.py` keeps it complete.
Before you change code, read [docs/engineering-guide.md](docs/engineering-guide.md):
the packet-safety, layering, performance and change rules that review checks.
DPDK is consumed through `pkg-config` and is dynamically linked by default.
Use `-Ddpdk_link=static` only when a static DPDK link is intentional.

### Older amd64 CPUs

For an older host that supports x86-64-v2 (including SSE4.2), build both
DPDK and BESS for `-march=x86-64-v2`. Install the source build prerequisites
above first. Use a separate DPDK variant and build directory so the build
never picks up a DPDK library compiled for a newer CPU:

```bash
tools/bootstrap_dpdk.py --af-xdp auto --cpu x86-64-v2 --variant x86-64-v2 --jobs 2
export PKG_CONFIG_PATH="$(tools/bootstrap_dpdk.py --variant x86-64-v2 --print-pkg-config-path)${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
meson setup build/x86-64-v2 -Dcpu=x86-64-v2 -Daf_xdp=auto -Dbuildtype=release
meson compile -C build/x86-64-v2 -j2 core/bessd bessctl/bessctl
build/x86-64-v2/core/bessd --version
```

DPDK requires SSE4.2 on x86; this override is not for CPUs lacking it.

### Verify the source build

Useful Meson-native checks:

```bash
meson test -C build-meson --no-rebuild                      # every suite
meson test -C build-meson --no-rebuild --suite architecture # package, layer and ISA boundaries
meson test -C build-meson --no-rebuild --suite bessctl      # the CLI and the daemon it starts
meson test -C build-meson --no-rebuild --suite live         # a real bessd, workers and packets
meson test -C build-meson --no-rebuild --suite plugin       # the sample plugin, loaded
meson test -C build-meson --no-rebuild --suite sdk          # the C++ SDK client
# -Dbuild_benchmarks=true adds the benchmarks suite; -Dbuild_fuzzers=true
# (Clang) adds the fuzz suite.
meson setup build-asan -Db_sanitize=address,undefined -Db_coverage=true
meson compile -C build-asan -j4
meson install -C build-meson --destdir "$PWD/stage"
```

Every test and benchmark smoke test declares a memory budget. The runner,
enforcing scopes, measured per-test peaks and whole-suite `-j1`/`-j3`
evidence are in [Testing: memory](docs/testing.md#memory).

The generated C++ protobuf files and the version header live only under the
build directory (the Go SDK's are committed under `sdk/go/controlv2` and
regenerated by `tools/gen_go_sdk.sh`, which CI runs before comparing).  The
sample plugin is enabled by default and is built as
`sample_plugin/libsequential_update.so`.
