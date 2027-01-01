[![CI](https://github.com/krsna1729/bess/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/krsna1729/bess/actions/workflows/ci.yml)

## BESS (Berkeley Extensible Software Switch)

BESS (formerly known as [SoftNIC](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2015/EECS-2015-155.html)) is a modular framework for software switches. BESS itself is *not* a virtual switch; it is neither pre-configured nor hardcoded to provide particular functionality, such as Ethernet bridging or OpenFlow-driven switching. Instead, you (or an external controller) can *configure* your own packet processing datapath by composing small "modules". While the basic concept is similar to [Click](http://read.cs.ucla.edu/click/click), BESS does not sacrifice performance for programmability.

BESS was created by Sangjin Han and is developed at the University of California, Berkeley and at Nefeli Networks. [Contributors to BESS](https://github.com/NetSys/bess/blob/master/CONTRIBUTING.md) include students, researchers, and developers who care about networking with high performance and high customizability. BESS is open-source under a BSD license.

## Quickstart on Ubuntu 24.04

Choose a release tag on [GitHub Releases](https://github.com/krsna1729/bess/releases),
or [build from source](#build-with-meson) instead.
The daemon needs x86-64-v3 (including AVX2) on amd64 or Armv8.2-A on arm64.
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
  Its signed `bess-image-<tag>-<machine>.ubuntu-source.tar` companion contains
  the corresponding Ubuntu packages' source files, the installed package
  inventory, and checksums. The image contains one final filesystem layer
  and does not redistribute package versions replaced during the build.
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

The source build uses system Python 3 for Meson and the `tools/` helpers, and
`python3-pyelftools` for DPDK's `pmdinfogen.py`; `env/install-deps.sh build`
installs both. No pip packages or virtual environment are needed. `PyYAML` is
optional (one benchmark-trend test, skipped when absent). The optional Python
SDK declares its own pip dependencies in `sdk/python/pyproject.toml`.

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

Useful Meson-native checks:

```bash
meson test -C build-meson --no-rebuild                      # every suite
meson test -C build-meson --no-rebuild --suite architecture # package, layer and ISA boundaries
meson test -C build-meson --no-rebuild --suite bessctl      # the CLI and the daemon it starts
meson test -C build-meson --no-rebuild --suite live         # a real bessd, workers and packets
# Its routing tests need Go, python3, ip, ping, nsenter and unprivileged user
# namespaces; live_routing_frr and live_routing_host_frr also FRR (tests/routing/frr-tree.sh fetch, once).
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

## Documentation

- [Architecture](docs/architecture.md), [engineering guide](docs/engineering-guide.md) and [decision records](docs/decisions.md)
- [Control SDKs](docs/control-sdk.md), [plugin API](docs/plugin-api.md) and [dataplane tables](docs/dataplane-tables.md)
- [Compatibility](docs/compatibility.md), [limits](docs/limits.md), [placement](docs/placement.md) and [routing](docs/routing.md)
- [Testing](docs/testing.md), [benchmarking](docs/benchmarking.md) and [CI parity/release process](docs/ci-parity.md)
- [Modernization status and remaining software work](MODERNIZATION.md); [historical end-state roadmap](docs/history/end-state-roadmap.md) and [historical log](docs/history/modernization-log.md)
