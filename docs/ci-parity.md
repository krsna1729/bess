# Running what CI runs

The fast tree (`tools/profiles/fast.ini`) is for the edit loop. It is not CI:
it builds at `-O1`, for `cpu=native`, without benchmarks, and with one
compiler. A change can pass it and still fail in CI. That has happened: an
unused private field in a benchmark compiled with GCC 16 in the fast tree and
failed under Clang 19 in CI, because the fast tree builds no benchmarks.

`tools/ci_profile.py` is the one place that defines what the gating CI lanes
do. CI calls it; a developer calls the same script. Neither side can drift,
because there is no second copy.

```
tools/ci_profile.py info --compiler gcc      # what would run, and how it differs from CI
tools/ci_profile.py all  --compiler gcc      # the whole gcc lane
tools/ci_profile.py all  --compiler clang    # the whole clang lane
tools/ci_profile.py build --compiler clang   # one step; steps can be re-run
tools/ci_profile.py all  --compiler gcc --arch-generic     # the gcc-generic lane
tools/ci_profile.py all  --compiler gcc --arch aarch64 --dry-run  # the arm64 lane's commands
tools/ci_profile.py check-cpu                # does this CPU have the floor?
```

Steps, in CI order: `bootstrap` (DPDK), `configure`, `build`, `verify-dpdk`,
`layers`, `test`, `verify-install`, `clean-tree`. `clean-tree` fails if the
build, the tests or the install left the source tree changed (a modified or
untracked, non-ignored file): a build writes only to its build directory.
Under `all` it compares with the tree as `all` found it, so uncommitted work
of your own is not blamed on the build; run alone it needs a clean tree.
Build trees go to `build/ci-<lane>`, DPDK to
`deps/dpdk-*/install-<lane>` (`tools/bootstrap_dpdk.py --variant`), so nothing
here touches the fast tree or its DPDK.

A step run alone (`verify-install`, `test`, `layers`) does not bootstrap DPDK
first, and a fresh checkout has no `deps/dpdk-*/install-<lane>` at all: the step
then dies in `pkg-config --variable=libdir libdpdk`. Run
`tools/bootstrap_dpdk.py --variant fast` once (71 s when the DPDK build tree is
already there) before a step, or run the whole profile, whose first step is
`bootstrap`. This cost three stage rebuilds once, so it is worth the sentence.

## What the profile fixes

| Setting | Value | Why |
|---|---|---|
| Meson `buildtype` | `debugoptimized` (`-O2 -g`) | optimisation-dependent warnings (`maybe-uninitialized`, `array-bounds`, `stringop-*`) only appear when the optimiser runs |
| `cpu` | `x86-64-v3` on x86_64, `armv8.2-a` on aarch64 | the portable floor per architecture (D-016; M21); `native` can hide a missing-intrinsic error |
| `af_xdp` | `required` | CI fails if the AF_XDP driver is absent |
| benchmarks | on (the default) | CI compiles them; the fast tree does not |
| sample plugin | on | the plugin path is part of the contract |
| DPDK | `bess` profile, built by the lane's compiler; x86_64 `cpu_instruction_set=x86-64-v3`, aarch64 `platform=generic` (`-march=armv8-a+crc`, 128-byte cache lines) | a header-visible difference between a GCC- and a Clang-built DPDK is a real CI difference |
| compilers | gcc-14 / g++-14, clang-19 / clang++-19 | `check-pins` fails CI when a lane in `LANES` disagrees with its family's pin |

## Architectures

The architecture is the machine's (`uname -m`); the script picks the floor
for it (`CPU_FLOOR`). `--arch` only shows another architecture's commands
(`--dry-run`, `info`); nothing cross-builds.

- **aarch64 floor `armv8.2-a`** (LSE atomics, CRC32, RDM): Neoverse N1
  (Graviton2, Ampere Altra) and newer, and GitHub's `ubuntu-24.04-arm` runners
  (Azure Cobalt 100, Neoverse N2). Not Cortex-A72 (Graviton1). `check-cpu`
  reads `/proc/cpuinfo` for `fp asimd crc32 atomics asimdrdm`; on x86_64 it
  asks glibc's loader whether `x86-64-v3` is supported. CI runs it first.
- **Lanes.** `gcc-arm64` and `clang-arm64` run every step on
  `ubuntu-24.04-arm` with the gating compilers, AF_XDP required (Ubuntu 24.04
  ships libxdp/libbpf for arm64). `gcc-generic` is x86 with
  `-Darch_generic=true`: `core/arch/` and the owner kernel files take their portable paths, the ones a
  third architecture runs, and everything (benchmarks too) builds and tests
  against them. The arm64 lanes gate on pull requests; `gcc-generic` remains
  experimental (cannot block a merge). `check-pins` already holds them to the
  gating pins.
- **Release semantics.** `gcc-release` (`--release-semantics`) builds and
  tests with `-Dbuildtype=release`, as a release ships: `-O3`, NDEBUG (no
  `assert()`, no `_GLIBCXX_ASSERTIONS`, `BESS_FLOW_OWNER_CHECKS=0`). The
  gating lanes test `debugoptimized` with every check on; this lane shows a
  test that passes only because a check stops it, or code that breaks only at
  `-O3`. It is not packaging (the `release` step builds the artifacts, without
  tests), but packaging compiles with the same g++ at `-O3`, so a break here
  is a break there. It runs on every push and on every pull request that
  changes what the C++ build compiles or is configured by (`changes_cxx` in
  `tools/ci_profile.py`: C/C++ sources and headers, `.proto`, `meson.build`
  and options, `deps/`, `env/`, and the CI lane definitions; changes that
  cannot be listed count). A failure fails the run (user decision,
  2026-10-24): while it was push-only, g++ 14's `-O3` diagnostics broke
  `develop` from `9b68a07f` to `459a18f4` with every pull request green. It
  is not a required check, because a pull request without C++ changes does
  not run it.
- **Which lanes gate.** `gcc`, `clang`, `clang-tsan` (TSan over
  `tools/sanitizers/tsan_tests.txt`), `clang-asan` (ASan and UBSan, and
  clang-tidy; required since its first fully green run, 5c409d37),
  `gcc-arm64` and `clang-arm64` (green since d040ec6d) are the required checks
  on `develop` (user decision, 2026-10-05, D-093). `Protobuf compatibility`
  gates them and release packaging against the frozen 1.0 schema and
  compatible additions since it ([compatibility.md](compatibility.md)).
  A failed wire check fails the Meson checks rather than skipping them.
  The arm64 lanes run on pull requests too (2026-10-18): `develop` requires
  them, and a required check that a pull request never runs can never be
  satisfied, so every pull request sat blocked
  until an admin overrode the policy. The ubuntu-26.04
  lanes stay experimental (a future distribution).
- **Which lanes run when.** The lane table is `LANES` in `tools/ci_profile.py`;
  the workflow's `Lanes` job turns it into the matrix
  (`ci_profile.py lanes --event <event>`). Pull requests run the gating pair
  (`gcc`, `clang`), the arm64 pair and the sanitizer lanes, plus
  release-semantics when they change C++ (`cxx_pull_requests`); pushes to
  `develop`/`master` and tags run every lane, adding generic and ubuntu-26.04
  (`push_only`).
  A break the push-only lanes catch shows up on the push and is fixed forward. A new
  push cancels the older run it supersedes: per pull request, per branch
  for pushes to `develop` and `master` (the tip's run covers every merged
  commit), and the nightly run its predecessor. Tag (release) runs always
  complete.
- **Benchmarks are not run by this matrix.** Every lane compiles them, but no
  push, pull request or scheduled run of `ci.yml` executes the `benchmarks`
  suite. The separate `nightly-bench.yml` workflow measures a stable subset in
  one job and compares commits inside that run
  ([benchmark-trends.md](benchmark-trends.md)). Local
  `tools/ci_profile.py test` still runs the suite unless `GITHUB_ACTIONS=true`.
  clang-tidy checks only the changed C++ sources, or every source when a
  header, a `meson.build` or the tidy configuration changes; pushes and the
  nightly run check all. Tidy runs in the clang-asan lane, so it gates. A
  nightly scheduled run (03:17 UTC) runs every lane on `develop` (named
  explicitly: a schedule runs on the default branch, `master`); the benchmark
  workflow has its own schedule (04:47 UTC daily, 05:47 UTC Sundays for the
  weekly trendline).
- **Compiler cache.** CI restores a ccache per lane (the newest; pull requests
  can read `develop`'s) and uses it when `CCACHE_DIR` is set. Only pushes and
  the nightly run save one, so pull requests do not churn the repository's
  cache quota. Local runs use ccache when installed.
- **DPDK's flags do not choose BESS's ISA.** `meson.build` drops every `-m`
  flag from libdpdk's cflags (prints them at configure) and stops on any flag
  it does not recognise. `bess-dev.pc` carries bessd's `-march` and the
  filtered DPDK flags instead of requiring libdpdk, so plugins build for the
  same ISA; in `verify-install`, `check_installed_headers.py --march <cpu>`
  fails unless bess-dev's only machine flag is exactly that `-march`.
- **Architecture code stays in `core/arch/` or an owner's kernel file.**
  `tools/check_arch.py` (in `layers` and the meson `architecture` suite)
  allows ISA code in `core/arch/` and in `<owner>_kernels.h`/`.cc` files
  (D-190): there, a condition may name only `arch/cpu.h`'s `BESS_ARCH_*`
  macros (no raw `__AVX2__` or `__aarch64__`, no `RTE_ARCH_*`,
  `RTE_MACHINE_CPUFLAG_*` or `RTE_CPUFLAG_*`; conditions only, so a `#define`
  alias is left to review), every ISA use sits in a branch whose condition
  is `#ifdef M` or, with `defined(N)` written `defined N`, a chain of `&&`
  terms without parentheses, `||`, `?` or `,`, one term exactly `M` or
  `defined M` (`M` a `BESS_ARCH_*` feature macro, not `BESS_ARCH_GENERIC`),
  so `-Darch_generic` compiles it out, and a
  file with ISA code has an alternative branch (`#else` or
  `BESS_ARCH_GENERIC`). Everywhere
  else it counts intrinsic-header includes, preprocessor conditions on
  architecture/ISA macros, asm instructions and intrinsic uses, tests and
  benchmarks included. `tools/arch_allowlist.json` grandfathers the existing
  ones per file with a reason; any count above or below its entry fails, so
  the list only shrinks.
  It is edited by hand; `check_arch.py --report` prints the current counts in
  its format.
- **Local DPDK patches apply and say why.** `layers` runs
  `tools/bootstrap_dpdk.py --check-patches`: every `deps/dpdk-patches/*.patch`
  is `git format-patch` output with an `Upstream-Status` and a `BESS-Decision`
  trailer, and the series applies in order to a pristine extraction in a
  temporary directory (D-131, `deps/dpdk-patches/README.md`). The DPDK cache
  keys include the patches.

## Compiler versions

The script uses `gcc-14` and `clang-19` when they are installed. When they are
not, it uses the nearest compiler (`g++`, `clang++`) and says so; `info` lists
this under "divergences from CI". A newer compiler finds most of what an older
one finds, but not all of it: a diagnostic that exists only in one version, or
a feature the older compiler lacks, can still pass locally and fail in CI. To
run the exact versions, use the container:

```
tools/ci_container.sh gcc            # all steps, in Ubuntu 24.04 with gcc-14
tools/ci_container.sh clang build    # one step, with clang-19
```

`env/ci.Dockerfile` installs the same packages the CI jobs install, with the
same script (`env/install-deps.sh`). The container is limited to 8 CPUs and
10 GB. Its trees are `build/ctr-<lane>`, kept apart from host trees.

## What still differs from a CI run

- **Hugepages.** The runner reserves 512; a developer machine usually has none,
  and the tests use the no-hugepage mode.
- **CPU.** The code is built for the floor (`x86-64-v3` or `armv8.2-a`), but
  only a CPU with it can run it; `check-cpu` tells.
- **Routing tests.** The runner allows unprivileged user namespaces
  (`kernel.apparmor_restrict_unprivileged_userns=0`), which `live_routing_*`
  need, and the `gcc` lanes fetch FRR (`tests/routing/frr-tree.sh fetch`) and set
  `BESS_REQUIRE_FRR=1`. Without FRR a local run skips `live_routing_frr` and
  `live_routing_host_frr`.
- **Cache and runner image.** CI restores DPDK from a cache and starts from a
  fresh runner image; a local tree is incremental.
- **Ubuntu 26.04 lanes.** `gcc-u26` and `clang-u26` (GCC 15, Clang 22) run in CI
  as experiments that cannot block a merge. They are not part of this profile.
- **The release build** (`package-release` in `ci.yml`: static standalone
  binaries, `NDEBUG`, the `full` DPDK profile) is a separate configuration.
  This script does not build it. It uses gcc-14, the same compiler as the
  `gcc` lane. A push to `develop` or `master` signs and checks the packages
  and uploads Actions artifacts without publishing. A `v*` tag also runs
  `publish-release` after both architectures finish. Its `release-verify`
  step also stages the install and builds the standalone plugins from the
  staged `bess-dev`: none may need a shared copy of a library bessd links
  statically (DPDK, protobuf, absl, glog, gRPC), and every import must
  resolve from bessd, the libraries it loads or the plugin's own (plugin-api.md,
  D-217).

## Release and Python index publishing

**Current state (2027-01-01):** v1.0.0, v1.1.0 and v1.2.0 are published GitHub
Releases. Each has its `bess_sdk-<version>-py3-none-any.whl` wheel and
Sigstore bundle attached. On 2026-12-24, three dispatches for v1.0.0 ran:
`index: verify` passed, and `testpypi` and `pypi` failed with
`invalid-publisher` because the Trusted Publishers described in step 3 are not
yet configured. v1.1.0 and v1.2.0 have not been dispatched. The procedure below is the
release and remaining index setup.

1. Merge the release changes to the default branch. The branch CI run is
   the rehearsal: download both `bess-<commit>-linux-*` Actions artifacts,
   verify their bundles using `ci.yml@refs/heads/<branch>` as the workflow
   ref in the [quickstart's Cosign command](../README.md#quickstart-on-ubuntu-2404),
   and try the packaged sample and the wheel. No branch push creates a release.
2. Once approved, a maintainer with tag-push permission creates and pushes
   the protected `v<version>` tag at that tested commit. Its version must
   match `[project].version` in `sdk/python/pyproject.toml`. The CI workflow
   signs with GitHub OIDC (`id-token: write`) and uploads to GitHub Releases
   with the repository `GITHUB_TOKEN` (`contents: write`). No PAT, stored
   signing key or registry credential is needed. Restrict `v*` tag creation
   to release maintainers and block tag updates and deletion.
3. **Python index (pending).** Create separate GitHub environments called
   `testpypi` and `pypi`, restrict them to deployments from the default
   branch, and require reviewers (disable self-approval for production).
   In each index, a maintainer account configures a
   [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
   for project `bess-sdk`, owner `krsna1729`, repository `bess`, workflow
   `publish-python.yml`, and the matching environment name. If the project
   already exists, its owners must grant the publisher instead. A pending
   publisher does not reserve the name. No PyPI API tokens are needed.
4. Dispatch **Publish Python SDK** from the default branch with the
   published tag and `index: verify` first. It checks the published
   wheel against the exact tag signature without uploading to any index.
   After review, dispatch again with `testpypi`; once that package is
   verified, dispatch with `pypi` and approve the protected environment.
   Both uploads use the verified wheel, not a rebuild. A PyPI version
   and its filename cannot be reused; do not move a released Git tag to
   correct a package. Increment the version for a corrected release.

## Two mistakes this prevents

1. Passing the fast tree and failing CI on a compiler, a flag or a target the
   fast tree does not build. Run `tools/ci_profile.py all` before a push that
   touches headers, benchmarks or the build.
2. Changing the CI configuration in `ci.yml` and not locally. The configuration
   and the lane table are in the script, so there is nothing to forget.

## Include paths

`tools/check_includes.py` rejects every `..` path component in quoted and angle
includes, with no allowlist. D-058's 359 legacy `..` includes in 124 files were
respelled root-relative (`"../utils/x.h"` -> `"utils/x.h"`), each to the same
header; `core/resume_hooks/metadata.cc` uses `<metadata.h>` because the quoted
form would find its sibling `resume_hooks/metadata.h`. No installed header path
changed.
