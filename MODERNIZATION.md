# BESS Modernization — Current Status and Work Queue

Current state, build/verify instructions and remaining work for the
modernization program. The chronological history, closed phase designs, old
plans, design rules and benchmark backlog are in
[docs/history/modernization-log.md](docs/history/modernization-log.md). The
original end-state plan is
[docs/history/end-state-roadmap.md](docs/history/end-state-roadmap.md).

All modernization work happens on the **`develop`** branch of
`krsna1729/bess` (a fork of `NetSys/bess`), not `master`. Push commits there.
PRs/merging to `master` is a separate decision the user makes later — don't
propose it unprompted.

## Before you touch anything: sandbox constraints

- **Use at most eight workers per build; one compiler locally.** Use Meson's
  native `meson compile -C <build-dir> -j8`. It caps workers for one
  invocation but does not coordinate different build directories, so do not
  run two builds at once. Develop and test with one compiler (GCC); CI builds
  and tests with GCC and Clang. Routine compilation is incremental; do not
  clean or reconfigure day-to-day. Use a fresh build directory for release
  verification.
- **No real hugepages or NIC in this sandbox.** `/proc/meminfo` shows only
  ~256MB of hugepage capacity, often already exhausted. Run `bessd` with
  `--mem_backing=normal` (normal pages only, DPDK `--no-huge`; see
  `docs/running-in-containers.md#memory`). The live tests
  (`tests/live/live_daemon.cc`) already do this (`--mem_backing=normal
  -skip_root_check`); do the same for any manual `bessd` invocation.
- **DPDK build lives in `deps/dpdk-<ver>/`**, gitignored, and is bootstrapped
  with `tools/bootstrap_dpdk.py`.  It reads the single pinned source record
  in `deps/dpdk.json`, verifies the SHA256 before extraction, and installs the
  pkg-config file under `deps/dpdk-<ver>/install/lib/pkgconfig/`.
- **Python is not part of the runtime.** `bessd`, `bessctl`, the C++ SDK and
  the tools are C++; the Go SDK is Go, and the standalone Python SDK (D-146)
  is a client package. pybess, the Python bessctl, `requirements.txt` and the
  installer's `python` mode left with D-140 (2026-10-16). The build and its
  C++/Go checks use `python3` from the standard library (Meson, `tools/*.py`)
  plus `python3-pyelftools` for DPDK's `pmdinfogen.py`; no pip package or
  virtual environment is needed there. `PyYAML` is optional for one
  benchmark-trend test and is not installed by the builder. The Python SDK CI
  job uses a virtual environment with pinned `grpcio-tools`, `grpcio` and
  `protobuf` to regenerate and test the wheel.
- **Commit identity:** check `git config user.*` before the first commit.
  Do not rewrite pushed history without the user's go-ahead.
- **`all_test` leaves SIGABRT entries in `coredumpctl` by design**: they
  are gtest death-test children -- 7 `EXPECT_DEATH` statements in
  `core/bessd_test.cc` (the `CheckRunningAsRoot.*`, `WritePidFile.*`,
  `ReadPidFile.*`, `TryAcquirePidfileLock.*`, `CheckUniqueInstance.*` cases)
  and 3 in `core/runtime/memory_test.cc`. There is no `BessdTest` suite.
  `coredumpctl info <pid>` settles it in one line: a death-test child's
  *command line* carries `--gtest_internal_run_death_test=<file>|<line>|...`.
  How many fire varies with which cases skip by environment (~6-7 observed
  of the 10). A green `all_test` summary plus such entries is *not* a crash --
  a deliberate abort looks identical, so read the command line before
  concluding anything. `ulimit -c 0` does not
  suppress the *entry* (piped `core_pattern`) but does suppress the core
  itself: `Storage: none` with no size, versus a stored path plus
  `Size on Disk` when real.
- **Building/testing on a rolling-release host** (Arch, g++ 16, glibc 2.42+,
  glog 0.7, protobuf 36, grpc 1.83 — observed 2026-09-19) needs
  build-flag workarounds only, no source changes:
  `-DGLOG_USE_GLOG_EXPORT` (glog >= 0.7's headers refuse to compile without
  it and Arch's `libglog.pc` does not supply the define);
  `-include cinttypes` (libstdc++ 16 no longer provides `PRIxPTR`
  transitively, which `core/runtime/memory.cc` relies on); `BESS_LINK_DYNAMIC=1`
  (Arch's `grpc++.pc` lists `-labsl_strerror`, absent from Arch's abseil
  package). g++ 16 additionally promotes three pre-existing warning classes
  to errors under the tree's `-Werror` (`Any::PackFrom`/`UnpackTo` are
  `[[nodiscard]]` since protobuf 4, `LOG(FATAL)` is no longer treated as
  noreturn, a few unused variables), so a local build needs `-Wno-error=...`
  for those or `-w`. CI's Ubuntu 24.04 toolchain is unaffected — these are
  local-build notes, not repo bugs. `all_test` also needs gtest *sources*
  (`/usr/src/gtest` ships them on Ubuntu; Arch does not): point `GTEST_DIR`
  at a googletest checkout whose headers match what the test TUs will
  include, or the link fails on `AssertHelper`'s `string_view` ctor.
  The live tests (`meson test --suite live`) start an unprivileged `bessd`
  (`-skip_root_check`); no root is needed.


## How to build and verify

```bash
tools/bootstrap_dpdk.py --af-xdp auto
export PKG_CONFIG_PATH="$(tools/bootstrap_dpdk.py --print-pkg-config-path):${PKG_CONFIG_PATH}"
meson setup build/gcc -Dcpu=x86-64-v3 -Daf_xdp=auto
meson compile -C build/gcc -j8
meson test -C build/gcc --no-rebuild --print-errorlogs
meson test -C build/gcc --no-rebuild --suite architecture --print-errorlogs
meson test -C build/gcc --no-rebuild --suite bessctl --print-errorlogs
meson test -C build/gcc --no-rebuild --suite live --print-errorlogs
meson test -C build/gcc --no-rebuild --suite plugin --print-errorlogs
meson test -C build/gcc --no-rebuild --suite sdk --print-errorlogs
# -Dbuild_benchmarks=true adds --suite benchmarks; -Dbuild_fuzzers=true adds --suite fuzz.
```

CI configures `-Daf_xdp=required` and runs the same Meson graph with both GCC
and Clang.  `-Db_sanitize=address,undefined` and `-Db_coverage=true` are
Meson's native sanitizer and coverage controls.  The default DPDK linkage is
shared; `-Ddpdk_link=static` is an explicit opt-in.

For development and CI, build DPDK with only the software ports:
`tools/bootstrap_dpdk.py --af-xdp auto --profile bess` (38 s cold, 21 MB). The
default `--profile full` builds every NIC family, for a binary that talks to
hardware; it takes about 2 minutes.

Local DPDK patches live in `deps/dpdk-patches/` (D-131). The bootstrap applies
them in order after verifying the tarball, stamps the series into the source
tree and the install, and re-extracts and rebuilds when the series changes;
with no patches DPDK is pristine and an existing install is not rebuilt.
`tools/bootstrap_dpdk.py --check-patches` checks them (CI: the `layers` step),
and `build-info.json` lists them under `dpdk.patches`. How to add one, the
trailers and the rule on a DPDK upgrade: `deps/dpdk-patches/README.md`. The
series today is four `rte_fib` fixes and one `rte_fib6` fix, for the `rte_fib` route backend (D-132).

### Build profiles

Three profiles, by purpose. Only the first needs a native file; the others are
ordinary Meson options. Every profile, and every CI lane, links with mold
(`meson.build` refuses to configure without it; D-113).

| Profile | Purpose | Setup |
|---|---|---|
| **fast** | edit, build, test | `meson setup build/fast --native-file tools/profiles/fast.ini` |
| **perf** | benchmark numbers | `meson setup build/perf -Dbuildtype=release -Dcpu=native` |
| **release** | what ships | CI's `-Dbuildtype=release -Dstatic_binary=standalone -Dcpu=x86-64-v3` |

`fast` uses `-O1 -g0`, ccache and no benchmarks. It needs `mold` and `ccache`
installed (`pacman -S mold ccache`; on Ubuntu `env/install-deps.sh build`). Measured on this
workstation (20 cores, GCC 16, ccache 4.14), one target built with `ninja -C
build/fast <target>`:

| Change | Time to the binary |
|---|---|
| no change | 0.06 s |
| one module `.cc`, then `bessd` | 6.4 s (compile 6.3 s, mold link 0.09 s) |
| then its unit test | 0.1 s |
| `module.h` (about 150 objects), then `bessd` | 20 s |
| any edit reverted (ccache hits) | 0.3 s |
| a `.proto` field, whole tree | one run; the next run compiles nothing (D-112) |

The same edit in a `-Dbuildtype=debugoptimized` tree with GNU ld takes 12.4 s
(`.cc`) and 28 s (`module.h`); the link alone is 2.3 s. Debug a failure in
such a separate tree.

For the edit loop:

- Build the one target you run (`ninja -C build/fast core/route_lpm_resource_test`)
  and run the executable. `meson test` without `--no-rebuild` builds the whole
  tree first.
- `meson setup --wipe` keeps the previous `-D` options; to switch an existing
  tree to this profile, delete the directory and set it up again.
- What remains of a compile is mostly header parsing: 3.5-5 s of a 6-7 s
  object is the C++ library, absl, protobuf and the generated `.pb.h` files.
  A precompiled header of those did not help (loading the 230 MB `.gch` cost as
  much as the parse); Clang is 0.3-1.5 s faster per object.

`/tmp` must have free space: tests write daemon logs there, and a full `/tmp`
makes `test_shutdown` fail with a missing "gracefully shut down" line.

The old `core/Makefile`, `core/extra.mk`, and top-level `build.py` are not part
of the supported build.  Generated protobuf code is never written into the
source tree.

Module tests run without Python: in process through
`core/testing/module_harness.h` (packets in, gates out) or, when they need a
running daemon or workers, in `tests/live/` (suite `live`), each binary
starting its own unprivileged `bessd -skip_root_check --mem_backing=normal`.

### Build invariants

- Meson/Ninja is the sole BESS build system.
- Do not restore `core/Makefile`.
- Do not restore top-level `build.py` as a BESS build orchestrator.
- DPDK is external and consumed through `pkg-config`.
- DPDK source/version/checksum has one tracked source of truth: `deps/dpdk.json`;
  local patches to it, one: `deps/dpdk-patches/` (D-131).
- Generated C++ and Python protobuf artifacts live in the build tree.
- The source tree should remain clean after a normal build/test.
- Cap local build parallelism at `-j8`.
- C++23 is the production baseline.
- C++26 remains experimental and must not become a project-wide production requirement yet.

---



## Historical records

Code and older notes cite "MODERNIZATION.md entry N" or old section numbers
such as §9.8 and §14.5. Those records are in the [history log](docs/history/modernization-log.md).

## Status snapshot

**Current status (2026-12-26).** The latest signed release is **v1.1.0**
(`6176dd10`, 2026-12-26), with Linux x86_64/aarch64 packages, `.deb`, image,
standalone `bessctl`, the C++ SDK (`bess-sdk` .deb) and a Python SDK wheel on
GitHub Releases; the Go SDK is the `sdk/go/v1.1.0` module tag.
The G1 public API/SDK program and the transactional dataplane, statistics,
events and steering primitives are landed; the C++, Go and Python SDKs cover
the same control operations. Remaining software work is tracked in §31.3,
§31.4, §31.6 and section 27: small-table miss cost, Mode W rings when a
consumer exists, pause-bound BPF/URLFilter commands, DRR's same-worker ring
skip, RCU publication for graph changes, Phase L batching and Phase N
functions. Consumer-driven K8 fragmentation remains pending. Hardware
validation (C-HW) is a separate
gate. Python index publishing awaits Trusted Publisher configuration
([docs/ci-parity.md](docs/ci-parity.md)).

### Roadmap end-state status (updated 2026-12-26)

Against [the end-state roadmap](docs/history/end-state-roadmap.md) (milestones
M0-M27, Appendix J). Each milestone's record is its decision in
[docs/decisions.md](docs/decisions.md) and its entry in the
[history log](docs/history/modernization-log.md); the performance matrices
are in `docs/performance-contract.md` sections 4 and 5; hardware status in
`docs/compatibility.md`.

| Milestone | Status | Record |
|---|---|---|
| M0 baseline | done; one row accepted unexplained | entries 143, 147; D-091 |
| M1 layering, M2 public API | done (DAG and include checks, classified installs) | D-047, D-057, D-058, D-041 |
| M3 init capabilities, M4 resource/schema, M5 instances | done | D-042, D-044, D-074, D-045 |
| M6 routing, M7 ids, M8 consistency | done | D-046, D-049, D-060, D-050 |
| M9 flow, M10 expiry, M11 handoff, M12 decision cache, M13 edit plan | done (M13 experimental, not adopted) | D-052, D-056, D-053, D-054, D-062, D-063 |
| M14 L2, M15 L3, M16 selection, M17 conntrack, M18 NAT, M19 tunnel | done | D-064, D-073, D-065, D-066, D-067, D-080, D-081, D-068, D-078, D-079, D-083, D-069, D-085 |
| M20 offload | software done; hardware lab not run | D-070 |
| M21 portability | done; arm64 CI lanes run on `ubuntu-24.04-arm` | D-071 |
| M22 hardening | done; ASan/TSan lanes run in CI; fuzz corpora replayed in CI | D-072, entry 160 |
| M23 ergonomics | done (persona samples, installed `examples/sdk_samples`, compile-time negative tests) | entry 162; docs/plugin-api.md |
| M24 reference appliances | done: R1-R5 installed-tree (R4 driven over the control API); R1 also links without bessd. R4 is a reduced session datapath (downlink, `PdrLikeRule{ue_ip, action}`, linear scan): the session-compiler appliance for real is the roadmap's P1 row 7, the UPF slice in the upf repo, and it is **not** covered by this row | D-086, D-094, D-095 |
| M25 observability | done: metrics, events, pressure, DPDK tracing; histograms wait for a consumer | D-076, D-084, D-089 |
| M26 release | done: keyless signed v1.0.0/v1.1.0 releases, metadata, SBOM, tarball, .deb, image, arm64 and wheel; PyPI index pending | D-075, D-087, D-216 |
| M27 control SDK | C++, Go and Python; Python has a standalone CI wheel (attached to releases) with live recovery coverage, scope builders and persistent transaction streams | D-082, D-088, D-146, D-210 |
| Plugin unload (roadmap 28.4) | done | D-090 |

Appendix J, audited item by item (2026-10-05): the one gap (plugin unload lifetime) is closed by D-090; the
meter/stats row by D-091; the fuzz row by CI replaying the corpora; the hardware row by `docs/compatibility.md`;
R4 on the installed tree by D-094; "direct appliance build does not require framework" by D-095.
The assembly-shape review is checked in ([assembly-shape.md](docs/assembly-shape.md), probe
`core/arch/asm_shape.cc`). Still partial, each with its record: the update-under-load and memory-at-scale
matrices have named gaps (performance-contract.md); "no BESS action language" is a review rule without a
mechanical check (the runtime's side has one: `check_includes.py` forbids `core/runtime/` every networking
battery). Hardware certification (C-HW) is tracked separately and not run.

### Roadmap phase audit (2026-09-24; statuses updated 2026-12-26)

This table began as the 2026-09-24 audit. Rows updated to the current
handoff cite their evidence; historical G1 detail is in the
[history log](docs/history/modernization-log.md), and remaining work is in
§31.3.

| Workstream | Status | Boundary / next step |
|---|---|---|
| A — DPDK/build | Complete | Version/API migration and dependency pinning are closed. |
| B — packet/mbuf | Software complete | Hardware-only validation remains in C-HW. |
| C — Linux I/O | Software complete | Physical-NIC validation/acceleration remains in C-HW. |
| C-HW — hardware | Deferred | Separate NIC/lab program; does not block software work. |
| D — portability/ARM | Partial | D2 done (D-126); arm64 CI gates (D4 software part); D1, D3 `rte_bpf` and real-ARM validation remain. |
| E — Meson | Complete | Meson is the BESS build/test/install graph. |
| F — operations | Partial | Releases, SBOM and packaging landed; PyPI index publishing remains pending; hardware validation is C-HW. |
| G0 — transactional core | Complete | Internal C++ desired-state/transaction engine is landed. |
| G1 — public API/SDKs | Complete | G1.7 closed (#217, #223); see the status above and §31.3. |
| H / I — language and type safety | Partial | Continue incrementally; K6 added a typed `WorkerId`. |
| J — live table updates | Complete, subsumed | Pilot succeeded; current lifetime mechanism is K1 `RcuDomain`/`RcuPtr`. |
| K — dataplane substrate | K1–K7 complete | K8 is consumer-driven; G1 is closed (D-211, D-226). |
| L — batch runtime (VPP-derived) | Planned | Parallel performance track (section 27): L1 measurability first. |

Current software sequence: the remaining items in §31.3; K8 is lower priority and
should start when a consumer requires fragmentation/reassembly; D1, D3 and
real-ARM validation remain future tracks, as do Phases L/N. C-HW stays a
separate, non-blocking hardware gate.


---

## Open issues and follow-ups

- [ ] `detach_all_worker_threads()` (added in `cfa82e3b`) abandons still
      actively-scheduling workers in the bare-`kill()`-without-pause-first
      shutdown case (not the normal `daemon stop` path, which pauses
      first) — matches pre-`49f1ec86` behavior exactly, so not a
      regression, but a stronger fix would call `destroy_all_workers()`
      before the detach loop in `core/main.cc`. Trade-off: that makes a
      wedged worker able to hang shutdown, which is presumably why the
      minimal fix was chosen instead. See commit 8 in the
      [history log](docs/history/modernization-log.md).

Fixed and closed follow-ups are recorded in the [history log](docs/history/modernization-log.md#known-issues--explicit-follow-ups).

---

## Design references

- [Architecture](docs/architecture.md)
- [Engineering guide](docs/engineering-guide.md)
- [Decision records](docs/decisions.md)
- [Cross-cutting design rules](docs/history/modernization-log.md#cross-cutting-design-and-acceptance-rules)

---

## 16. Phase D — ARM64 + portable architecture — PARTIAL

Phase D remains important but no longer blocks completed G0/K1–K7 or the next
K stages. D2 is done (D-126); the arm64 lanes gate the D4 software validation.
D1, D3 (`rte_bpf`) and real ARM performance remain open.

### D1 — architecture layer

Target:

```text
core/arch/
    generic/
    x86/
    arm64/
```

Keep scalar reference implementations.

Architecture-specific implementations should have explicit interfaces and batch-level runtime dispatch.

Do not scatter ISA checks through per-packet code.

### D2 — runtime SIMD policy — DONE (D-126)

Detect what the CPU supports, but also allow a configured maximum implementation.

Conceptually:

```text
available ISA
    ∩
configured max ISA
    ↓
selected kernel
```

Supporting AVX-512 does not mean every workload should always use it.

Selection should occur outside the inner packet loop.

Done in D-126: `--simd_width=auto|256|512` is the configured maximum, the
CPU's features (cpuid) the available ISA; the smaller is decided once before
the EAL starts and passed to DPDK as `--force-max-simd-bitwidth`.
`bess::arch::RuntimeDispatch` (`core/arch/simd_dispatch.h`) resolves a
kernel's function pointer for that width at startup; `MatchHashes32x4`
(CuckooMap) is the one kernel with a runtime-selected variant. No BESS kernel
has an AVX-512 variant: there is no AVX-512 hardware to test one on.

### D3 — `rte_bpf` experiment — NOT STARTED

BESS currently carries a large architecture-specific BPF execution/JIT path.
There is no `rte_bpf` implementation in the current source tree; this evaluation
and adoption decision remain open.

Evaluate DPDK BPF as a replacement.

Acceptance criteria:

- semantic equivalence;
- verifier behavior understood;
- x86 performance acceptable;
- ARM path materially improved over interpretation;
- maintenance/security benefit justifies any performance tradeoff.

Do not adopt solely because it removes code.

### D4 — ARM validation

Without local ARM hardware:

- cross-build;
- CI compile;
- unit tests under practical emulation where useful;
- maintain scalar correctness.

Real ARM performance remains a later hardware gate and must not block software architecture.

---


## 17. Phase F — operations, releases, and observability

Some Phase F prerequisites are now complete because Meson landed.

Done since this list was written (D-072, D-075, D-087, D-216): signed amd64
and arm64 OCI images, `.deb` packages, SBOM, reproducible release metadata,
sanitizer lanes, and the clang-tidy gate.

Remaining work:

- dependency update automation;
- clang-format enforcement;
- metrics exporter built on K6;
- explicit supported dependency/toolchain matrix.

DPDK source pinning by version + SHA256 is already complete.

### DPDK version discipline

DPDK is pinned at the 26.11 LTS (from 25.11.3 on 2026-12-11, D-218). Stay on 26.11.x until the current software
architecture settles.

Do not combine:

```text
new DPDK
+
new transaction engine
+
new classifier
+
new RCU layer
```

in one debugging window.

Before the next DPDK bump, preserve benchmark coverage for:

- packet lifecycle;
- PMD null/ring;
- ring implementation;
- mempool topology/cache;
- routing;
- cross-worker allocation/free.

Future DPDK mempool cache changes are especially relevant because BESS commonly allocates on one worker and frees on another.

### Observability

Do not create a competing DPDK telemetry control plane.

A future Prometheus exporter should consume BESS-native snapshots, including K6 worker-local counters.

DPDK telemetry may be an input for PMD-specific diagnostics, not the primary user-facing API.

`pdump` remains unattractive because BESS uses `--no-shconf` and gate hooks provide more useful internal capture points anyway.

---


## 18. Phase H — modern C++ and toolchain hardening

C++23 is already the project baseline.

The CI lanes in `.github/workflows/ci.yml` compile the tree at C++23; local
newer compiler verification has also succeeded.

Do not raise the project to C++26 yet.

### Useful C++23 adoption areas

Primarily control-plane and management-side code:

- `std::expected<T, Error>`;
- strong IDs;
- concepts for interfaces where useful;
- `std::span`;
- `std::string_view`;
- `std::filesystem`;
- `std::jthread` / stop tokens for management jobs where lifetime semantics are deliberately designed;
- `std::pmr::monotonic_buffer_resource` for short-lived validation/planning arenas.

Do not use modern syntax merely for stylistic churn in packet hot loops.

### Hardening

Evaluate, do not blindly enable in dataplane:

- `_GLIBCXX_ASSERTIONS`;
- trivial auto-variable initialization;
- GCC `-fhardened` subfeatures;
- stronger linker hardening;
- ASan/UBSan;
- targeted TSan;
- libFuzzer;
- clang-tidy;
- include-what-you-use.

Every dataplane-hardening option with potential runtime cost requires benchmarks.

---



The 2026-09-17 Phase H research survey is in the [history log](docs/history/modernization-log.md#phase-h--retained-research-detail-2026-09-17).

---

## 19. Phase I — compile-time invalid-state prevention

Use the type system aggressively for things it can actually guarantee.

High-value items:

- strongly distinct `WorkerId`, `GateId`, `PortId`, `QueueId`;
- scoped enums;
- typed resource/accounting arrays;
- canonical `PciAddress`;
- `std::optional` instead of cold-path integer sentinels;
- physical-quantity types for cycles/time/rates where call-site clarity justifies them;
- compile-time negative tests.

Example:

```cpp
static_assert(!std::is_convertible_v<WorkerId, QueueId>);
```

Do not claim type safety solves concurrency.

The historical worker teardown and `all_tcs_` issues were synchronization/lifetime bugs and require runtime concurrency design.

---


## 5. Hardware-gated Phase C-HW

No suitable real NIC is currently available.

These items are parked deliberately and **do not gate software-only phases**:

```text
[ ] Physical NIC VFIO validation
[ ] Real-NIC MTU/jumbo validation
[ ] Real-NIC scatter RX
[ ] Multi-queue/RSS validation
[ ] Real-NIC throughput baseline
[ ] AF_XDP zero-copy on suitable real hardware
[ ] RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE correctness
[ ] RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE performance
[ ] MT-lockfree Tx capability validation
[ ] PortOut lock-elision benchmark
[ ] checksum-offload validation if later justified
[ ] TSO/GSO evaluation if later justified
[ ] hardware meter backend
[ ] rte_flow acceleration backend
```

#### Important rules

Do not enable `MBUF_FAST_FREE` merely because a PMD advertises it.

Stage 2C deliberately supports:

- clones;
- chains;
- external buffers;
- nontrivial refcounts.

Any fast-free optimization must prove that the packets sent through the relevant path satisfy DPDK's ownership preconditions.

Likewise, do not remove the current `PortOut` synchronization until a PMD actually advertises the relevant thread-safety capability and a real workload validates the result.

---



---

## 27. Phase L — batch runtime (VPP-derived), and the external-review audit (2026-09-25)

The user's earlier external design conversation (BESS vs VPP deep dive, a
redone VPP-concept experiment list using deeper BESS knowledge, software
pipelining as a BESS primitive, and the 2017->2026 DPDK delta audit) was
re-read end to end and every proposal checked against the
[historical roadmap](docs/history/end-state-roadmap.md). The DPDK
audit had already been folded in item by item (entry 25: 6 adopted, 4
experiments, Phase J, 16 rejected with reasons); its three leftovers are
dispositioned below. The VPP material had not been recorded beyond K4.5/K4.6.
Its later, refined list (which supersedes the first) is the basis of Phase L.

### Already adopted or settled by evidence

| proposal | disposition |
|---|---|
| Staged "extract/hash/prefetch, then lookup/modify" per batch (WorkItem stages) | **Adopted** — `dataplane::RunStages`/`RunBatch` (K4.6, K4.6b); NAT, L2Forward, ExactMatch/WildcardMatch, meters |
| Runtime-selectable body without per-packet cost; all variants in one executable | **Adopted** — `ResolveLookupBody` chooses at build/init; `BESS_LOOKUP_BODY` forces a mode |
| Sweep table size from L1 to beyond LLC | **Done** — `classifier_cuckoo_scale_bench`, `modules_table_scale_bench`, `route_bench` |
| x2/x4 multi-packet interleaving (ILP) | **Rejected on evidence** — never a win (K4.5; `rte_lpm_lookupx4` never the best body, K7) |
| Prefetch-distance sweep (0..12) | **Subsumed** — whole-batch staging (distance = batch) wins for <= 32; revisit only with larger batches (L4) |
| Fluent pipeline API, coroutines/`std::generator`, virtual stages, `std::function` | **Rejected** — per-packet overhead; both reviews agreed |
| `llring` vs modern `rte_ring` | **Done** — `llring` deleted (entry 28) |
| Multiarch runtime dispatch | **Done** — D-126: `--simd_width`, `arch::RuntimeDispatch` resolved once at startup |
| Compile-time width policy / `static_for` | **Not needed** — no width parameter survived the ILP result |

### Guiding rule: the module author's default experience does not change

BESS's value over VPP is how simple a module is to write: a plain
`ProcessBatch` loop over `PacketBatch`/`PacketRef`, `EmitPacket` to a gate,
nothing else to learn. The user's direction (2026-09-25): do not make BESS
look like VPP for its own sake; VPP is powerful but unwieldy to write
against. Every Phase L item must therefore be one of:

- **invisible** -- a framework-internal change (scheduler, `Task`, output
  batching, queues) that existing modules benefit from unmodified; or
- **opt-in** -- a helper an author may reach for, like `RunBatch`, that is
  shorter or no longer than the plain loop, with a measured win.

Anything that would change the default authoring model -- mandatory
multi-stage structuring, node/vector macros, frame or column abstractions
in the module API, index-based packet handles -- is **rejected**, not
deferred. A performance win does not justify it; it has to be delivered in
the framework instead.

### Phase L — planned, in order, each step gated on the previous one's data

Parallel performance track; does not block G1. Each item says which of the
two shapes above it takes.

1. **L1 — make the batch runtime measurable** (invisible: framework
   instrumentation). Per-module batch-occupancy
   histograms, packets per call, module calls per packet, and cycles per
   module, built on K6 (`WorkerHistogram`/`CounterSet`, so no hot-path lock);
   a `task_graph_bench` for controlled graph depth/fan-out; and the
   cross-worker `PortInc -> Queue -> PortOut` harness still open from backlog
   item 1 (`queue_handoff_bench`). Collect perf top-down counters (frontend-
   and backend-bound, L1I/L1D/LLC/DTLB MPKI, branch misses) through
   `omarchy-benchmark --diagnose`. First question to answer: how full are
   batches in practice?
2. **L2 — cheaper output batching** (invisible first). BESS already queues
   rather than executes on `EmitPacket` (`AddToRun` schedules, and output
   batches merge). First make the existing `EmitPacket` path cheaper
   internally (the all-same-gate and run cases, detected inside the
   framework). Only if that leaves a measured gap, offer an optional bulk
   `EmitBatch(gates[])` helper for modules that already compute per-packet
   gates in an array (`IPLookup`, ExactMatch, HashLB); `EmitPacket` stays
   the documented default. Fan-out matrix: 1 gate; 90/10; 50/50; 4 uniform;
   8 Zipf.
3. **L3 — cross-worker handoff** (invisible: `Queue`/`PortOut` internals). `rte_ring` MP/SC vs RTS/HTS sync modes, the
   25.11 ring zero-copy API (`rte_ring_*_zc_burst_*`), a VPP-style slot queue,
   and `rte_ptr_compress` pointer compression for the 64-bit handles in
   flight (DPDK-audit leftover).
4. **L4 — batch size, measured before changed** (invisible: `PacketBatch`
   capacity is not part of how a module is written). Controlled B = 1..32 to fit
   C(B) = C_packet + C_batch/B; instrument `Task`'s `pbatch_idx_` batch pool
   and the `Buffer` module; only if the fit predicts a gain, try 64/128
   capacity with smaller/dynamic scratch-frame pools, and always plot
   throughput against p99 latency. Supersedes backlog item 8.
5. **L5 — ready-set implementation** (invisible: scheduler internals). Only if L1's pending-heap metrics
   justify it: topology buckets/bitsets instead of the ready heap.

### Rejected on the ergonomics rule

- **Batch-local columnar sidecar / typed scratchpad / lazy column
  materialization as a module-facing API.** It would change how modules are
  written. If L1 shows repeated parsing cost across modules, the fix goes in
  the framework (BESS's metadata attributes already carry parse-once
  results through the graph), not into every author's code.
- **32-bit packet handles / index-based batches.** Changes `PacketBatch` and
  `PacketRef` for every module; a VPP trait with no measured need.
- **VPP-style node/vector macros, mandatory x2/x4 loop templates,
  frame-oriented module APIs.**

### Deferred — each needs evidence from Phase L first, and must stay invisible or opt-in

- **SoA + AVX2/AVX-512 kernels.** Inside library helpers and tables only
  (like the cuckoo backend), through D2's dispatch; measure CPU frequency
  with AVX-512.
- **Frame-scheduling / I-cache experiment.** A scheduler-internal policy,
  only if L1 frontend metrics show I-cache or iTLB pressure. The claim that
  BESS is depth-first and thrashes the I-cache was found incorrect as stated.
- **C++26 `std::simd`.** Phase H research, inside helpers only.
- **BESS vs VPP head-to-head on one NF.** Out of scope for this fork (needs a
  VPP build and an identical NF); the mechanism-level experiments above
  answer the useful questions.
- **Benchmark workloads:** 64 B, 128 B, 512 B, 1518 B and IMIX traffic need
  real packet generation. Module-level rows come with L1's harness; NIC rows
  are C-HW.

### DPDK-audit leftovers

- **RX buffer split / multiple RX pools:** defer to C-HW (needs PMD/NIC
  support to evaluate).
- **25.11 mbuf history tracking:** plan as an option for the Phase F debug and
  sanitizer lanes, not a production feature.
- **`rte_ptr_compress`:** folded into L3.
- **Dropping `--legacy-mem`:** was blocked on "no hugepages, no NIC". The host
  now has a 1 GiB hugepage (entry 81), so the memory-model half can be tested
  (dynamic memory with hugepages); PMD behaviour still needs C-HW.


---

## 31. Work queue and open ideas — for any agent (2026-09-26)

Everything discussed and not yet finished, so nothing slips. Each item has a
status, where the reasoning lives, the next step and what "done" means. The
decisions it cites are in [docs/decisions.md](docs/decisions.md); the table
guide is [docs/dataplane-tables.md](docs/dataplane-tables.md). Pick any item
whose prerequisites are met; update its status here when you start and
finish.

### 31.1 How to work in this repo (read first)

- **Benchmarking:** follow [docs/benchmarking.md](docs/benchmarking.md).
  In short:
  - native or x86-64-v3 release builds;
  - an isolated CPU;
  - an otherwise idle machine;
  - `tools/ab_bench.py` for ABBA paired comparisons;
  - run under `timeout`.

  Numbers in entries 88-96 were measured on `corei7` builds of BESS code
  and are superseded where re-measured.
- **Release builds** work since the protobuf
  `-Wno-error=(maybe-)uninitialized` fix for generated code.
- **Live-daemon tests:** run `meson test -C <build> --suite live`; each test
  binary starts its own unprivileged `bessd` (`--mem_backing=normal
  -skip_root_check`). See [docs/testing.md](docs/testing.md). The old
  `bessctl/run_module_tests.py` harness was removed with the Python runtime
  (D-135, D-140).
- **Concurrency guarantees are deterministic tests** (D-007). Mutation-check
  each new one once, by removing the protection and watching it fail. Put
  the result in the commit message, not in a patch file.
- **Decisions** go in `docs/decisions.md` (a new D-nnn, never rewritten,
  only superseded). Code that embodies one cites its id.


### 31.3 Remaining work (updated 2026-12-26)

1. **The multi-tuple small-table miss cost** (the D-014 trade-off; not
   blocking). The root cause is known: `rte_hash` misses on small tables
   cost more than the old cuckoo's (ExactMatch misses at 1K: +33% on the
   P-core, +43% on the E-core), and tuple-space search misses N−1 tuples
   per packet.
   - **The next thing to try, a per-tuple presence filter:** a bit array
     indexed by the inline hash. The writer sets a key's bit before
     inserting it; bits are cleared only by a rebuild (at growth or
     saturation), RCU-published with the tuple list. Tuples whose bits
     are all clear skip their `rte_hash` call, and only candidates go to
     it. A false positive costs a normal lookup, never a wrong answer.
   - Earlier notes:
   - 4-tuple small tables: what remains is `rte_hash`'s per-call setup in
     `__bulk_lookup_lf` (512 B hit-mask zeroing, positions init, change
     counter), paid once per tuple. It can only be removed by our own
     lock-free cuckoo (§31.5 item 1).
   - 1 tuple at 1M rules (+6%, P-core): the hypothesis is prefetch pacing.
     Computing all hashes first delays the first bucket prefetch; DPDK's own
     path interleaves hash and prefetch. Test with a per-table choice (DPDK
     hashing for tables beyond L3, inline below; decided at create per
     D-011), or by interleaving, and measure ABBA.
2. **Mode W infrastructure:** per-worker SPSC operation rings, drained at
   the scheduler-round boundary into worker-private replicas or shards, with
   completion counters. No grace period or pause is needed for W-owned
   state (D-013).
   **Not built yet, and why (2026-09-27):** no current module needs
   control-to-worker operation rings.
   - NAT's commands mutate nothing.
   - DRR's commands are two scalars, now atomics (D-019).
   - DRR's cross-worker packet handoff is an ingress ring, not an op ring.

   Build this when two consumers need commands that write worker-owned
   state (D-008's rule). Likely consumers: NAT static mappings or flow
   clear, and the stateful firewall or CG-NAT of Phase N.
3. **Take the remaining pause-bound commands off the global worker
   pause:** BPF is deferred with the `rte_bpf` decision (§31.6, D3).
   URLFilter stays on the pause as legacy (§31.6). L2Forward, ACL and
   HashLB are done (D-017).
4. **DRR is done (D-019).** The task's worker owns all flow state behind
   an MP/SC ingress ring. Open item: skip the ring when the producer is
   the owning worker (−3% today); this needs a race-free notion of the
   owner across task moves.
5. **Prior-art study before transactions: done (D-020, 2026-09-27).**
   Borrowed:
   - `rte_swx`'s two-phase commit (all fallible work first);
   - P4Runtime's per-operation results in request order, strict
     serializability and named atomicity levels.

   Diverged:
   - BESS orders dependent operations itself, where P4Runtime makes
     clients split batches;
   - `request_id` idempotency, which P4Runtime lacks;
   - optimistic generations instead of election;
   - no double-buffered tables;
   - no global barrier, which is VPP's default for non-mp-safe handlers.
6. **G1.2b/c core and unary RPC: DONE; scope snapshots done as a primitive (D-050).**
   D-021/D-025/D-032 and their tests establish dependency-safe transactions,
   typed unary RPC, reference-safe ExactMatch/WildcardMatch/Router/Meter
   providers, and the basic session vertical slice.
   - The live daemon creates/removes the rule, meter, route and next hop
     transactionally, then checks packets. The traffic-under-update bench
     churns the rule and its meter/next-hop results through
     `live_transaction_bench --chain session`, which forwards packets through
     the meter and router (`docs/benchmarking.md`).
   - D-027's `live_transaction_bench.py` measures Mpps under unary ExactMatch
     rule churn. The C++ bench's `--chain session` mode measures the full
     session chain instead.
   - Scope snapshots (M8, D-050): `ScopeTable<Version>`/`ScopeResource` with
     `CONSISTENCY_SCOPE_SNAPSHOT` over the RPC, refused (not downgraded) for
     resources that cannot provide it. The earlier packed `ScopeCell` word was
     deleted.
   Done since 2026-10-01: the Python SDK rebuild (D-146); the shipped scope
   consumer (D-197); production streaming (Go, C++ and Python SDKs over
   `Control.TransactionChannel`); `GetSystem` and capabilities (G1.3, D-225);
   G1.4 stats/events on the shipped surfaces (`WatchEvents`/`EventHub`,
   `WatchCounters`, D-210 final values; D-211); the C++ SDK and bessctl on the
   public SDK (G1.6, G1.7; legacy commands retired by D-226). No G1 item is
   pending.
   Generic Mode W remains intentionally deferred until two consumers need it
   (D-008, item 2 above).
7. **Graph changes without pauses:** publish connections and tasks via RCU.
   Destroying a module then waits for a grace period, never a pause
   (D-013).
8. **Hardware steering (partial; #215, D-070):** replace the PMD's driver-name
   GTP checksum inference (`core/drivers/pmd.cc`) with exact capability tests
   and a conservative fallback. Real-NIC `rte_flow` validation is C-HW.

### 31.4 Performance and ISA (per the user: compiler features first, hand-rolled last)

1. **Function multiversioning, if an ISA A/B shows native materially beats
   corei7.** Order of preference:
   - build flags (native/v3 for deployment);
   - compiler multiversioning: GCC/Clang
     `target_clones("default","arch=x86-64-v3","arch=x86-64-v4")` on
     batch-level kernels only, never inlined helpers (each call pays an
     `ifunc` indirection). Candidates: mask batch, hash batch, ExtractPlan
     `ExecuteBatch`, the staged probe loops, the masked merge;
   - portable SIMD (`std::experimental::simd`, C++26 `std::simd`);
   - hand-written intrinsics or per-ISA copies only with a measured need.

   DPDK's model, for reference: compile-time `machine`, plus runtime
   dispatch for a few libraries (`acl`, `fib`, `net` CRC, `member`, `efd`
   and `hash` CRC) via `rte_cpu_get_flag_enabled` and
   `rte_vect_get_max_simd_bitwidth`.
2. **ISA review findings** (uops.info, Alder Lake-P/E and Zen 3/4/5):

   | operation | finding | action |
   |---|---|---|
   | `crc32 r64` | 1 uop, 3-cycle latency, 1/cycle (3/cycle on Zen 5) | optimal for keys up to 64 B; per-key chains overlap out of order; nothing to do |
   | `bsf` vs `tzcnt` | equal on Intel and Zen 4/5; `bsf` is 6 uops, 1 per 3 cycles on **Zen 3** against `tzcnt`'s 2 uops, 2 per cycle | needs BMI1: native/v3 builds or multiversioning |
   | `blsr` (`x & (x-1)`) | 1 uop with BMI1, 2 instructions without | same |
   | key compare | fixed | equality-only kernel |
   | masking | one scalar AND per 8-byte key; wider keys vectorize on native | fine |
   | signature compare (inside `rte_hash`) | SSE2 `pcmpeqw` twice per lookup; AVX2 `vpcmpeqw ymm` could do both buckets | one uop, inside DPDK; not pursued |
   | `pause` | ~160 cycles on the Alder Lake P-core, ~62-65 on its E-core and on Zen | only in control-side spin loops (grace waits, benchmark loops); never on the packet path |
   | atomics on the packet path | acquire/release compile to plain `mov` (x86 TSO); quiescence is one load and one store | nothing to do; no locked instructions except `kShared` meters |

2a. **Instruction sets beyond v3** (the full survey is in D-016). Nothing
    is critical today. Target, in order, when each pays:
    1. AVX-512/AVX10 `target_clones` variants for wide-key masking and
       candidate compaction (`vpcompressd`);
    2. WAITPKG `umwait`/`tpause` for idle workers (with power-aware idle);
    3. an APX variant once hardware exists (Intel SDE for correctness
       before then).
3. **CRC linearity for tuple-space search:** CRC is affine over GF(2), so
   the hash of `key & mask` can be assembled from per-byte contributions
   computed once per key. Each extra tuple then costs a few XORs, not a
   hash. Worth it only if hashing shows up again after D-015.
4. **Tuple pruning:** order tuples by their highest priority and stop early
   once a packet's match beats every remaining tuple. It only helps when a
   whole batch has matched; measure first.
5. **Clean up the unused `found` warning** in
   `dataplane/update_scale_bench.cc` (Clang).

- **Transaction engine per-operation overhead** -- done for now (D-021
  amendment 4: −24..−57%, and 100K sessions/s under load met). The notes
  below are kept for further trimming.
  Originally 307 ns
  for a one-operation transaction against 44 ns for a direct table write.
  To try: interned resource handles instead of name lookups, typed ops
  instead of `std::any`, small-vector staging with no per-op heap
  allocation, and batching reference-count updates. Measure with
  `transaction_bench` `BM_SingleRule` and the session benchmarks.

### 31.5 Options kept open (decide with evidence)

1. **Our own lock-free single-writer cuckoo** (option 3 from 2026-09-26):
   the K3 table layout with DPDK's LF write protocol:
   - entries written before their bucket slot is published;
   - a change counter across displacements;
   - slot reuse after a grace period (already in place).

   It would remove `rte_hash`'s per-call bulk setup (§31.3 item 1). D-001
   rejected it unless the gap mattered; revisit if an ISA A/B or a real
   pipeline shows the residual matters.
2. **A versioned-slot table** that drops QSBR for inline values (D-013).
3. **Backend consolidation** (D-009): after WildcardMatch and L2Forward
   settle, keep `ConcurrentExactTable`/`ConcurrentMaskedTable` for
   runtime-updated state, one immutable backend, and Small/Direct only
   where measured to win.
4. **Decision-benchmark manifest and runner**
   ([history log](docs/history/modernization-log.md), section 26):
   `tools/ab_bench.py` is the engine to build it on.
5. **Server-class validation:**
   - every number so far is from one laptop;
   - the multi-worker lookup penalty (entry 89) is unexplained;
   - no NUMA and no real NIC so far.
6. **gRPC replacement:** only if a single control stream must exceed about
   20M ops/s (D-005).


### 31.6 Network functions and UPF (Phase N; D-008)

The full Phase N catalogue (section 29) is in the
[history log](docs/history/modernization-log.md).

- **N0 virtual interfaces first**: V1 software vif, demux,
  egress and ARP/ICMP; V2 kernel exception path; V3 `rte_flow` offload
  with software fallback; V4 v2-API objects in transactions. The
  foundation for N1/N2. UPF can run N3/N6/N9 on DPDK/SR-IOV vifs, with
  N4 either on a kernel-owned port (Kubernetes default network) or punted
  from a vif on a shared NIC. The fast-path-versus-kernel protocol split
  is in the archived Phase N plan.
- Missing L2/L3 basics:
  - N1 learning bridge;
  - N2 IPv4 router with ARP/ICMP;
  - N3 ECMP;
  - N4 IPv6;
  - N5 VRFs;
  - N6 policer and shaper;
  - N7 mirroring.
- Reference stateful NFs:
  - N8 conntrack + firewall;
  - N9 CGNAT;
  - N10 L4 load balancer;
  - N11 IPFIX;
  - N12 IPsec.
- Generic gaps, each listing its non-UPF consumers:
  - a dataplane-to-control event path;
  - per-worker timers;
  - flow affinity;
  - per-object counters at scale;
  - a kernel exception path;
  - IPv6 tables.
- Service pipelines: edge router, L4 LB, and UPF with value-add services.
- UPF stays a plugin and comes last. A core feature needs at least two
  non-UPF consumers.
- Neighbour handling (ARP/ND) lives in the router NF, not the core
  `Router`, per the external review.
- **URLFilter is legacy (2026-09-26).**
  - **What it does today:** matches only the cleartext HTTP `Host` header
    and path, then resets the connection. It sees nothing over HTTPS. It
    is a demo from the original BESS paper and is limited to one worker.
  - **Decision:** left on the worker pause, with no modernization effort.
  - **A modern replacement, if an NF needs one:** a name classifier that
    reads SNI from the TLS ClientHello and from QUIC Initial packets. QUIC
    Initials are protected with keys derived from a published salt, so
    anyone can remove the protection.
  - **Caveats:**
    - Encrypted Client Hello (ECH) hides the real SNI, leaving only the
      outer (public) name;
    - DNS-based signals and IP reputation become the fallback.
  - **For pattern matching, explore Intel Hyperscan** (multi-pattern regex
    and literal matching, SIMD, streaming mode across segments; the user
    asked for this note):
    - **licensing** (checked 2026-09-27):
      - `github.com/intel/hyperscan` is BSD-3 and still gets maintenance
        on the 5.4 line (security fixes in Aug/Sep 2026; tag
        `v5.4.2.1`; last GitHub release v5.4.2, Apr 2023);
      - Intel's new versions (5.5+) are developed internally under the
        Intel Proprietary License. That is Intel's statement, quoted in
        Vectorscan's README;
    - **Vectorscan** (VectorCamp) is a BSD fork of 5.4 with regular
      releases (5.4.13, Aug 2026), for x86, Arm NEON/SVE and POWER. The
      API is the same, so the two are interchangeable at build time.
      Vectorscan is the likely candidate (Phase D fit), with Intel's 5.4
      line as the alternative on x86;
    - evaluate against a plain host trie or `rte_hash` for exact names;
    - pattern databases compile once per rule-set change, so this is a
      mode G swap, with the old database freed after a grace period.
  - **Consumers:** a secure web gateway or edge policy NF, parental or
    enterprise filtering, and SNI-based steering in an L4/L7 LB.
- **BPF → `rte_bpf` (D3): DEFERRED (2026-09-26, per the user: record
  now, come back at the end).** The BPF module stays on its own JIT and on
  the worker pause until this is decided.
  - **Landed groundwork, not used by the module:**
    - `core/utils/bpf_program.{h,cc}` (`BpfProgram`): `pcap_compile`, then
      `rte_bpf_convert`, then a repair pass, then `rte_bpf_load`, then the
      JIT;
    - `core/utils/bpf_program_test.cc`: a differential test against
      libpcap's `bpf_filter()` covering 41 expressions and 4,000 generated
      packets, each whole and split across two mbufs.
  - **Two DPDK bugs found by that test** (DPDK 25.11.3, and still on `main`
    as of 2026-09-26). Both are worked around in `BpfProgram::Repair`, and
    each workaround was mutation-checked once (without it, the test fails
    or crashes):
    1. `lib/bpf/bpf_convert.c` gives classic indirect loads (`[x + k]`)
       the base register `BPF_SRC(code)`. Bit 0x08 is part of the size
       field for loads, so halfword loads get X by accident, while byte and
       word loads get A. `tcp[tcpflags]`, `tcp[13]` and `udp[8:4]` read the
       wrong offset.
    2. In `lib/bpf/bpf_jit_x86.c`, `emit_tst_imm` emits TEST r/m64, imm32
       (`F7 /0`) with an `imm_size()`-sized immediate, which is one byte
       for k in −128..127. `jset #k` with a small k then corrupts the code
       stream: a wrong verdict or SIGSEGV. The workaround rewrites such a
       jset as `mov64 r9, #k; jset rA, r9` and remaps the jump offsets.
  - **What DPDK tests and claims:**
    - `app/test/test_bpf.c` `bpf_convert_autotest` converts and loads
      about 20 pcap filters, including flag tests. It executes only `ip`
      and `not ip` on one packet, and never compares verdicts;
    - the programmer's guide lists "cBPF" under unsupported features,
      although `rte_bpf_convert` exists and `dpdk-dumpcap` uses it for
      capture filters, which are probably affected by both bugs.
  - **To do when resumed:**
    1. **Upstream the fixes, following DPDK's contributing guide:**
       - `git format-patch`, a `Fixes:` tag and `Cc: stable@dpdk.org`;
       - `devtools/checkpatches.sh` and `check-git-log.sh`, a
         `Signed-off-by`;
       - `git send-email` to dev@dpdk.org, Cc the lib/bpf maintainer from
         MAINTAINERS.

       Include a test: extend `bpf_convert_autotest` to execute each
       sample filter and compare against libpcap `bpf_filter()` on crafted
       packets (a differential test), run with and without the JIT. Confirm
       with the user before sending (it is an outward-facing action).
    2. **Hunt for more bugs before trusting it:**
       - a wider differential corpus: every pcap primitive, random
         expressions, and fuzzed packets and instruction streams;
       - the interpreter and the JIT compared against each other;
       - the arm64 JIT under emulation (it has no mbuf-load support, so it
         interprets).
    3. **Decide whether to move** (D3 acceptance criteria). The external
       review of 2026-09-27 adds conditions: keep `rte_bpf` an isolated
       experiment until the cutover evidence is complete, and never remove
       the existing JIT merely to reduce code. Cutover needs:
       - representative performance comparisons;
       - chained-packet semantics: `rte_bpf` reads across segments, while
         the BESS JIT sees only the first segment, a visible behaviour
         change for filters on long packets;
       - verification on each architecture;
       - an explicit decision on maintaining the two DPDK workarounds
         until upstream fixes land.

       The D3 criteria themselves:
       - equivalence (above);
       - an ABBA comparison against the old BESS JIT;
       - maintenance and security.

       Options: move to `rte_bpf` with the repair pass, or keep the BESS
       JIT (which reads only the first segment), or both behind a flag.
    4. **Longer term, offer eBPF to module users directly** (programs from
       ELF via `rte_bpf_elf_load`, clang-compiled C, maps and helpers
       permitting), with pcap-filter kept as the compatibility front end.
       DPDK's eBPF is the supported path; cBPF only arrives through
       conversion.
    5. **Take BPF off the pause with mode G.** Each published filter set
       owns its programs, freed after a grace period. Also fix the current
       module's bugs:
       - `delete` leaks the mmap'd JIT code;
       - a failure partway through `add` keeps the earlier filters;
       - `priority` is narrowed from int64 to int.

### 31.6a Tracked in other sections

- **Section 27 (Phase L):** L1 measurability (per-module counters; it also
  explains the entry 89 multi-worker penalty), bulk output partitioning,
  cross-worker handoff and the batch-size study.
- **K8 fragmentation/reassembly:** consumer-driven; requirements are in the
  [archived K8 section](docs/history/modernization-log.md#k8--generic-ipv4-fragmentationreassembly--pending-consumer-driven).
- **Phases D, F, H, I and C-HW:** sections 16, 17, 18, 19 and 5.
- **Historical UPF consumer program (section 28) and Phase N plan (section 29):**
  in the [history log](docs/history/modernization-log.md).

### 31.7 Recurring checks

- **On every DPDK upgrade:** each `deps/dpdk-patches/` patch must apply or be
  removed (D-131); `RteFibTest.*` and the `/Fib` route tests must pass.
  The CI tests in D-007 must pass; they pin every DPDK behaviour we rely
  on. Re-run `BM_Lookup`, `occupancy_bench` and `grace_period_bench`.
- **On new hardware:** re-run the D-006 and D-011 tuning checks and the
  §31.4 ISA A/B.
- **On any new concurrent structure:** a deterministic invariant test,
  mutation-checked once (D-007).
  - Every shared word a writer stores atomically must also be read
    atomically. No plain or vector loads of shared state, even when a match
    is re-checked afterwards: that is a data race in the C++ memory model
    (external review, 2026-09-27; the L2 probe fix, entry 101).
  - A ThreadSanitizer run of the churn test is the one-time check.
- **Before raising update rates, or after changing quiescence or
  reclamation:** `grace_period_bench` is a regression gate (external
  review, 2026-09-27). Grace-period length bounds the spare-slot headroom a
  table needs at a given update rate (D-010, D-012).
- **Before adding a module to the no-pause catalogue:** validate every
  input that can make the packet path misbehave. That covers range, empty
  lists (the HashLB gate list, entry 101) and duplicates. Add a live-worker
  regression showing that a refused command leaves the working
  configuration in place.

## 25. Known lower-priority research/backlog

These remain useful, but should not distract from the active work above.

- graph-aware mbuf recycling research after a desired-state graph
  representation exists;
- power-aware scheduler idle/wakeup design;
- C++26 `std::simd` prototype when toolchains/library maturity justify it;
- stable external plugin C++ ABI;
- PGO/BOLT/ThinLTO only after representative workloads and architecture settle.

---



---

## End state

### Software-only end state

Ignoring hardware-gated validation, the modernization effort is software-complete when:

```text
Build
    Meson-only, reproducible, pinned dependencies, strong CI

Packets
    native rte_mbuf, multisegment/extbuf, explicit safe ownership

Ports
    PMD-centric, capability-aware, generic vdev path

Control
    C++ desired-state/transaction core inside bessd
    generation/conflict/rollback semantics

Mutable dataplane state
    RCU/QSBR-managed generations
    ActionId/object tables
    unified classifier
    generic meters
    worker-local stats
    route/next-hop abstraction

SDKs
    thin Go and C++ transactional bindings
    no client-side BESS orchestration/rollback

Portability
    scalar + x86 + ARM architecture boundaries
    measured runtime ISA selection
    BPF backend decision complete

Operations
    install/package/release/SBOM/observability paths established

Safety
    strong IDs and compile-time invalid-state prevention where useful
    sanitizer/static-analysis coverage appropriate to the codebase
```

Hardware validation can then be performed as a dedicated lab phase without blocking the software architecture.

---


### Hardware validation end state

When suitable hardware becomes available, validate as one focused program:

```text
VFIO physical NIC
    ↓
single/multi-queue RX/TX
    ↓
MTU / jumbo / scatter
    ↓
RSS / affinity
    ↓
cross-worker forwarding
    ↓
AF_XDP zero-copy where relevant
    ↓
MBUF_FAST_FREE
    ↓
MT-lockfree Tx / lock elision
    ↓
semantic rte_flow MARK(ActionId)
    ↓
hardware meters if useful
```

Every hardware acceleration must retain a software fallback with identical BESS semantics.

---


### Final architectural principles

1. **BESS owns mechanisms; applications own domain semantics.**
2. **`bessd` owns transaction semantics; clients submit desired state.**
3. **Language SDKs are bindings, not orchestration engines.**
4. **Static-ish graph, dynamic state.**
5. **Publish immutable state; avoid mutating structures read by workers.**
6. **Use RCU for lifetime, not as a substitute for writer synchronization.**
7. **Expose semantic capabilities, not raw DPDK internals.**
8. **Keep DPDK PMD-specific configuration in DPDK devargs unless BESS has a portable semantic reason to abstract it.**
9. **No packet-path shared ownership/refcounting abstractions.**
10. **Optimize only after correctness and representative measurement.**
11. **Hardware absence must not stall software architecture.**

