# BESS Modernization — Progress & Roadmap

This document exists so any agent (or human) picking up this work — in this
session or a fresh one — can get oriented without re-deriving context. Update
it as you go: append to the log, move backlog items to "done", and add new
findings under "known issues" as you hit them. Keep entries factual and dated;
this is a working log, not marketing copy.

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
- **Commit author identity**: the WSL sandbox auto-set a wrong identity
  (`root@PARAM.localdomain`). Environment-specific -- on the Arch machine this
  session moved to, commits are authored correctly (`Saikrishna Edupuganti
  <6157640+krsna1729@users.noreply.github.com>`, entries 32/33), and `git
  config user.*` is the thing to check rather than assume. Fixing history
  would still need the user's go-ahead, per standing git-safety rules.
- **`all_test` leaves SIGABRT entries in `coredumpctl` by design**: they
  are gtest death-test children -- 7 `EXPECT_DEATH` statements in
  `core/bessd_test.cc` (the `CheckRunningAsRoot.*`, `WritePidFile.*`,
  `ReadPidFile.*`, `TryAcquirePidfileLock.*`, `CheckUniqueInstance.*` cases)
  and 3 in `core/runtime/memory_test.cc`. There is no `BessdTest` suite; that
  wrong guess cost this session a phantom hunt. `coredumpctl info <pid>` settles
  it in one line: a death-test child's *command line* carries
  `--gtest_internal_run_death_test=<file>|<line>|...`. How many fire varies
  with which cases skip by environment (~6-7 observed of the 10). A green
  `all_test` summary plus such entries is *not* a crash -- and a deliberate
  abort looks identical to a notification system (this session aborted
  `python3 -c 'import os; os.abort()'` on purpose, as a control), so read
  the command line before concluding anything. `ulimit -c 0` does not
  suppress the *entry* (piped `core_pattern`) but does suppress the core
  itself: `Storage: none` with no size, versus a stored path plus
  `Size on Disk` when real.
- **Building/testing on a rolling-release host** (Arch, g++ 16, glibc 2.42+,
  glog 0.7, protobuf 36, grpc 1.83 — verified 2026-09-19, entry 32) needs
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


## Phase E: Meson cutover — COMPLETE

Phase E is closed as of `e8c8e176` on `develop`. Meson is the sole BESS build
entrypoint; DPDK bootstrap is separate and checksum-pinned; C++ and Python
protobuf generation is build-tree-only; native unit tests, Python tests,
module integration, benchmarks, sample plugin, install layout, and AF_XDP
artifact checks are first-class Meson targets. No dataplane ownership,
`MBUF_FAST_FREE`, `PortOut`, plugin ABI, or DPDK-version behavior changes are
part of this phase.

CI (`35615217363` at `e8c8e176`) is green for both `Meson (gcc)` and
`Meson (clang)`: bootstrap, configure, build, AF_XDP artifact checks, all
Meson tests, install staging, and the installed Python client smoke all pass.

Phase E intentionally does not publish an external plugin-development package:
installed BESS headers and pkg-config/Meson dependency metadata remain part of
the later plugin-ABI work. The in-tree sample plugin is the only supported
plugin build surface for this phase.

The installed tree also does not provide a `bin/bessctl` entrypoint. The
control-plane CLI remains source-tree tooling while its redesign is pending
(see §14.4 in the roadmap); Phase E verifies the installed Python API
separately.

**Superseded (D-037, D-041, D-120, D-135, D-140):** the installed tree ships
`bin/bessctl` as the `bessd` multicall and the external `bess-dev` plugin
package; the Python runtime and legacy client are gone. The paragraphs above
record the Phase E closure state.

## Status snapshot

**Current status (2026-12-26).** The latest signed release is **v1.1.0**
(`6176dd10`, 2026-12-26), with Linux x86_64/aarch64 packages, `.deb`, image,
standalone `bessctl`, the C++ SDK (`bess-sdk` .deb) and a Python SDK wheel on
GitHub Releases; the Go SDK is the `sdk/go/v1.1.0` module tag.
The G1 public API/SDK program and the transactional dataplane, statistics,
events and steering primitives are landed; the C++, Go and Python SDKs cover
the same control operations. Remaining software work is tracked in §31.3,
§31.4 and sections 27-29: small-table miss cost, Mode W rings when a consumer
exists, pause-bound BPF/URLFilter commands, DRR's same-worker ring skip, RCU
publication for graph changes, Phase L batching, Phase N functions and
consumer-driven K8 fragmentation. Hardware validation (C-HW) is a separate
gate. Python index publishing awaits Trusted Publisher configuration
([docs/ci-parity.md](docs/ci-parity.md)).

### Roadmap end-state status (updated 2026-12-26)

Against `BESS_Modernization_End_State_Roadmap.md` (milestones M0-M27, Appendix J). Each milestone's record is its
decision (docs/decisions.md) and log entry; the performance matrices are in `docs/performance-contract.md` sections 4
and 5; hardware status in `docs/compatibility.md`.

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
handoff cite their evidence; see §14 and §31.3 for details.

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

**Historical G0 closure evidence:** The counts in the following paragraph record
G0's original verification checkpoint, not the current full-suite count. Current
roadmap status and the later GCC/Clang suite checkpoint are summarized here and
in the current handoff below.

Phase E is closed, and **Phase G0 is complete** (seven commits, entries 41-49):
the control plane is a real C++ subsystem -- `RuntimeState` owns every mutable
instance, `PipelineSpec`/`PipelineSnapshot` describe desired and active state,
validation is side-effect-free, diff and planner are deterministic, and
`ApplyPipeline()` runs multi-object transactions with rollback, a generation
counter, optimistic concurrency and engine-decided quiescence. Verified on GCC
and Clang: 41 native test binaries, 22/22 module integration files against a
foreground daemon, and the wire-parity script.

**Earlier K1–K3.3 completion checkpoint (entries 54–64; later K3 and K4 work
follows below):** The modern-glog daemon-mode recursion was fixed, **K1
completed** (entries 55-57), and **K2, K2.6, K3.1, K3.2, and K3.3 completed**:
`RuntimeState` owns one dataplane `RcuDomain`, workers register/online/offline/
unregister around the pause boundary, the scheduler reports quiescence at a safe
task boundary, and `RcuPtr<T>` publishes and retires immutable state with an
acquire-load read path. K2 adds `StrongId<Tag, Rep>`/`ActionId`, the immutable
`ObjectTable<Id, T>` with a mutable builder, and a benchmarked flat
inline generation-owned representation. K2.6 constrains the id/hash substrate,
makes batch-size mismatch a caller precondition, corrects the benchmark's exact
object sizes and hot-field layout, and measures sparse high-water occupancy
against a flat validity bitmap and indirect storage. K3.1 adds the reusable
`bess::classifier` substrate without touching `ExactMatch`, `WildcardMatch`, or
`ACL`: resolved runtime schemas compile into exact-width extraction and result
placement plans, typed users get a metadata-free constrained API, runtime
backend selection is generation-level type erasure, and one immutable generation
owns extraction, backend, and placement state.
Generation ownership remains flat; `optional<T>` is kept for its general
move-only semantics, while sparse bitmap/indirect policies remain benchmark
candidates rather than public types. K3.2 delivers the exact-backend laboratory
and result-transport pressure fixes (`RuntimeExactBackend<Result>`, hit masks,
`PackedValueStore`, `CuckooExactBackend`, `RteHashPositionBackend`,
`RteHashDataBackend`, `SmallExactBackend`, `DirectExactBackend`, and normalization
 masks), benchmarked across multiple batch sizes and rule counts, while leaving
`ExactMatch` untouched until K3.3. K3.3 migrates `ExactMatch` onto the runtime
classifier (forced Cuckoo backend, dense packed keys, per-packet extraction
validity, `PreResume` metadata-offset refresh with fail-closed generations),
proven by a legacy-vs-new differential test and before/after benchmarks.
K3.3.1 and K3.3.2 are committed fast-path follow-ups recorded in entries
65-66. K3.4 adds the typed-author surface for the same exact-match family: the
typed backends accept an author's own `Key`/`Hash`/`Equal` without a
`KeyTraits` registration or `ByteKey`, `ExactTable` is decoupled from the key
concept, `BatchExactBackend` names the result type explicitly, and a
three-rung benchmark (author loop / `ExactTable` / runtime-generic) records the
comparison without declaring a winner.
K3.5 adds the generic masked/tuple-space substrate
(`classifier/masked_exact.h`) as a library. K3.6 migrates `WildcardMatch`
onto it: immutable RCU generations, dense `ExtractPlan` extraction under
`kCheck`, last-write rule canonicalization, the module's own field/tuple
ceilings, and all seven documented legacy defects plus the missing
`MAX_FIELDS` check fixed by the new ownership model. K3.6.1 and K3.7
attribution pin the benchmark source/priority oracle, and K3.7.1 now validates
wide default gates before narrowing in both migrated modules, removes the
masked-backend result scratch from the packet stack, and records the candidate
ID storage contract. K4.1 now adds the read-only packet-chain cursor described
below; K4.1.1 hardened its 32-bit length boundary, typed-read fast path, and
benchmark attribution; K4.2/K4.2.1 now add checked in-place mutation,
payload-ownership, and descriptor-ownership primitives. K4.3a, K4.3a.1,
K4.3b, and K4.3b.1 are CLOSED; K4.3c adds allocation-free cross-segment
prefix/suffix removal and completes K4 packet topology/ownership mechanics.
K4.4a/b software checksum semantics and TX finalization are complete. PMD
reconfiguration now prevalidates rejectable MTU/scatter changes before stopping,
updates administrative state on both up and down transitions, and restores the
previous RX configuration and admin state after a post-stop failure. If rollback
itself fails, PMD state is marked degraded and further updates are rejected
until reinitialization rather than claiming the old hardware state was restored.
K4.5 records a benchmark-only comparison of runtime-generic and compile-time-
specialized batch bodies; no production executor, loop migration, or prefetch
policy is adopted. Its lookup study separates the fixed-batch hot-loop floor
from a pre-generated working-set run: tables are populated to 50% load, lookup
modes are hot-hit, uniform-hit, miss, and 50/50 mixed, and the working set
cycles through 32 deterministic batches (up to 1,024 packets). Isolated GCC
and Clang JSON matrices are retained under the two build directories; the
working-set matrix contains 384 cases per compiler. The separate real-PMD/NIC
interoperability matrix remains pending because no suitable device is
available; it does not block K4 software closure.
**K5 generic metering is complete (2026-09-25, entry 78).** `core/meter/`
wraps DPDK `rte_meter` (srTCM, trTCM, RFC 4115 trTCM) in a BESS resource
layer: typed specs with per-rule validation, interned immutable profiles,
one-cache-line states bound to their profile, explicit worker-exclusive vs
shared (spinlocked) placement, a monotonic clock clamp, and `MeterSet`
generations whose states are shared across generations and carved from
per-socket slabs whose slots return only when the last referencing generation
is destroyed. Differential tests prove colour-for-colour agreement with raw
`rte_meter`; GCC and Clang full Meson suites pass 83/83.

**K6 worker-local statistics is complete (2026-09-25, entry 79).**
`core/stats/` adds `WorkerLocal<T>`, a seqlock-grouped single-writer
`WorkerSlots` store, `CounterSet` and `WorkerHistogram` with generation- and
epoch-stamped snapshots, controller-side baseline resets and checked deltas,
plus a typed `dataplane::WorkerId`. The `Track` gate hook is migrated onto it
(its reset no longer pauses workers). GCC and Clang full Meson suites pass
85/85.

**K7 routes and next hops is complete (2026-09-25, entry 80).** `core/route/`
adds `LpmRouteTable`/`RouteTable<Value>` (a live `rte_lpm` updated in place
by one serialized writer, lock-free readers, tbl8 reclamation through the
runtime's own QSBR), `Router` (routes -> `NextHopId` -> `NextHop` with
egress, neighbor state and L2 addresses, publication ordering enforced), and
`RewriteL2`. `IPLookup` is migrated: a route change is one in-place update
(0.5-33 us) instead of a full rebuild (9-341 ms).

**K4.6 (entry 81) revisited K4.5:** its "no generic prefetch policy" stands,
but its evidence never reached dependent-miss tables. Stage-major batch
execution (`dataplane::RunStages`) now drives ExactMatch's cuckoo lookup
(-26% at 16K entries, up to -48% at 1M with 32-byte keys) and `MeterSet`;
`rte_lpm` measured no gain and stays plain. **K4.6b (entry 82)** extended the
sweep to NAT, L2Forward and WildcardMatch, replaced the hand-chosen body with a
cache-geometry-aware selector (`ResolveLookupBody`), and fixed two L2Forward
table bugs (a 2017 slot-stride bug left 75% of entries in full 4-way tables
unreachable). GCC and Clang full Meson suites pass 91/91.

The active software scope K1-K7 is closed. Meson/Ninja remains the build graph,
with pinned DPDK 25.11.3. The registered Meson suite has 80 targets. At the
2026-09-24 local verification checkpoint, the full GCC and Clang test suites
both passed all 80 targets on CPUs 0–3. After the final benchmark-registration
portability change, `utils_copy_bench` was rebuilt in both build trees; the
`utils_copy_bench` and `packet_tx_checksum_bench` smoke tests then passed 2/2
under each compiler before the full no-rebuild suites. The full suite command
was `taskset -c 0-3 meson test --no-rebuild --print-errorlogs -j4`. GitHub
Actions run `36040126078` then passed both GCC and Clang builds, full Meson
suites, AF_XDP artifact checks, install-tree checks, and the installed
Python-client check on code revision `61a6bb43`. Its only annotation was the
non-blocking Node.js 20 deprecation notice on the existing cache/checkout
actions.
K3.4-K3.7's own targets (the typed-, masked-backend, extract-plan, and
migration unit binaries, the WildcardMatch module test, `classifier_typed_bench`,
`classifier_masked_bench`, and `modules_wildcard_match_bench`) pass under GCC
and Clang, with the sanitizer coverage noted below.
The classifier extract-plan and masked-backend tests pass under ASan+UBSan.
The new `packet_cursor_test` is sanitizer-compiled but cannot execute here:
DPDK EAL fails its VA/legacy-memory initialization under ASan with an IOVA
DMA-mask allocation error. `modules_exact_match_migration_test` retains the
pre-existing generated-protobuf `CommandResponse`/`Any` null-descriptor SEGV;
the same environment issue remains in `modules_wildcard_match_test`.
`-Daf_xdp=required` configuration, install staging, generated build-tree
protobuf imports, and source-tree hygiene checks also pass.

## Completed work (chronological, with commit hashes on `develop`)

1. **`a077810d`** — CI baseline: GitHub Actions replacing Travis (Bionic/DPDK
   19.11 container), Ubuntu 24.04 runner, Python 3 only. Added `!.github/`
   exception to `.gitignore` (its blanket `.*` rule was silently eating any
   workflow file — likely why this repo never had Actions before).
2. **`7feced65`** — Dropped remaining Python 2 `__future__` imports repo-wide;
   pinned `requirements.txt` floors (was fully unpinned); validated the
   pinned versions by actually generating C++/Python stubs from the real
   `.proto` files against them.
3. **`6caaee44`** — **The big one**: ported DPDK 19.11.4 → 25.11.3 LTS.
   - `build.py`/`core/Makefile`: DPDK now built via Meson/Ninja (the legacy
     Make build never produced a pkg-config file at all — this is *why*
     `core/Makefile` used to hardcode `RTE_SDK`/`RTE_TARGET` source-tree
     paths instead of using pkg-config like its other deps).
   - `core/packet.h`: **found and fixed a real, previously-undetected
     ABI-drift bug.** `Packet` overlays itself on `struct rte_mbuf` via a
     hand-written union mirroring DPDK's field layout (for zero-copy
     performance). Verified via a compiled `offsetof()` program (not just
     reading headers) that DPDK 25.11 moved `rte_mbuf::pool` from byte
     offset 72→56, `::next` from 80→64, and removed the old fixed
     `timestamp`/`userdata`/`seqn` fields entirely (replaced by a
     36-byte `dynfield1[]` reserved area). None of this tripped the
     existing `static_assert`s (they only checked total size), so it would
     have **silently corrupted `pool`/`next`** — exactly the failure class
     upstream `NetSys/bess#1050` described for DPDK 20.11+, now reproduced
     with concrete numbers for 25.11. Fixed the layout and added
     `offsetof`-based `static_assert`s (in a never-called member function,
     so they run in "complete-class context") pinning every field this
     union depends on, so a future DPDK bump can't silently break it again.
   - `core/drivers/pmd.cc`: `struct rte_bus`/`struct rte_pci_device` are
     opaque in the public API now — ported to `rte_bus_name()`/
     `rte_dev_name()` accessors. `rte_eth_stats`'s per-queue fields
     (`q_ipackets` etc.) were removed upstream; **not** reimplemented (see
     backlog below) — `queue_stats[][]` just stays zero now, same as it
     already did for the driver exclusion list this replaced.
   - `core/dpdk.cc`: three renamed EAL CLI flags
     (`--master-lcore`→`--main-lcore`, `--lcore`→`--lcores`,
     `--iova`→`--iova-mode`). This was the actual reason `all_test` was
     silently crashing before this fix.
   - Deleted two DPDK-19.11-specific patch files (`deps/*.patch`) whose
     target paths (`lib/librte_*`) don't exist post-DPDK-21.11's directory
     rename (`lib/librte_ethdev` → `lib/ethdev` etc).
4. **`9e8c4af1`** — Fixes from an **Opus 5 review** of commit 3 (see
   "Review process" below): a real regression in PCI-address port lookup
   (wrong sprintf format vs DPDK's actual `PCI_PRI_FMT`), a real build bug
   (`-no-pie` leaking into the shared-object/plugin link rule, breaking any
   plugin build), plus robustness fixes (pkg-config `-march` override,
   Debian-specific `-lcares` substitution made conditional, `make clean`
   requiring pkg-config unnecessarily, CI workflow never actually updated
   for the new build).
5. **`bd4ba860`** — Python 3.12 compatibility bugs, found by *actually
   running* the ported `bessd` live (not just unit tests): `google.protobuf`
   dropped `FieldDescriptor.label` (upb-backed implementation since 4.21) —
   every single `create_module` RPC crashed with `AttributeError` until
   fixed. `unittest.assertEquals` was removed in Python 3.12 — broke
   ~19 module test files.
6. **`49f1ec86`** — A **real, reproducible crash race** in `core/worker.cc`
   (pure C++ thread/TLS lifecycle code, zero DPDK involvement — found
   because running the full module-test suite live against a real daemon
   restarts workers rapidly, which stress-tests this path much harder than
   unit tests do). `launch_worker()` detached its OS thread; `destroy_worker()`
   only waited for a status flag that flips *before* the thread actually
   finishes and exits. Fixed by joining instead of detaching, plus made
   `run_worker()` defensively re-zero `current_worker` instead of
   `CHECK`-crashing the daemon if it ever isn't pristine. **This commit's
   own stated root cause (glibc TLS-block reuse) turned out to be wrong,
   and it introduced a critical regression — see commit 7, which an Opus
   review of this commit caught.** Left in the log as-is (don't rewrite
   history) since 7 supersedes/corrects it; read them together.
7. **`cfa82e3b`** — Opus review of commit 6 found: (a) **critical**: normal
   `bessctl daemon stop` now aborted `bessd` with `std::terminate()` — 6
   removed `.detach()` without accounting for `KillBess()` (bessctl.cc)
   resuming workers before an async shutdown, so `main()` returned with
   workers still running and their thread handles still joinable, and
   `worker_threads[]` (a namespace-scope global) calls `~std::thread()` on
   exit. **Confirmed by direct reproduction before and after the fix**
   (start `bessd`, build an active pipeline, `daemon stop` — crashed
   before, 3/3 clean after). Fixed with a new
   `detach_all_worker_threads()`, called once at shutdown. **(a)'s
   explanation of *why* workers were still alive turned out to be
   incomplete/wrong too — see 8.** (b) 6's root cause was wrong: the
   review traced glibc's actual TLS init and showed recycled TLS is
   zeroed synchronously inside `pthread_create()`, before the new thread
   runs — "stale TLS reuse" was never possible. The `join()` in 6 is
   still correct, but for a different, more serious reason: it
   serializes worker teardown (`~Scheduler` → `~TrafficClass` →
   `TrafficClassBuilder::Clear()`) against the **global, unsynchronized**
   `std::unordered_map all_tcs_` (`core/traffic_class.cc`, confirmed no
   locking exists around it anywhere) — without the join, concurrent
   mutation of that map from two teardown paths is a real heap-corruption
   race. Comments rewritten to reflect this. (c) Added a defensive `CHECK`
   in `launch_worker()` against reusing a still-joinable slot (the same
   `std::terminate()` failure mode as (a), on the move-assignment).
   (d) Upgraded the `run_worker()` recovery log from `WARNING` to `ERROR`
   with actual diagnostic values, since per (b) a non-pristine
   `current_worker` more likely indicates real corruption than benign
   timing. **Lesson for future work on this file**: verify claims about
   *why* a fix works independently of whether the fix itself is correct —
   6's fix direction was right, its explanation wasn't, and that
   explanation being wrong is exactly what let the shutdown regression
   through unnoticed.
8. **`ecbdd3bc`** — A *second* Opus review, of commit 7 specifically,
   verdict: **"correct and sufficient", no correctness defect found**
   (this review also independently re-audited every process-exit path —
   `exit()` call sites, `LOG(FATAL)`/`CHECK` → `GoPanic` → `_exit`/`abort`,
   signal handling via `SetTrapHandler` (only `SIGSEGV/BUS/ILL/FPE/
   ABRT/USR1`, not `SIGTERM`/`SIGINT`) — and confirmed `main()`'s
   `return 0` really is the only route to static destruction, so
   `detach_all_worker_threads()`'s placement is sufficient, not just
   lucky). Two things it did flag, both fixed in this commit: 7's own
   comments (and its commit message, and entry 7 above) claimed workers
   are alive at shutdown *because* `KillBess()`'s `WorkerPauser`
   destructor resumes them — true only for a bare `kill()` RPC. The
   actual `daemon stop` path (`bessctl/commands.py` `_do_stop`) calls
   `pause_all()` *before* `kill()`, so every worker is already
   `WORKER_PAUSED` by the time `KillBess()` runs, and `WorkerPauser`'s
   constructor only records workers it finds `WORKER_RUNNING` — nothing
   for its destructor to resume in this path. The real, simpler reason:
   nothing on the shutdown path ever joined or detached workers at all,
   regardless of paused/running state. Comments corrected; the fix
   itself was never affected by this (`detach_all_worker_threads()`
   handles both cases identically). Also added an explicit `<cstring>`
   include `worker.cc` was missing (used `memcmp`/`memset` via a
   transitive include only). **Flagged, not fixed** (see backlog): in the
   bare-`kill()`-without-pause-first case, `detach_all_worker_threads()`
   abandons workers that are still actively scheduling, which then keep
   running while the globals they touch are being torn down by static
   destruction — this exactly matches pre-`49f1ec86` behavior
   (detach-at-launch), so it's not a regression, but a stronger fix would
   `destroy_all_workers()` before the detach loop, trading "shutdown
   always completes promptly" for "a wedged worker can hang shutdown".
9. **`f79c20c8`** — Found and fixed the real root cause behind
   `url_filter.py`'s IP checksum test failure, previously (wrongly)
   written off in this doc as scapy-version drift. Every checksum inline
   x86 `asm()` block in `core/utils/checksum.h` (10 total) was missing
   `volatile` and a `"memory"` clobber. Without both, GCC is free to
   reorder the asm's memory reads across a caller's writes to the same
   buffer made through a *different* pointer type, once inlined.
   Confirmed by direct reproduction: at `-O3`,
   `CalculateIpv4NoOptChecksum()` inlined into `url_filter.cc`'s
   `Generate403Packet()` read `ip.length` with its stale template-default
   value (`0x0028`) instead of the just-assigned real value (`0x005a`),
   hoisted ahead of the `ip->length = ...` write — verified by hand-computing
   the checksum for that exact "stale length" hypothesis and matching it
   exactly against BESS's actual wrong output (`0xb023` vs. correct
   `0xaff1`). `-fno-strict-aliasing` was tried first and *appeared* not to
   fix it — **this test turned out to be invalid, see commit 10.** Fixed
   all 10 blocks with `asm volatile(... : "memory")`. Also found a subtler
   variant of the same bug specific to `Verify`/`CalculateIpv4NoOptChecksum`:
   both had a plain `uint32_t sum = buf32[0];` C statement *preceding* the
   asm block — a "memory" clobber only fences things around the asm
   statement itself, so it does nothing to stop an earlier plain load from
   being hoisted even further up. Fixed by folding that read into the
   asm's own memory operand list instead. Verified: `core/all_test`
   181/181, `run_module_tests.py` clean including `test_urlfilter`, live
   `bessd` rebuilt and re-run under `-m 0` with no regressions.
10. **`667c48a8`** — An **Opus review of commit 9** found it was
    incomplete: 4 of the 10 asm blocks use a `"g"` (general) operand for a
    masked/shifted read — e.g. `[u2] "g"(buf32[2] & 0xFFFF)` in
    `CalculateIpv4NoOptChecksum`/`CalculateIpv4Checksum`, the equivalent
    in `CalculateIpv4UdpChecksum`, and `[u4] "g"(buf32[4] >> 16)` in
    `CalculateIpv4TcpChecksum`. A `"g"` operand's expression is evaluated
    as an ordinary C load *before* the asm executes — it is not an asm
    memory reference at all, so 9's `"memory"` clobber does nothing to
    protect it. **The review reproduced a live miscompile from this**: a
    real copy-template → set-length → checksum shape (matching
    `flowgen.cc`/`l4_checksum.cc`'s UDP path) at `-O3` store-forwards the
    stale template's `udp->length` into the `"g"` operand instead of the
    just-written value. It doesn't reproduce in this repo's own
    `ChecksumTest.UdpChecksum` — coincidental code shape around it happens
    to prevent the reorder there — which is exactly why it went
    undetected: working by luck, not by a closed hazard. The review also
    determined commit 9's `-fno-strict-aliasing` claim was backwards:
    that flag **does** eliminate this whole class; the original in-session
    test of it was almost certainly invalid (Make doesn't recompile a
    `.o` on a Makefile-only flag change — the same gotcha noted earlier
    in this doc's "how to build" section). Fixed by introducing
    `may_alias`-attributed pointer typedefs (`aliasing_uint16_t/32_t/64_t`)
    and using them for every `reinterpret_cast` in the file that type-puns
    into a packed header or raw byte buffer — this closes the hazard at
    the pointer-type level for *every* read through these pointers
    (asm operand or plain C expression alike), rather than depending on
    each future edit picking the right asm-operand constraint. Same
    technique the file already used for the AVX2 path's 16-bit union.
    Makes 9's `volatile`/`"memory"` additions belt-and-suspenders rather
    than load-bearing. Verified: `core/all_test` 181/181,
    `run_module_tests.py` clean, live `bessd` rebuilt with no regressions.
11. **`ddae0181`** — A second Opus review, this time of commit 10
    specifically, verdict: **"correct and sufficient" for 10's own stated
    purpose** (independently reproduced the `may_alias` fix working via
    disassembly at `-O0` through `-O3`, and reproduced the pre-fix `"g"`-
    operand miscompile through the real header to confirm it was real).
    It also found one more **separate, pre-existing** defect in the same
    file, not caused by 9 or 10: 6 asm blocks declare their running sum as
    `[sum] "+r"(sum)` (no earlyclobber) while also reading other values
    into `"r"` input operands (src/dst/len for the UDP/TCP pseudo-header,
    or a masked/shifted header word) later in the same block. Without `&`,
    GCC may allocate an `"r"` input the same register as the `"+r"` output
    whenever it can prove they're equal at asm entry — e.g. a TCP checksum
    for a packet whose `CalculateSum()` result is 0 and `src == dst ==
    0.0.0.0` coalesces `sum` with `src`/`dst`, so `"adcl %[src], %[sum]"`
    ends up adding the register to itself instead of the real value.
    **Reproduced live**: g++ 13.3 `-O3` gave `0x0077` instead of the
    correct `0xac9d` (matched by `-O0` and by clang++ at any level) for
    exactly that packet shape. Predates both 9 and 10 — a register-
    allocation constraint gap, unrelated to the strict-aliasing issues
    those fixed. `f79c20c8` had already used the correct `"=&r"` for the
    two NoOpt functions, so the pattern was half-applied; this commit
    makes it consistent across `Verify`/`CalculateIpv4Checksum` and
    `Verify`/`CalculateIpv4UdpChecksum`/`TcpChecksum`. `CalculateSum`'s
    64-bit-loop blocks are unaffected (no other register-allocated input
    operands to coalesce with). Verified: `core/all_test` 181/181,
    `run_module_tests.py` clean, live `bessd` rebuilt with no regressions.
12. **`253b3832`** — A **third** Opus review, of commit 11 (`ddae0181`)
    specifically, verdict: **"correct and sufficient", no defects** —
    independently reproduced both the miscompile (`0x7e97`/verify-fails
    without the fix vs. `0xcc25`/verify-passes with it, for the exact
    src==dst==0/no-payload TCP packet) and confirmed `"+&r"` is GCC's
    documented idiom for this pattern (its own Extended Asm docs use this
    exact spelling), with byte-identical codegen against the alternative
    `"=&r"` + `"0"`-matching-input idiom. It flagged two low-risk hardening
    gaps, not live bugs: (a) `CalculateSum`'s two 64-bit-loop blocks still
    used plain `"+r"` for their `sum64` accumulator — never a live bug
    there (no other register-allocated input operand exists to coalesce
    with), but an inconsistency with the reasoning just applied to 6 other
    blocks in the same file; (b) no test in this file's history would
    have caught 11's bug class — the existing randomized TCP/UDP tests
    always use non-zero random src/dst, so they never construct the
    `src == dst == sum_in == 0` condition GCC needs. This commit closes
    both: made `"+&r"` uniform across every running-sum accumulator in the
    file (zero codegen change, confirmed), and added
    `ChecksumTest.TcpChecksumZeroAddressNoPayload`/
    `UdpChecksumZeroAddressNoPayload`, pinning exactly that packet shape
    against DPDK's independent `rte_ipv4_udptcp_cksum()` oracle. Verified
    the new tests actually catch the regression by reverting just the
    `"+&r"` change and rebuilding: the UDP test failed exactly as
    predicted (`cksum_dpdk=57087` vs `cksum_bess=50943`,
    `VerifyIpv4UdpChecksum()` returned `false`); the TCP variant didn't
    trigger in this specific build (register allocation for this exact
    coalescing is sensitive to surrounding code and compiler version, per
    the review) but is kept as still-valid coverage. This is hardening
    after a review found the underlying fix already correct, not a new
    defect — no further review round needed for this commit specifically.
    Verified: `core/all_test` 183/183 (181 + 2 new), `run_module_tests.py`
    clean, live `bessd` rebuilt with no regressions. **This concludes the
    checksum.h correction chain (commits 9-12) — ready to push.**

**Running theme across commits 9-12**: this file needed three correction
rounds before an Opus review returned a clean verdict, each round finding
something the previous round's fix (and its own test suite) missed —
reordering (9), then a strict-aliasing hazard the first fix didn't fully
close (10), then a register-allocation constraint gap unrelated to either
(11), closed with hardening + regression tests once nothing more turned
up (12). The lesson isn't "stop trusting reviews" — it's the opposite:
keep re-reviewing narrowly-scoped low-level fixes even after they look
done and tests pass, because the existing unit tests in this file weren't
written to catch any of these three bug classes (they don't trigger the
exact register/memory conditions needed, only by chance). All three now
have targeted regression coverage (9/10's `Ipv4NoOptChecksum`/`url_filter`
tests already covered the reordering case incidentally by exercising the
inlined path; 11/12 added the earlyclobber-specific tests above; 10's
"g"-operand hazard is covered structurally by the `may_alias` fix rather
than a specific test, since the fix closes the pointer-type-level hazard
rather than one call site).

13. **`49a6fdec`** — Pushing commits 1-12 finally triggered a real CI run
    of the `build (clang++)` job (the g++ job had been passing, but
    clang++ had apparently never actually been exercised end-to-end since
    it was added in the original CI baseline). It failed at multiple
    successive stages; fixed each by actually building locally with
    `CXX=clang++` rather than guessing from the error text alone — 9 real,
    independent portability bugs, none related to the checksum work:
    (a) `core/Makefile`'s g++/clang detection matched only the first word
    of `$(CXX) --version`, which is "Ubuntu" (not "clang") for Ubuntu's
    packaged clang — silently broke compiler detection, causing two
    `expr: syntax error` messages downstream; rewrote via `$(findstring)`
    across the whole version string. (b) glog's `logging_fail_func_t`
    spells noreturn via `__attribute__((noreturn))`; this repo's
    `exit_failure`/`abort_failure`/`GoPanic` use `[[noreturn]]` instead —
    GCC implicitly converts between the spellings for this function-
    pointer assignment, Clang does not (and rejects `static_cast` between
    them too, since they're "unrelated" types to it); fixed with
    `reinterpret_cast` at all 3 call sites (`debug.cc` x2, `main.cc`).
    (c) `Packet::Dump()`'s `dump_len` was written but never read — dead
    debug-output code, only Clang's `-Wunused-but-set-variable` caught
    it; removed. (d) `BigEndian<T>` explicitly defaults its copy
    constructor but never declares copy-assignment — deprecated since
    C++11 (rule of three), only Clang's `-Wdeprecated-copy` caught it;
    added the assignment operator. (e) A `std::move()` around an
    already-rvalue temporary in `histogram.h`, blocking elision
    (`-Wpessimizing-move`); removed. (f)/(g) 7 occurrences across
    `codel_test.cc`/`llqueue_test.cc` of `int* vals[n]` with non-const
    `n` — a GNU/Clang VLA extension, not standard C++
    (`-Wvla-cxx-extension`); `n` was always literal-initialized and never
    reassigned in every case, so `constexpr int n` fixes all 7 with zero
    behavior change. One genuine runtime-sized VLA in `fifo_test.cc`
    (`char buf[maxlen]`, `maxlen` a function parameter) needed an actual
    fix, not just `constexpr` — converted to `std::vector<char>`.
    (h) The static-link branch's `PKG_LIBS` pulls `-lm` inside the
    `-Wl,-non_shared ... -Wl,-call_shared` static bracket; glibc >= 2.34
    merged libm's real code into `libc.so`, leaving the standalone
    `libm.a` containing ifunc resolvers that reference glibc-internal
    symbols (`_dl_x86_cpu_features`) not exported for use outside
    glibc's own build — statically linking it fails at link time. Never
    reproduced with g++ (its codegen for this object set apparently never
    references `log`/`log2`/`pow` from libm at all), but clang++'s did,
    exposing the archive as genuinely unlinkable. Fixed the same way this
    file already handles `-lpthread`/`-ldl`: added `-lm` to
    `ALWAYS_DYN_LIBS`. (i) A second GCC-only version check (gating
    `-Wno-error=address-of-packed-member`, needed only because GCC >= 9
    added that warning to `-Wall` — Clang doesn't enable it there and
    doesn't error on the same casts without the flag) ran `test
    $(CXXVERSION) -ge 9` unconditionally; Clang's `-dumpversion` returns
    a dotted version ("18.1.3"), which `test -ge` rejects with "Illegal
    number" — harmless (the flag was already correctly skipped for
    Clang, just via a broken check) but noisy; gated on
    `$(CXXCOMPILER)` being `g++` using fix (a)'s now-reliable detection.
    Verified: clean `make clean && CXX=clang++ make bessd modules
    all_test -j4` AND the same with plain (g++) `make`, from the same
    tree, zero errors/warnings-as-noise in either; `core/all_test`
    183/183 under both binaries; `run_module_tests.py` clean under the
    g++ binary. **This is CI/build infrastructure work, not correctness-
    critical dataplane logic — no Opus review requested for this one**
    (each fix is either a mechanical portability shim with an obvious,
    narrow correct answer, or verified directly by a clean build +
    full test pass under both compilers from a clean tree, which is
    the strongest form of verification available for "does the code
    still do the same thing" questions like these).
14. **`e8545843`** — Built and ran the benchmark suite. Correcting this
    doc's own earlier, wrong claim ("no benchmark suite exists yet"):
    BESS already had one (`utils/checksum_bench.cc`, `copy_bench.cc`,
    `cuckoo_map_bench.cc`, `modules/url_filter_bench.cc`,
    `traffic_class_bench.cc`), and `core/Makefile` already fully supports
    it (`make benchmarks`) — none of it needed building from scratch.
    The actual gap: `build.py`'s `build_bess()` (what CI calls) never ran
    `make ... benchmarks`, so this whole pre-existing suite had never
    been built or run against the DPDK 25.11 port this entire session,
    despite the port touching code some of it depends on. Verified all 5
    by actually running each (not just compiling) — all pass;
    `cuckoo_map_bench` looked hung under a 30s timeout at first (false
    alarm — 22 cases up to 4M entries just need more wall time, confirmed
    fine with `--benchmark_min_time=0.001s`). Added `core/packet_bench.cc`
    (the one genuinely new file): `Packet`/`PacketPool`/`PacketBatch`
    benchmarks using `PlainPacketPool` (the no-hugepage-required backend,
    "for standalone benchmarks and unittests" per its own doc comment) —
    exactly the primitives the proposed Phase B refactor would touch.
    Fixed the actual gap: added `benchmarks` to `build.py`'s
    `build_bess()`, added a CI "Smoke-test benchmarks" step (crash/hang
    check via tiny `--benchmark_min_time`, not perf tracking — runner
    variance makes that unreliable in CI). See Phase B's "Benchmark
    suite" section below for the full writeup, including what's still
    not covered (PMD-level and Module/Gate/Task-dispatch benchmarks).
15. **`68d2b677`** — Pushing commit 14 (and the doc commit after it)
    exposed a real, independent CI reliability bug: two runs in a row
    (both doc-only commits — could not have been a real regression)
    crashed with "Illegal instruction (core dumped)" a fraction of a
    second into `all_test`, clang++ job only. Root cause: DPDK's meson
    build defaults to `-march=native`, and the "Cache DPDK build" step
    persists that compiled DPDK across CI runs — but different runs
    aren't guaranteed the same actual GitHub-hosted runner hardware, so
    a `native` build compiled for one run's CPU can contain instructions
    a later run's CPU lacks. Fixed with `CPU=corei7` (a workflow env var;
    already supported end-to-end with zero code changes — `build.py`
    already forwards `CPU` to DPDK's `-Dmachine=`, `core/Makefile`'s
    `CPU ?= native` already respects an inherited environment value).
    `corei7` is DPDK's own documented portable baseline (what
    `-Dmachine=generic` resolves to on x86). Also fixed the cache key
    (didn't depend on `CPU` at all, so today's fix would've been
    silently ineffective — the old `native`-built cache would just keep
    getting served under the same key). Verified locally end-to-end
    before pushing: built DPDK fresh with `-Dmachine=corei7` in a
    separate tree, built BESS against it, ran the full test suite
    (183/183) and every benchmark — no regressions, just the existing
    `#if __AVX2__` fallback paths taken at compile time.
16. **`dea288f9`** — **Phase B, Stage 1**. Ran two research
    passes into `PacketPool`/DPDK's `priv_size` mechanism and the codebase
    blast radius of Phase B's original "thin `rte_mbuf*` wrapper" text
    before writing code, per standing practice (plan mode + explicit
    sign-off for anything this size/risk). Found a concrete reason the full
    end-state can't land as one shot — see Phase B's own section below —
    and scoped a smaller, safe, real first slice instead: gave `Packet`'s
    private/metadata area an explicit `BessPacketPrivate` struct reached via
    `rte_mbuf_to_priv()` (zero layout/ABI change, pinned by a new
    `CheckPrivLayout()` static_assert), fixed `wildcard_match.cc`'s
    `mt_offset_to_databuf_offset()`-based raw-offset trick (the one latent
    hazard this surfaced — same "offset math assumed correct by
    construction" bug class as Phase A's two ABI-drift bugs), and deduped
    `CheckMbufLayout()` vs. the redundant (and dead — never called)
    `check_offset` macro in `Packet::CheckSanity()`. Added
    `core/packet_test.cc` (new — `Packet` had no gtest coverage before) and
    a `BM_PacketMetadataAccess` benchmark. Verified: `core/all_test`
    185/185, `run_module_tests.py` clean including
    `test_wildcardmatch_with_metadata`, live `bessd -m 0` smoke-started
    cleanly (262144-packet `PlainPacketPool` created via the new `priv()`
    path with no crash).
17. **`f22a69eb`** — Opus review of `dea288f9` verdict: **correct and
    sufficient for its stated purpose**, one real defect found plus three
    hardening gaps, all fixed here. Real defect: the new
    `PacketTest.MultiSegmentChaining` double-freed `seg1` --
    `rte_pktmbuf_free()` walks the `next_` chain, so a separate
    `Free(seg1)` before `Free(seg0)` (which still has `next_ == seg1`)
    returns `seg1` to the mempool twice (`avail_after` = 17 in a
    16-capacity pool, reproduced with a temporary probe test before
    fixing). Fixed by freeing `seg0` alone. Hardening: made `priv()`
    private (it was accidentally public, making `BessPacketPrivate`'s
    `vaddr_`/`paddr_`/`sid_`/`index_` directly writable from outside
    `Packet` in a way the old union members never were -- nothing outside
    `Packet` actually called it); added `CheckPrivLayout()` asserts pinning
    `BessPacketPrivate::metadata_`/`scratchpad_`'s offsets against
    `SNBUF_METADATA_OFF`/`SNBUF_SCRATCHPAD_OFF` (the size-only assert from
    `dea288f9` didn't catch an internal-offset drift that keeps `sizeof`
    correct -- matters because `core/kmod/sn_common.h`'s vport code
    addresses the scratchpad via a hardcoded `SNBUF_SCRATCHPAD_OFF`, a
    cross-language ABI contract nothing was checking either side of); and
    corrected `BessPacketPrivate`'s doc comment (`priv()`'s correctness
    comes from `rte_mbuf_to_priv()` being a compile-time constant offset,
    not from `PostPopulate()`'s runtime `mbuf_priv_size` configuration, as
    `dea288f9`'s comment wrongly implied). Verified: `core/all_test`
    185/185, `run_module_tests.py` clean. **Performance quantification**
    (done for both `dea288f9` and this commit together, since neither
    changes the accessor's compiled code): built the pre-Stage-1 tree
    (`3fcf8d4d`) in a throwaway git worktree sharing this session's
    existing DPDK install, so both binaries link against identical DPDK
    bits. `packet_bench`'s 5 pre-existing benchmarks showed no
    change beyond noise; the new `BM_PacketMetadataAccess` showed a
    within-noise 0.087ns-vs-0.108ns difference at 5 reps/1s min-time --
    too small to trust directly (cv ~12%), so settled it by diffing
    normalized objdump output for the benchmark's compiled function
    byte-for-byte identical apart from two unrelated relocation offsets
    elsewhere in the object file. Confirms `rte_mbuf_to_priv()`'s pointer
    arithmetic constant-folds to the exact same single fixed-offset
    computation the old union-member access already compiled to --
    **zero real cost**, not the noisy delta the timing numbers suggested.
    `wildcard_match.cc`'s `ProcessBatch()` likewise compiles to the same
    instruction count before/after (1828 vs. 1829 disassembly lines).
    Stage 2 (the actual thin wrapper) is explicitly deferred, not scoped,
    needs its own sign-off; see Phase B below.
18. **`640774cf`** — User asked to survey current C++ language/compiler-
    ecosystem work (the kind of thing Lemire/Sutter/Godbolt et al. publish
    about) for hardening/compile-time-bug-elimination ideas, fold anything
    worthwhile into this doc, and defer actual adoption since Phase H/I
    already exist for exactly that purpose. Research-only, no code: added
    a "Compiler/language-ecosystem hardening research" subsection to Phase
    H covering `-fhardened` (GCC's one-flag hardening bundle -- actionable
    for `bessctl`/control-plane now, but `_GLIBCXX_ASSERTIONS`'s reported
    ~6% overhead on some libstdc++ versions needs benchmarking against the
    dataplane specifically before enabling there), C++26 Standard Library
    Hardening (P3471, standardizes what `_GLIBCXX_ASSERTIONS` already
    does), GCC `-fanalyzer` (evaluated, not a good fit yet -- weak
    C++/template support), and confirmation that C++26 reflection/
    contracts/`std::simd` remain genuinely experimental (GCC's own docs:
    "not recommended for production use") -- validating this doc's
    existing caution rather than changing it. Also flagged the C++29
    "Profiles" effort (P3589/P3984, Stroustrup/Dos Reis --
    `[[profiles::enforce(...)]]`) as the real successor to the failed
    "Safe C++" proposal and directly relevant to Phase I's goals, though
    not shippable yet. Pushed right after commits 16-17; both pushes
    verified green on CI (runs 35255310803 and 35255689088 respectively).
19. **`f2f3bf84`** — **Phase H first concrete step**: bumped
    the whole build from `-std=c++17` to `-std=c++23` (`core/Makefile`) --
    the actual prerequisite for literally every item on Phase H's "adopt
    now" list, which this doc hadn't previously verified was even possible
    (the build had never been bumped past C++17 despite Phase H being
    written against a C++23 baseline). Confirmed GCC 13.3 and Clang 18.1.3
    (both installed here, matching CI's Ubuntu 24.04 packages) accept
    `-std=c++23`; **neither accepts `-std=c++26`** -- GCC 13.3 rejects the
    flag outright as unrecognized, so C++26 stays infeasible as a build-wide
    baseline in this environment/CI until the toolchain itself is upgraded
    (a separate, bigger undertaking than this step; C++26 features stay
    isolated/prototype-only per Phase H's existing text either way, since
    even newer compilers mark them experimental -- see commit 18 above).
    The bump itself **found two real, if minor/latent, pre-existing bugs**
    via hard compile errors (not just warnings) -- exactly the "move bug
    classes to compile time" value Phase H is for, discovered by the
    standard bump alone, before adopting any specific new feature:
    - `core/dpdk.cc`'s `GetNonWorkerCoreList()` had `return 0;` inside a
      function returning `std::string` -- `0` as a null-pointer-constant
      implicitly converted to `const char*` and then to
      `std::string(const char*)`, i.e. constructing a string from a null
      pointer (real UB, just never triggered in practice because
      `pthread_getaffinity_np(pthread_self(), ...)` essentially never
      fails). C++23 added `basic_string(nullptr_t) = delete` specifically
      to catch this pattern, turning it into a hard compile error. Fixed
      to `return "0";` (the actually-intended fallback string, per the
      function's own comment).
    - `core/kmod/llring.h`'s `llring_init()` had
      `r->prod.head = r->cons.head = 0;` / `r->prod.tail = r->cons.tail
      = 0;` -- chained assignment through `volatile uint32_t` fields
      (lock-free ring buffer indices). Using the *value* of an assignment
      to a volatile-qualified object has been deprecated since C++20
      (P1152) and is now a compiler error under this repo's `-Werror`.
      Split into 4 separate statements -- purely mechanical, no behavior
      change (this runs once at ring-buffer init, not per-packet).
    Verified: clean `make clean && make ... -j4` under both g++ and
    clang++ from a clean tree, `core/all_test` 185/185 under g++ (179/179
    excluding the pre-existing `CodelTest` flake) and 179/179 under
    clang++ (ran with `-CodelTest.*` filtered), `run_module_tests.py`
    clean. **Performance**: checked rigorously per standing instruction,
    not just assumed harmless from "it's just a language-standard flag" --
    built the identical source under `-std=c++17` and `-std=c++23`
    side by side and compared: `core/packet.o`'s `.text` size grew by
    ~1KB, but that delta is confined entirely to `Packet::Dump()` (a cold,
    debug-only diagnostic function never called in the packet-processing
    path -- likely different libstdc++ iostream/sstream template codegen
    under the newer `__cplusplus` value); `Packet::copy()` (the one
    actually-hot function in that file) is byte-identical in size between
    both builds. `packet_bench` under proper repeated measurement
    (5-7 reps, 1s min-time) shows no consistent difference beyond noise.
    `checksum_bench` initially looked alarming (one data point showed
    "777ns -> 62.7ns", i.e. ~12x) on a single-shot run -- re-ran with 7
    repetitions and found this benchmark has ~26-49% coefficient of
    variation in this sandbox regardless of compiler standard (visible in
    both the c++17 and c++23 builds equally), so the single-shot swing was
    just this benchmark's own noise floor, not a real per-standard effect;
    medians across both builds land within each other's stddev band. Not
    yet pushed or Opus-reviewed as of this writing -- this touches every
    file's compilation flags plus two real (if latent) bug fixes, so it
    gets the same review treatment as other milestone commits this
    session.
20. **C++26 toolchain experiment (no commit -- research only, not adopted)**
    — user asked to actually try getting ahead of the curve on C++26 rather
    than stop at "the stock toolchain can't do it." Installed `g++-14`
    and `clang++-20` (both natively available via Ubuntu 24.04's own
    `noble-updates/universe` repo, no PPA needed) and tested this exact
    codebase against `-std=c++26` in a throwaway worktree. Result:
    `clang++-20` builds the whole codebase clean at C++26 with zero code
    changes (179/179 tests pass) -- proves this codebase's actual C++
    usage has no C++26 incompatibility, the barrier really is toolchain
    availability, not this project's code. `g++-14` compiles every source
    file clean too, but fails to *link* any binary due to an unrelated
    distro-packaging issue (Ubuntu's system `libunwind.a` is LTO-tagged
    for GCC 13, which GCC 14's LTO reader rejects) -- not a C++26 or BESS
    problem, would need its own fix (newer `libunwind` or de-static-linking
    it) if ever pursued. See Phase H's "C++26 experiment" subsection for
    the full writeup. Not adopted: C++26's library features worth having
    (reflection/contracts/`std::simd`) remain experimental regardless of
    which compiler implements the language core, so this doesn't change
    Phase H's existing recommendation to stay on C++23 for now -- recorded
    purely so a future session doesn't have to re-derive this.
21. **`90d908f7`** — **Removed `core/kmod` and the `VPort` driver entirely**
    — user asked directly to get rid of `core/kmod`.
    Investigated first rather than deleting blindly: `core/kmod/` mixed
    genuinely-dead kernel-module source (`sn_host.c`, `sn_netdev.c`,
    `sn_ethtool.c`, `sndrv.c`, `sn_kernel.h` -- known-broken on modern
    kernels per upstream `#1056`, never built by this session's CI/build
    path) with two headers still load-bearing for other, unrelated,
    working code: `llring.h` (a general-purpose lock-free ring buffer used
    by `core/modules/queue.h`/`drr.h` and `core/utils/lock_less_queue.h`
    -- nothing to do with the kernel module) and `sn_common.h` (the
    vport/kmod shared-memory IPC protocol structs, whose only consumer was
    `core/drivers/vport.cc`/`.h`). Given the choice between removing just
    the kernel module (relocating the two shared headers) or also removing
    `VPort` (which only exists to talk to that kernel module via
    `/dev/bess`, so is dead-but-harmless without it), user chose the
    latter -- full removal. Did: relocated `core/kmod/llring.h` to
    `core/utils/llring.h` (`git mv`, preserves history) and updated its 3
    include sites; deleted `core/drivers/vport.{cc,h}`, the rest of
    `core/kmod/` (`sn_common.h` included, since nothing needed it once
    `vport.cc` was gone), and 5 VPort-only sample `.bess` configs under
    `bessctl/conf/` (not part of any automated test); removed `VPortArg`
    from `protobuf/ports/port_msg.proto`; removed a dead
    `friend class ZeroCopyVPortTest;` declaration in `core/port.h` (the
    class was never defined anywhere in the tree); removed
    `build.py`/`container_build.py`'s `build_kmod`/`build_kmod_buildtest`
    functions, their `kmod`/`kmod_buildtest` CLI actions, and the
    now-unused `kernel_release`/`is_kernel_header_installed()` helpers
    (verified both were only ever used by `build_kmod()`); updated stale
    comments in `core/snbuf_layout.h`, `core/packet.h` (the
    `CheckPrivLayout()` comment explaining why the scratchpad offset is
    pinned -- kept the assert, since it's still cheap general insurance,
    just fixed the now-wrong "cross-language ABI contract with
    core/kmod/sn_common.h" justification), and `.github/workflows/ci.yml`
    (dropped the "core/kmod build/build-test is not run here" known-gap
    comment, since there's no longer a kmod to not-build).
    `pybess/test_bess.py`'s `test_create_port` passes the string `'VPort'`
    to a **mock** gRPC servicer defined in the same test file -- confirmed
    by reading it that this doesn't touch the real C++ `PortBuilder`
    registry at all, so needed no change. `bin/dpdk-devbind.py`'s `kmod/`
    reference is upstream DPDK's own vendored script (Intel copyright
    header) with an unrelated meaning (DPDK's own kernel driver binding),
    not touched.
22. **Opus review of `f2f3bf84`** (the C++23 bump, commit 19) came back:
    **correct, both bug fixes right and complete** -- independently
    re-derived every claim (byte-identical `Packet::copy()` disassembly
    between standards; a tree-wide scan found no second occurrence of
    either bug class; confirmed clean builds under both compilers,
    185/185 tests each). It also **definitively settled the `CodelTest`
    flake question** commit 19 had only asserted: reproduced under g++
    (1/10 runs under CPU load) *and* under a temporary `-std=c++17`
    rebuild (2/12 under load, same two tests) -- decisive proof the flake
    predates this commit entirely; under clang++ it's nondeterministic
    (different assertion line fails each run), ruling out a fixed
    miscompile. Confirms this doc's longstanding "known pre-existing
    flake, don't chase it" note was right.

    **One real gap found (not a defect, an evidence gap)**: commit 19's
    "no dataplane performance regression" claim was based on `packet.o`
    alone, and doesn't generalize -- paired `-std=c++17`/`-std=c++23`
    object-file comparison across the whole tree found real `.text`
    growth in hot dataplane code (`core/modules/drr.o` +39%,
    `WildcardMatch::ProcessBatch` +18%, plus `traffic_class.o`, `nat.o`,
    `exact_match.o`). The review's own disassembly of the worst case
    found a likely-benign cause: `Task::AddToRun` got **inlined into**
    `WildcardMatch::ProcessBatch` under C++23 (one fewer call on the
    packet path, not added work) -- traced to the same root cause as
    `Packet::Dump()`'s growth, C++20's `constexpr`-ification of libstdc++
    `string`/`vector` changing what the inliner can see across every TU
    that touches them. But this was reasoned from static code, not
    measured. Followed up with real throughput numbers on
    `traffic_class_bench`'s `TCWeightedFair` suite (the scheduler
    hot-path the review flagged specifically, 3 reps/0.2s min-time,
    paired `-std=c++17`-worktree vs. current `-std=c++23` build): C++23
    is **consistently as fast or faster** across every batch size, with
    the larger cases (16384-65536 packets) **~10-14% faster**, beyond
    what stddev explains -- confirms the review's inlining hypothesis
    with actual measurement, not just architectural reasoning. No
    regression found anywhere; if anything, a modest real improvement in
    the scheduler path. `url_filter_bench`'s `BM_FlowHash` was flat
    (noise-level either way, and too simple a benchmark to be very
    informative here).

    Also flagged, not yet acted on: `std::is_pod` (13 sites across
    `core/utils/*.h`/`pktbatch.h`) is removed outright in C++26 (not just
    deprecated) -- confirmed to be the concrete reason commit 20's
    `clang++-20 -std=c++26` experiment only compiled clean because
    libstdc++ still ships it as an extension; mechanical fix is
    `is_standard_layout_v<T> && is_trivial_v<T>`, not done here, noted as
    backlog for whenever Phase H actually pursues C++26. `core/gate.h`'s
    `std::unary_function` base (removed from the standard in C++17,
    libstdc++-extension-only already, and dropped entirely by libc++
    >= 17) is pre-existing, unrelated to this commit, same backlog bucket.
    The review's cited "~26-49% coefficient of variation" for
    `checksum_bench` didn't reproduce on an idle re-run (0.9-2.6%) --
    likely a load artifact from whatever else this sandbox was doing at
    the time -- but the underlying conclusion (no real per-standard
    effect) holds for a stronger reason: every `checksum.h` kernel is
    hand-written `asm volatile` with a `"memory"` clobber, so its codegen
    physically cannot vary with the language standard.
23. **Opus review of `90d908f7`** (the `core/kmod`/`VPort` removal, commit
    21) verdict: **C++ side correct and complete, but one real,
    CI-breaking regression shipped, plus 2 more dead sample configs
    missed by the commit's own deletion criterion** -- both fixed here.

    **Real bug**: `pybess/test_bess.py::test_create_port` called
    `client.create_port('VPort', 'p0', {...})`. This test's assertion
    that removing the real C++ `VPort` driver "needed no change" (because
    the test talks to a mock gRPC servicer that doesn't consult the
    driver registry) was correct as far as it went, but missed that the
    breakage happens **client-side, before the RPC is even sent**:
    `pybess/bess.py`'s `create_port()` does
    `getattr(port_msg, driver + 'Arg', module_msg.EmptyArg)` --  with
    `VPortArg` removed from the regenerated stubs, this silently falls
    back to `EmptyArg`, and the strict-mode `dict_to_protobuf()` call
    right after it throws `KeyError: EmptyArg does not have a field
    called ifname`. Reproduced exactly as the review described
    (`python3 -m unittest pybess.test_bess -v` → `ERROR`), confirmed it
    would have failed the same way in CI (`.github/workflows/ci.yml`'s
    "Run bessctl/pybess unit tests" step runs `python3 -m unittest
    discover`, which discovers this file). Fixed by deleting the
    `VPort` block from `test_create_port` (the other three drivers in
    that test are still real, still meaningful coverage). Also worth
    knowing for later: `getattr(..., EmptyArg)`'s silent fallback is a
    general footgun -- removing any `*Arg` message degrades to a
    confusing `EmptyArg`-shaped error instead of a clear "no such
    driver" one, at any future call site, not just this test.

    **Missed cleanup**: `bessctl/conf/port/latency.bess` and
    `bessctl/conf/port/vxlan.bess` both instantiate `VPort` as their only
    port type (not fixable by editing around it -- both configs are
    built entirely around `VPort`, same as the 5 already deleted).
    Confirmed via the review neither is referenced by
    `bessctl/test_samples.py` (only walks `conf/samples/`, which is
    VPort-clean) or `run_module_tests.py` (only globs `module_tests/*.py`)
    -- dead-but-not-CI-breaking, unlike the bug above. Deleted both.

    **Also fixed**: `README.md`'s quickstart still told users to
    `make -C core/kmod # Build the kernel module (optional)` -- removed,
    since it's user-facing and now simply wrong.

    **Everything else the review checked came back clean**: the
    `kernel_release`/`is_kernel_header_installed()` removal (confirmed
    zero other uses, pre- and post-commit), `sn_common.h`'s single
    consumer, all 3 `llring.h` include-site rewrites, `git mv` history
    preservation (`git log --follow` walks back 12 commits to the
    original public-release commit), the protobuf removal (confirmed
    `VPortArg` was genuinely the last message, nothing else references it
    by name -- BESS packs port args via `google.protobuf.Any`, not a
    `oneof`), the `PortBuilder` registration mechanism (confirmed
    `ADD_DRIVER`'s static-initializer registration into
    `all_port_builders()` is the *only* path -- no separate driver
    enum/switch/hardcoded list anywhere needed updating), and the dead
    `ZeroCopyVPortTest` friend declaration.

    **Flagged in that review, then resolved below** (legacy
    packaging/provisioning scaffolding, not part of the build/CI path then
    -- the same "already-dead, pre-2026-CI-rewrite" bucket as the
    Bionic/Travis container this session's `ci.yml` documents replacing):
    `env/after_install.sh` then ran `make -C .../core/kmod && insmod
    .../bess.ko` as a package post-install hook; `env/ci.yml`,
    `env/kmod.yml`, and the old `env/Dockerfile` were Ansible/Vagrant
    provisioning for the now-gone module. None were invoked by
    `.github/workflows/ci.yml` or `container_build.py`. That pass left
    them as backlog because its sandbox could not exercise the packaging or
    Vagrant/Ansible flow.

    Resolved in the later environment cleanup: removed the unused Ansible
    playbooks, Vagrantfile, and obsolete post-install hooks. `env/Dockerfile`
    now provides `runtime` and `build` stages; host setup and Docker share
    `env/install-deps.sh`, and the vhost guest uses Ubuntu 24.04 cloud-init.
24. **`705782b3`** — Fixed the real regression and the missed cleanup entry
    23's review found: dropped the `VPort` block from
    `pybess/test_bess.py::test_create_port` (the actual bug -- see entry
    23 for the `getattr(..., EmptyArg)` mechanism), deleted
    `bessctl/conf/port/{latency,vxlan}.bess` (two more VPort-only sample
    configs missed by commit 21's own deletion criterion), and fixed
    `README.md`'s now-wrong `make -C core/kmod` quickstart instruction.
    Verified: `python3 -m unittest pybess.test_bess -v` 5/5 (was 1
    `ERROR`); confirmed no other test file references `vport`/`VPort` or
    the deleted sample filenames.
25. **`5f23e318`** — **DPDK-proposal review folded into the roadmap.**
    User provided a long external write-up surveying DPDK's
    evolution since ~2017 against BESS's 25.11.3-pinned state (~30
    proposed items) and asked for an Opus review + fold-in, with an
    explicit filter: "we should not adopt just for the sake of it, only
    things which make BESS faster, less maintenance burden, without
    losing flexibility and developer ergonomics." The review verified the
    document's factual claims against the real tree at `705782b3` rather
    than trusting them, and found the document **unusually accurate on
    DPDK-side facts and unusually wrong about what BESS already has** --
    most importantly, several of its proposals described work already
    done (`PMDPort` already accepts arbitrary vdevs, including vhost-user
    -- `bessctl/conf/port/vhost/vhost.bess` already does this) or targeted
    a subsystem this session had already deleted (the document's proposed
    memory-model split assumed the `VPort`/`kmod` legacy path this
    session's commit 21 already removed). After filtering: **6 items
    landed as concrete backlog now** (Phase B Stage 2 scope notes on the
    now-dead `paddr`/`vaddr` plumbing; Phase C's `PMDPort` vdev-substrate
    scope correction, `rte_eth_dev_adjust_nb_rx_tx_desc()`, a narrow
    consumer-driven `PortCapabilities`, and the `WorkerId`-vs-lcore-ID
    decoupling; Phase F's `DumpMempool()` backend-independence fix), **4
    items became explicit benchmark/experiment backlog** (`llring` vs
    modern `rte_ring`, mempool backend/cache-size, DPDK's `rte_bpf` vs
    BESS's 1066-line hand-written FreeBSD-derived x86 JIT -- the
    strongest maintenance-reduction candidate found, and `rte_fib` vs
    `rte_lpm`), **one new cross-cutting phase was added** (Phase J,
    RCU/QSBR-based live table updates -- verified the actual current
    mechanism is worse than the source document described:
    `THREAD_UNSAFE` commands are *refused* with `EBUSY` while any worker
    runs, not merely routed through a pause, and `bessctl` works around
    that by unconditionally pausing every worker for *every* module
    command, thread-safe ones included), and **16 items were explicitly
    rejected** with reasoning recorded (`rte_hash` replacing `CuckooMap`,
    `rte_acl` replacing the toy `ACL` module, a NAT RSS-affinity feature
    whose premise — multi-worker NAT — doesn't exist in this codebase,
    `rte_flow`, DMAdev, `pdump` (blocked by `--no-shconf`), and others —
    see "Rejected from the 2026-09-18 DPDK-proposal review" below). Every
    library proposed across all ~30 items is already linked into `bessd`
    today (`libdpdk.pc`'s `--whole-archive` list includes
    `librte_{acl,fib,rcu,bpf,hash,stack,...}.a`), so none of the surviving
    experiment items carry a new-dependency cost. Not yet reviewed by a
    second Opus pass (this was itself the review of external material,
    not a diff of BESS's own code, so the usual "review the review"
    pattern doesn't apply the same way) or pushed as of this writing.
26. **`7ac9d660`** — **Replaced `PMDPort::Init()`'s hand-rolled descriptor
    clamping with `rte_eth_dev_adjust_nb_rx_tx_desc()`** (Phase C item
    below, done). The old code clamped `queue_size[]` against
    `nb_min`/`nb_max` by hand in two ~18-line blocks and ignored `nb_align`
    entirely; DPDK's helper (verified against
    `deps/dpdk-25.11.3/lib/ethdev/rte_ethdev.c`: `RTE_ALIGN_CEIL` to
    `nb_align` first, then min-with-`nb_max`, then max-with-`nb_min`)
    closes that one latent misconfiguration class. `queue_size` is `size_t`
    but the ethdev API is `uint16_t` throughout (including the downstream
    `queue_setup` calls), so values are clamped to `UINT16_MAX` before the
    narrowing conversion; the helper's before/after comparison preserves
    the old `LOG(WARNING)` observability (single "adjusting RX/TX queue
    size" message instead of separate "resizing"/"capping" ones), and a
    non-zero return becomes a `CommandFailure` (unreachable in practice —
    the port was just validated and configured a few lines above).
    Verified, full matrix, both compilers from clean trees (`-j4` throughout):
    g++ `./build.py bess` clean, `core/all_test --gtest_shuffle` 185/185
    (CodelTest included this time — no flake), all 6 `*_bench` smoke-run
    OK, `run_module_tests.py` all 22 files OK (including `iplookup.py`,
    0.271s), `pybess`/`test_sugar`/`test_utils` 84/84 OK; clang++
    `CXX=clang++ ./build.py bess` from `make clean` with zero errors,
    clang-built `all_test --gtest_shuffle` 185/185, all 6 clang-built
    benches smoke-run OK. Live `bessd -m 0` smoke test of the changed path:
    `PMDPort(vdev='net_null0')` created OK at default 1024 and at odd size
    1000, size 8192 still correctly rejected by the pre-existing
    `MAX_QUEUE_SIZE` guard in `bessctl.cc` (unrelated), daemon stopped
    cleanly via `pause_all`+`kill`. No throughput comparison run: the
    changed code executes once per port creation (config path), zero
    per-packet instructions touched — there is nothing hot to regress.
    No Opus review requested: config-path-only mechanical replacement,
    same rationale as commit 13's infra work.
    **Sandbox caveat found during verification (pre-existing, not caused
    by this change):** `python3 -m unittest discover`'s `test_samples`
    leg hangs at `iplookup.bess` here. Root-caused, not chased: a fresh
    `bin/bessctl daemon start` (no `-m 0`, unlike `run_module_tests.py`)
    consumes all 512 sandbox hugepages at startup
    (`HugePages_Free: 512→0` with zero pipeline running), so `IPLookup`'s
    `rte_lpm` allocation fails ENOMEM; repeated daemon cycling plus two
    `kill -9`ed orphans made it hang-or-fail erratically until a graceful
    `daemon stop` reclaimed everything (512/512 free). Same binary passes
    `iplookup.py` under `-m 0`, and the changed function
    (`PMDPort::Init`) never executes in that sample (no PMD ports) — the
    base tree fails identically by mechanism.    `test_samples` was never in
    this sandbox's verification loop (only in CI, where runners have
    real hugepage capacity); don't treat its sandbox hang as a gate.
27. **`cef92c50`** — **PMD forwarding benchmark (`core/pmd_bench.cc`, new
    file).** Benchmark-backlog item 1 ("do this first") and the review-
    recommended measurement substrate for Stage 2 / rings / mempools /
    burst-size / FIB work. `BM_PmdNullTx` (alloc + `rte_eth_tx_burst` +
    PMD-side free rate through `net_null0`) and `BM_PmdRingRoundTrip`
    (full TX→RX self-loopback through real `rte_eth_rx/tx_burst` on
    `net_ring0`, the closest standalone analogue of `PortInc → PortOut`),
    both with a 1-32 batch sweep (`RangeMultiplier(2)`), drop counters,
    and `SetItemsProcessed` throughput. Setup mirrors `bessd -m 0`:
    `InitDpdk(0)` (`--no-huge`, malloc-backed — no hugepages needed, so
    this runs in the sandbox and CI) plus `CreateDefaultPools()` with
    `FLAGS_m = 0` (`PlainPacketPool`; absolute numbers aren't production-
    comparable, relative before/after on one machine is the use case);
    one queue per port, 1024 descriptors (through the new
    `adjust_nb_rx_tx_desc()` path, incidentally). Deliberately PMD-level,
    not module-graph: `PortInc`/`PortOut` need a live daemon, and the
    cross-worker `Queue` shape belongs to the mempool experiment's own
    harness (gated on this file + the `DumpMempool()` fix) — see the
    file's header comment. No existing file touched, so no regression
    surface outside the new binary; still verified: g++ build clean,
    `pmd_bench` TU compiles clean under clang++ with the bench flags,
    smoke run (`--benchmark_min_time=0.001s`) OK, full 5-rep/0.5s run
    clean with tight CVs (mostly 1-4%) and zero `tx_drops` at every batch
    size. Baseline medians: NullTx 4.53/9.07/17.05/32.11/60.58/100.74M/s,
    RingRoundTrip 4.57/8.74/16.64/32.06/60.23/108.31M/s (batch
    1/2/4/8/16/32). No Makefile/`build.py`/`ci.yml` change needed: the
    `%_bench` pattern rule and the CI smoke loop pick up any
    `core/*_bench.cc` automatically. Phase B's benchmark-coverage note and
    backlog item 1 updated alongside.
28. **`0bda5a84`** — **`llring` experiment + removal** (benchmark-backlog item
    2, done). Built `core/ring_bench.cc`: `llring` MP/SC vs `rte_ring`
    MP/SC vs MP_RTS/SC vs MP_HTS/SC, N-producer burst traffic (32-wide,
    256K items/producer, per-item `(producer, sequence)` encoding so the
    consumer verifies exact delivery, not just counts), 1/2/4/8/16
    producers → 1 SC consumer, no EAL/hugepages needed (caller-owned
    memory both sides). **Two methodological findings before the verdict:**
    (a) the generic `rte_ring_enqueue/dequeue_burst` wrappers cost
    10-30% vs the explicit sync-mode entry points (runtime flag
    dispatch) — the first full run measured the wrappers and would have
    kept `llring` on false grounds; re-ran explicit-against-explicit
    (which is also what a migrated `Queue` calls); (b) DPDK 25.11 *does*
    ship a ring zero-copy API (`rte_ring_{en,de}queue_zc_burst_{start,
    finish}` in `rte_ring_peek_zc.h`, reached via `rte_ring_elem.h` — an
    earlier grep of `rte_ring.h` alone missed it and wrongly recorded it
    as absent, corrected 2026-09-18) but it was still dropped from the
    comparison: it wasn't needed to justify the removal, and its win
    applies to producers writing directly into reserved slots, not to
    this pointer-handoff shape. HTS+ZC stays an optional follow-up
    optimization experiment, not a migration question. Verdict (5-rep medians,
    M items/s, llring vs rte-MP/SC at 1/2/4/8/16P):
    253/243/196/132/100 vs 320/273/212/139/100 — rte faster-or-equal
    everywhere, RTS/HTS no better. Per the decision rule the header went:
    `Queue` → `rte_ring` MP/SC (`mp/sc_enqueue/dequeue_burst`), `DRR` →
    SP/SC (`sp/sc_enqueue/dequeue`, flags `RING_F_SP_ENQ|RING_F_SC_DEQ`),
    `LockLessQueue` (test-only) → runtime-flag `rte_ring` with the generic
    single/bulk calls; unique ring names per `rte_ring_init` via a
    per-TU atomic counter; `ENOBUFS`/`ENOENT` replacing
    `LLRING_ERR_NOBUF`. `git rm core/utils/llring.h` (1193 lines);
    `ring_bench.cc`'s llring variant removed with it (rte variants kept
    as the forward guard). **The migration's own tests caught a real
    convention bug**: `rte_ring_enqueue/dequeue_bulk` return the count
    moved (0-or-n), not llring's 0-on-success — `LLQueueTest.Resize` +
    `MultiPushPop` failed until fixed. Verified: g++ full
    `bessd`/`modules`/`all_test` build clean, `all_test --gtest_shuffle`
    185/185, `run_module_tests.py` all 22 files OK (incl. live `DRR`
    tests), python units 84/84, clang++ TU-clean on every touched file,
    `ring_bench` rte variants re-run clean post-edit. No throughput
    comparison beyond the decision benchmark itself (it *is* the perf
    evidence). No Opus review: measurement-led mechanical migration, and
    its own unit tests demonstrably covered the riskiest seam (return
    conventions).
29. **`e740b6b5`** — **Review follow-ups to entries 27-28** (external review of
    `cef92c50`/`0bda5a84`, verdict: keep the `llring` removal, fix listed
    items first). (a) **Real portability bug, fixed**: caller-owned
    `rte_ring` storage was hardcoded to 64-byte alignment in four places;
    the type is `alignas(RTE_CACHE_LINE_SIZE)` (64 here, larger on some
    ARM64 — silent UB there). New shared `core/utils/rte_ring_alloc.h`
    (`AllocRingMem` on `alignof(rte_ring)`, unique-name helper), used by
    `Queue`, `DRR`, `LockLessQueue`, and `ring_bench`. (b) **Factual
    correction**: DPDK 25.11 *does* ship a ring zero-copy API
    (`rte_ring_peek_zc.h`, included via `rte_ring_elem.h` — the earlier
    "absent" claim came from grepping `rte_ring.h` only). Decision
    unchanged (ZC wasn't needed to justify the removal); HTS+ZC stays an
    optional follow-up, backlog item 2 and entry 28 corrected. (c)
    `ring_bench` methodology: untimed exact-verification phase once per
    (variant, count), timed loop counts only (a verifying consumer becomes
    the ceiling at high producer counts); `--pin_threads` opt-in flag for
    quiet-machine scaling studies, default unpinned (pinning measured
    ~500x slower in this shared sandbox — scheduler migrates away from
    busy cores, pinning can't). Restructured-bench baselines (MP/SC
    medians, M/s at 1/2/4/8/16P): 274/232/183/126/95 — same band as the
    decision run; the verdict table in entry 28 stands (it was
    same-structure, same-session). (d) `pmd_bench`: `NullTx` reports
    actual sent with drops explicit, plus `EndToEnd` twins (alloc through
    free timed) for allocator-adjacent questions; comments now state which
    family measures what. Restructuring the bench caught its own lifetime
    bug first: threads spawned from a helper captured the ring pointer by
    reference to the helper's dead parameter (segfault) — fixed by
    by-value capture, with a comment at the site. Verified: full g++
    rebuild clean, `all_test` 184/185 (sole failure the known `CodelTest`
    flake, 6/6 in isolation), module tests 22 files OK, python units
    84/84, clang++ TU-clean on all six touched/new files, both benches
    re-run clean. Status snapshot above refreshed alongside (it still
    described commits 19-24 as unpushed).
30. **`23aacd29`** — **Fixed `ring_bench --pin_threads` affinity collapse +
    `net_ring` invariant hardening** (external review of `e740b6b5`).
    The review was right on all three points. (a) **Real bug**: `PinThread`
    derived placement from the calling thread's own affinity, but threads
    inherit their creator's mask -- the benchmark thread pinned itself in
    `VerifyRing`, so every later producer inherited a one-CPU mask and all
    N producers + consumer fought for a single core. That, not host noise,
    was the recorded "~500x pinning slowdown" (entry 29's interpretation
    is superseded here; 29 is left intact as the historical record).
    Fixed by snapshotting the process mask once in `main`
    (`g_allowed_cpus`, before any pinning) and deriving all placement
    from it. (b) The consumer stays on the benchmark thread deliberately:
    moving it to its own thread broke Google Benchmark's per-thread CPU
    accounting (items/sec computed against an idle main thread read
    21-51G/s); since the benchmark thread is now never pinned, producers
    inherit the full mask at spawn and the snapshot places them
    correctly. (c) `pmd_bench` ring benchmarks now `CHECK_EQ(recvd, sent)`
    -- the documented self-loopback invariant is a regression detector,
    so a future change that strands a packet fails loudly instead of
    measuring a shifted workload. Verified: pinned mode re-measured sane
    (MP/SC 326/302/190/117/95M at 1/2/4/8/16P, same band as unpinned),
    unpinned numbers unchanged in band, `pmd_bench` ring variants pass
    with the new check enforced. CI watch postscript: the g++ job first
    failed in `run_module_tests.py` on
    `timestamp.py::test_timestamped_and_measured` (`1.2366 not <= 1.0`)
    -- a stats self-consistency check (`|avg*count-total|/total` over
    1ns-quantized histogram buckets) in a `Source -> Rewrite ->
    Timestamp -> Bypass -> Measure -> Sink` pipeline containing zero
    touched code. Same commit went green on clang, green locally twice,
    and green on a g++ rerun: load-sensitive flake, same family as the
    `CodelTest` flakes -- don't chase it; treat `timestamp.py` the same
    way if it recurs.
31. **`97f4a065`** — **`DumpMempool()` backend-independent** (Phase F item,
    prerequisite for the mempool-backend experiment). `core/bessctl.cc`
    read `mempool->pool_data` as `struct rte_ring*`, valid only for the
    `ring_mp_mc` backend `PacketPool` happens to select -- same "correct
    by construction" coupling already removed twice this session. Now
    uses only `struct rte_mempool`'s own fields plus
    `rte_mempool_avail_count`/`in_use_count`; the `ring_*` response
    fields are unset (kept on the wire, marked DEPRECATED in
    `protobuf/bess_msg.proto` with field numbers reserved -- comment-only,
    no codegen/wire change), and `show system packets` no longer prints
    them. Verified live (`show system packets`: all `mp_*` populated, no
    crash) plus full matrix: g++ build, `all_test` 185/185 shuffled,
    python units 84/84, module tests 22 files OK, clang++ TU-clean.
    Sandbox notes: build with `MAKEFLAGS=-j2` after a swap scare (later
    runs stayed healthy, ~5-6G available -- the `-j4` cap in this doc's
    constraints still stands, `-j2` was session caution); mid-session
    `/proc/meminfo` showed `HugePages_Total: 0` (not merely exhausted --
    the pool itself was gone, cause unknown, possibly host reclaim),
    restored with `sysctl -w vm.nr_hugepages=512` (then 512/512 free);
    if a future session sees Total 0, that sysctl is the fix, not daemon
    archaeology.
32. **`5ee632f1`** — **mempool backend/cache/worker-topology benchmark**
    (benchmark-backlog item 3; the allocator half of the plan `pmd_bench.cc`
    documents for the PMD boundary, after the `DumpMempool()` fix in entry
    31). New `core/mempool_bench.cc`; no production file touched.

    Two families: **local** (one thread, alloc-burst + free-burst of the
    same packets) and **pipeline** (a producer thread allocates and
    enqueues on an `rte_ring` in `Queue`'s exact MP-enqueue/SC-dequeue burst
    mode; the benchmark thread dequeues and frees -- the minimal
    `Source -> Queue -> Sink` shape, ring inside the timed region). Sweeps
    DPDK's five registered backends (`ring_mp_mc`, `ring_mt_rts`,
    `ring_mt_hts`, `stack`, `lf_stack`) x cache size (0/32/128/512) x batch
    (1/8/32), plus the two axes the plan needs:

    - `--pin=none|smt|cores|numa`: placement from sysfs topology, restricted
      to the process mask, chosen CPUs logged and reported per case; an
      unsatisfiable request is a hard failure, never a silent fallback (a
      run must not report cross-node numbers it did not measure).
    - `--lcore_mode=bess|register|none`: BESS's manual
      `RTE_PER_LCORE(_lcore_id) = wid` (`core/worker.cc:311`) vs
      `rte_thread_register()` vs no lcore id at all. This axis is the
      regression test for the planned WorkerId/lcore decoupling.

    Metrics: wall-clock `pkt_per_s`, per-thread busy fractions, per-worker
    **default-cache occupancy** (read from the public `struct rte_mempool`'s
    `local_cache[].len`), and an epoch-boundary assertion that
    `rte_mempool_avail_count() == capacity` -- a packet stranded in use
    fails the run instead of shifting the next epoch's workload.

    Two things found while building it, both relevant beyond this
    experiment:

    - **`rte_mempool_avail_count()` counts the default per-lcore caches**
      (DPDK 25.11 `rte_mempool.c`: backend count + every
      `local_cache[lcore].len`, clamped to `size`). So the `show system
      packets` fields rewritten in entry 31 mean "free anywhere (backend +
      caches)", not "in the backend" -- accurate, just not the
      cache-versus-ring split, which is why this bench reads occupancy
      directly. The first metric design here (sampling availability at epoch
      boundaries) was blind for exactly that reason and was replaced.
    - **Any `rte_lcore_id()` other than `LCORE_ID_ANY` gets a default
      cache**, registered with EAL or not -- so the `none` control has to
      write `LCORE_ID_ANY` explicitly (the benchmark thread starts as EAL's
      main lcore, 127). `CheckCacheInPlay()` caught exactly that: the first
      `--lcore_mode=none` run aborted with `mempool cache present but not
      expected (cache_size=32, lcore_id=127)` instead of reporting
      meaningless numbers. The other aborts during this work were also
      self-inflicted and caught the same way: a `--pin=` off-by-one made the
      flag parser reject its own value (5 SIGABRTs in `coredumpctl`), fixed
      before any sweep.

    Results. Machine: a laptop (i7-13900H, single socket, 20 logical CPUs),
    g++ 16, DPDK 25.11.3 `machine=native`, malloc-backed `--no-huge`;
    `--pin=cores` = CPU0/CPU2 (distinct P-cores, same package),
    `--lcore_mode=bess`, batch 32, median of 3. Pipeline Mpps (CV in
    parentheses):

    | backend      | cache 0        | cache 32     | cache 128    | cache 512    |
    |--------------|----------------|--------------|--------------|--------------|
    | ring_mp_mc   | 59.4 (17%)     | 90.1 (0.8%)  | 94.6 (1.7%)  | 94.5 (0.6%)  |
    | ring_mt_rts  | 52.6 (23%)     | 91.6 (1.4%)  | 94.4 (0.6%)  | 94.1 (0.07%) |
    | ring_mt_hts  | 92.4 (7%)      | 91.7 (0.4%)  | 93.0 (0.7%)  | 94.8 (0.5%)  |
    | stack        | 34.5 (6%)      | 43.5 (5.5%)  | 94.9 (8%)    | 83.7 (11%)   |
    | lf_stack     | 43.7 (0.3%)    | 43.1 (0.3%)  | 45.3 (0.8%)  | 44.9 (0.3%)  |

    An earlier sweep of the same grid, hours before, measured the same
    shapes at roughly half the absolute rate (e.g. `ring_mp_mc` 32.3 / 41.4
    / 41.3 Mpps at cache 0/32/512, CV <= 4%), and a lone control run saw 91
    Mpps for the same configuration that sweep had just measured at 47. **The
    absolute rate on this host moves by more than 2x between and even within
    sessions (clock/thermal state), so only within-run comparisons are used
    below; every claim that needed two runs states both.** What survives
    both:

    - **Cache size stops mattering at the burst size.** No cache at all is
      clearly worse (`ring_mp_mc`: 32 vs 41 Mpps in the stable run, 59 vs 90
      in the fast one), and everything from cache 32 upward is identical
      within 2% CV at *every* batch and in both runs -- while cache 512
      parks 255 + 511 = 766 of 8191 objects (9.4%) in the two caches (256 +
      389 in the fast run): the consumer's cache is always the fuller one,
      and the producer's is always the emptier one, which is the
      cache-imbalance shape the plan predicted. The cache only has to cover
      the worker's burst; "as large as possible" is an assumption this
      benchmark retires, not a finding it confirms.
    - **`lf_stack` is 1.5-2x slower cross-worker** than every ring backend at
      cache >= 32 (27 vs 41 in the stable run, 44 vs 90-95 in the fast one),
      at CV < 2% for the ring side -- and it is also the worst cacheless
      single-threaded allocator (12.7 ns/pkt vs 4.9 for `ring_mp_mc`).
    - **`stack` is not measurable as a dataplane backend in this harness
      yet**: it is the *fastest* cacheless single-threaded allocator
      (2.9 ns/pkt) but under two-thread contention it swings between 28 and
      95 Mpps with CV up to 11% across cache sizes and runs -- consistent
      with `rte_stack`'s locked variant serialising both workers, but
      unproven here. Recorded as a follow-up, not a result.
    - **`ring_mp_mc` / `ring_mt_rts` / `ring_mt_hts` are equivalent at
      production settings** (91.6-94.8 Mpps, CV <= 1.7% in the fast run;
      41.3-45.5 in the stable one). One earlier run had RTS ahead by ~8% at
      batch 32 only; it did not reproduce at batch 1/8 or in any other run.
      No basis to change the shipped default.
    - **Single-threaded, the cache is worth ~2x** (4.93 -> 2.34 ns/pkt for
      `ring_mp_mc`; same shape in both runs) and the backend barely matters
      once a cache exists -- the exact inverse of the cross-worker ordering,
      which is why the "A alloc -> A free" and "A alloc -> B free" cases
      needed separate families.
    - **The lcore decoupling has no allocator-side cost**: `register` vs
      `bess` differ by <= 6% at cache >= 32 (95-100 vs 90-95 Mpps in the
      fast run; equal within 1% in the stable one), i.e. at drift scale.
      That work can proceed with this binary as its regression guard.
    - Topology, as expected: SMT siblings (`--pin=smt`) run at 30-35 Mpps
      against 41-95 on two physical cores (both runs agree on the
      direction; the ratio depends on host state), and unpinned placement
      beat the static pin in both runs (49.5 vs 41.3; 115 vs 94.5) --
      consistent with entry 29's "scheduler usually beats static pinning on
      a shared host". `--pin=numa` refuses on this single-node machine.
    - Controls: with no lcore id (`--lcore_mode=none`) cache size has no
      effect in the local family (0.4-1.3% spread over 0/32/128/512), i.e.
      the harness proves its own cache axis is real, and in the pipeline the
      cache-size trend disappears as well (4.8-19% spread with no monotone
      trend, against the 2x cache-0 penalty when caches are in play).

    Net: the shipped `ring_mp_mc` + cache 512 survives, but the reason is
    "nothing better reproduces", not "bigger is better" -- for the
    cross-worker pipeline the cache needs only to cover the burst size, and
    the backend family (ring vs stack/lf_stack) matters more than any other
    knob measured. No default changed. Follow-ups that need hardware this
    sandbox does not have: cross-socket `--pin=numa`; NIC-backed numbers
    (backlog item 6, `MBUF_FAST_FREE`, still gated on both); and, only if
    flush/refill *frequency* is ever needed, a separate DPDK build with
    `-Dc_args=-DRTE_LIBRTE_MEMPOOL_STATS` (it instruments the timed path, so
    it cannot be the same build these numbers came from).

    Verified: `g++ -fsyntax-only` and `clang++ -fsyntax-only` clean on the
    new TU under the tree's `-Werror -Wall -Wextra -Wcast-align -Wshadow`
    (only pre-existing `is_pod`/`unary_function` deprecations from other
    headers, demoted as in CI); CI-shape smoke run
    (`--benchmark_min_time=0.001s`) covers all 120 cases clean; five full
    sweeps (`--pin=cores`, `--pin=none`, `--pin=smt`, `--pin=cores
    --lcore_mode=register`, `--pin=cores --lcore_mode=none`) completed
    clean, then the whole grid re-run once more for the commit;
    `all_test --gtest_shuffle` 185/185 on this machine under the workarounds
    noted in the sandbox-constraints section (the new file is a translation
    unit of its own, not part of `bess.a` and not linked into any test --
    that run is the tree's state, not coverage of this file).
    `bessctl/run_module_tests.py` could **not** run here for an environmental
    reason, not a code one: it starts a real `bessd`, which refuses to run
    without root (`You need root privilege to run the BESS daemon`) and this
    session is an unprivileged user; CI covers it.

33. **`3dc30b0e`** — **worker pthreads register with DPDK instead of writing
    `_lcore_id`** (Phase C item). `core/worker.cc` used to do
    `RTE_PER_LCORE(_lcore_id) = arg->wid` and then assume
    `wid == rte_lcore_id()`; `Worker::Run()` now calls DPDK's public
    `rte_thread_register()` (after `rte_thread_set_affinity()`, so DPDK
    captures the pinned cpuset and derives the NUMA id from it) and
    `rte_thread_unregister()` after `delete scheduler_; delete rand_;` --
    deliberately last, because scheduler/TrafficClass teardown can still
    free packets and a free wants the worker's mempool-cache context.
    `rte_errno.h` is now included for `rte_strerror(rte_errno)`.

    The point of the item was that the old write was **load-bearing but
    invisible**: `rte_mempool_default_cache(mp, rte_lcore_id())` keys every
    worker's allocator cache on that value, so a missing or wrong lcore id
    silently degrades every `Packet` alloc/free to the cache-bypassing path
    with no symptom other than throughput. The three concepts are now
    explicitly separate -- BESS `WorkerId` (`arg->wid`), physical CPU
    (`arg->core`), DPDK lcore id (whatever `rte_thread_register()` returns)
    -- and the startup log line reports all three
    (`Worker 0(...) is running on core 0 (socket 0, DPDK lcore 0)`), so a
    run can no longer be mis-described. Nothing may assume
    `wid == rte_lcore_id()` any more; a repo-wide grep found no other reader
    of `rte_lcore_id()` in BESS outside this file, so nothing did.

    Registration cannot fail for a supported configuration: BESS's EAL
    config (`core/dpdk.cc`, `--lcores 127@<all cpus>`) leaves lcores 0..126
    free and `Worker::kMaxWorkers` is 64, so the `CHECK_EQ` guards a future
    EAL-config change rather than a live risk.

    Before/after regression, using the axis entry 32 built for exactly this
    (interleaved pairs in one session, so the host's >2x clock/thermal drift
    hits both sides -- `bess` = the old mechanism, `register` = the new one,
    pipeline family, `ring_mp_mc`, batch 32, median of 3, Mpps):

    | case                    | `bess` (before) | `register` (after) |
    |-------------------------|-----------------|--------------------|
    | `--pin=cores`, cache 512 | 93.9 / 94.4    | 99.4 / 98.9        |
    | `--pin=cores`, cache 128 | 94.1 / 93.9    | 90.9 / 99.6        |
    | `--pin=none`, cache 512  | 109.7 / 120.9  | 108.1 / 108.6      |
    | `--pin=none`, cache 128  | 105.7 / 116.3  | 96.9 / 106.6       |

    (Two interleaved pairs per row.) Indistinguishable: the signs disagree
    between pairs. The cache-occupancy counters were identical between
    mechanisms as well (the consumer's cache full at the configured size,
    the producer's at about half), i.e. the cache is still *in use* after
    the migration, not merely present -- the failure this item existed to
    prevent. `cache 0` stays noisy in both mechanisms (entry 32).

    Verified: `all_test --gtest_shuffle` 185/185 with the change; a live
    `bessd` run as an unprivileged user (`--skip_root_check -m 0`) with two
    workers -- the log shows `Worker 0 ... core 0 (socket 0, DPDK lcore 0)`
    and `Worker 1 ... core 2 (socket 0, DPDK lcore 1)`, no
    `rte_socket_id() returned -1` warning, a `Source -> Queue -> Sink`
    pipeline moved 26.3G packets, `show system packets` still reports the
    mempool (cache 512, 262144 objects), and `daemon stop` ended in
    `BESS daemon has been gracefully shut down` with exit code 0 -- so the
    unregister path is exercised, not just compiled. The eight regression
    runs all exited 0 with no coredumps.

34. **`e55fb8a2`** — **`rte_fib` vs `rte_lpm`: experiment done, FIB not adopted**
    (Phase D item; no module change). New `core/fib_bench.cc` compares the
    exact code shapes `IPLookup` uses or would use -- `lpm_vec` (the
    module's SSE byte-swap + `rte_lpm_lookupx4` path), `lpm_scalar` (its
    tail path), and `fib_bulk` (`rte_fib_lookup_bulk` over raw
    packet-order keys, FIB created with `RTE_FIB_F_LOOKUP_NETWORK_ORDER`,
    i.e. no swap anywhere) -- over deterministic 1K/64K/512K-route tables
    (mostly /24, mixed lengths, longer prefixes nested under earlier /24s),
    measuring lookup throughput, build cost, EAL-heap footprint and
    add/delete cost. Key conventions were settled against DPDK itself with
    a standalone probe rather than by reading docs: rules go in as
    `be32_t::value()` for both tables, and the network-order flag changes
    only how the *lookup key* is addressed (`lib/fib/rte_fib.c`:
    `dir24_8_get_lookup_fn(..., be_addr)`), so a FIB caller holding packet
    headers needs no swap at all. Before any timing, every case
    cross-checks the table against an independent longest-prefix match
    computed in the benchmark; a disagreement aborts and prints the rules
    that could explain both answers.

    Lookup results (median of 3, this benchmark's thread-CPU-time counter,
    CV <= 5%):

    | benchmark             | 1K routes      | 64K routes     | 512K routes    |
    |-----------------------|----------------|----------------|----------------|
    | `BM_LookupLpmVec`     | 3.95 ns (253M) | 5.42 ns (185M) | 4.47 ns (224M) |
    | `BM_LookupLpmScalar`  | 3.19 ns (314M) | 5.34 ns (187M) | 4.63 ns (216M) |
    | `BM_LookupFib`        | 3.70 ns (270M) | 5.20 ns (192M) | not registered |

    (Mpps in parentheses.) So FIB's lookup ties or very slightly beats the
    module's current vector path (0.94x at 1K, 0.96x at 64K), while its
    *other* numbers look much better: table build is 0.41/0.59 us per route at
    1K/64K versus 0.65/5.84/39.6 us for LPM (LPM's per-route build cost rises
    with table size -- ~21 s to build 512K routes -- while FIB's does not),
    and delete+add at 1K is 212 ns per operation versus 606 ns for LPM. **The 64K update numbers from the first
    run -- 497 vs 8299 ns, a 17x FIB win -- are withdrawn**: re-running with
    the post-churn verification below showed the FIB table those operations
    left behind no longer matches the reference (LPM's does, at every size),
    so that measurement is of a table that ended up wrong, not of usable
    update performance. Footprint goes LPM's way: 98 KB per route at 1K
    (its fixed 64MB tbl24 dominating) down to 1.5 KB at 64K and 200 B at
    512K; FIB 99 KB / 1.96 KB (about 28% larger at 64K).

    Decision: **not adopted**, on correctness rather than speed. At 512K
    routes, with rules inserted in the generator's arbitrary order -- the
    order `IPLookup CommandAdd` permits, since a control plane may add a
    /24 after a /28 under it -- `rte_fib` (DPDK 25.11.3, DIR24_8, 4-byte
    next hops) **produced an incorrect lookup result**: for a key that both
    `rte_lpm` and the independent reference resolve to a `/12` rule's next
    hop, it returned a next hop (7207) matching **no rule at all**. Observed
    behaviour, not a root cause: DPDK 25.11.3 already carries the upstream
    `fib: fix prefix addition handling` stable fix, so this is not that
    known defect, and no minimized reproducer exists yet (the two-rule and
    four-rule nested cases behave correctly in both orders, so the trigger
    needs something the larger mixed table has). What is established:
    deterministic (same key, same value on repeated runs), unchanged by a
    4x larger tbl8 pool, gone when the same rule set is inserted
    shortest-prefix-first, while `rte_lpm` passes the same gate in both
    orders. Re-verified after the harness-hardening pass below, with the
    full 64K-key stream checked instead of a 512-key sample and with
    add/delete/return values all validated -- same key, same wrong value.
    `BM_LookupFib` is therefore registered only up to 64K routes, with a
    comment at the registration saying why and what to re-enable after a
    DPDK fix, and `IPLookup` keeps `rte_lpm` -- which also settles the
    table representation Phase J's live-update pilot should build on.

    The same hardening pass then found a *second*, independent instance in
    the update path, which no amount of build-time checking would have caught:
    at 64K routes, timing the delete+add churn (the workload whose cost
    motivated this experiment) left the table resolving key `0xc8d35058` to
    3208 while the only matching rule -- a /24 -- has 7368, and only because
    the add/delete benchmark now re-verifies the whole table after the timed
    loop. `rte_lpm` returns exactly the reference after identical churn at
    every size. FIB's update comparison is therefore reported only at 1K;
    the 64K "17x cheaper" measurement from the first run is withdrawn, since
    the table it produced was wrong.

    Review-driven hardening of the gate itself (same commit series): the
    default-next-hop sentinel is now `DROP_GATE` (`8192`, `core/gate.h`),
    outside the generated route range, because a sentinel colliding with a
    real next hop would make a miss indistinguishable from a correct hit;
    the whole key stream is verified, not a sample; `rte_fib_lookup_bulk`'s
    return value is checked (it is `-EINVAL` or `0`, *not* the number of
    lookups -- an assumption this pass caught); and the add/delete
    benchmark now counts per-operation failures inside the timed loop and
    re-verifies the whole table after it, since a failed operation could be
    cheaper than a successful one and would otherwise be counted as work.
    `rte_lpm` passes the strengthened gate at every size, including 512K.

    Side finding, recorded but deliberately not acted on: the *scalar* LPM
    path beats the vector one by 19% at 1K, but the gap closes to 1% at 64K
    and reverses at 512K (vector 4.47 vs scalar 4.63 ns) -- so
    `VECTOR_OPTIMIZATION`'s SSE byte-swap plus `rte_lpm_lookupx4` is a cost at
    small tables and a win as tables grow, and the first run's
    "pessimization at every size" reading was a small-table artifact that the
    full-key-stream gate plus a re-measure corrected.

    Verified: `g++`/`clang++ -fsyntax-only` clean on the new file; a full
    default run of `fib_bench` exits 0 with all registered cases passing
    the correctness gate. The gate caught two real problems while this was
    built, which is why it exists: first a key-convention mistake in the
    harness itself (rules built in raw form, every lookup missing), then
    the FIB behaviour above.

35. **`4e7f420e`** — **Phase J pilot: `IPLookup` route updates without pausing
    workers**. `IPLookup` no longer keeps a single mutable `rte_lpm` that
    commands edit in place -- the coupling that forced
    `Command::THREAD_UNSAFE`, i.e. "pause every worker or refuse". It now
    holds one *immutable routing generation* (the route list it was built
    from, plus the `rte_lpm` built from it) behind
    `std::atomic<std::shared_ptr<const Generation>>`:

    - `ProcessBatch()` takes **one snapshot acquisition per batch** and holds
      the `shared_ptr` for that batch, so a concurrent command can neither
      free the table under an in-flight lookup nor swap it mid-batch;
    - `add`/`delete`/`clear` copy the current route list, apply the change,
      build a replacement off the data path, and publish it with a release
      store (a mutex serializes command-side mutation, so concurrent commands
      cannot lose an update);
    - retired generations are reclaimed by `shared_ptr` as soon as the last
      batch holding one returns -- deliberately no epoch/QSBR machinery: the
      first pilot is one module and one atomic pointer, per the review's
      scope (no BESS-wide QSBR, no graph RCU, no reusable framework).

    Deliberate first-cut costs, recorded rather than hidden: every command
    rebuilds the table from the route list (`O(routes)` off-path work; a
    control plane adding 500K routes one at a time would notice), and the
    command *semantics* are exactly as before -- `rte_lpm_add` overwrite (the
    route list replaces rather than duplicates a prefix), default gate via
    `prefix_len == 0`, `clear` drops rules and keeps the default gate,
    deleting a missing rule is still an error, and the
    `VECTOR_OPTIMIZATION` SSE path is untouched. Each generation gets a
    unique `rte_lpm` name (`<module>_g<N>`) because a rebuild happens while
    the previous generation may still be serving in-flight batches.

    Acceptance evidence (live: pybess against a real `bessd`, not the CLI --
    `bessctl`'s `command module` pauses workers unconditionally and would hide
    the answer): `Source -> Rewrite -> IPLookup -> two Sinks`, one worker,
    traffic flowing, six route commands issued with workers running. Packets
    counted on `ipl`'s output gates (task-less `Sink`s do not account for
    input, which cost one wrong reading before it was noticed):

    | phase | to gate 0 | to gate 1 |
    |-------|-----------|-----------|
    | no route (DROP) | 0 | 0 |
    | `add 10.7.7.0/24 -> 0` | +68.8M | 0 |
    | `add 10.7.7.7/32 -> 1` | +0.2M | +64.1M |
    | `delete 10.7.7.7/32` | +64.6M | +0.1M |
    | `add default -> 1` then `clear` | mixed phase | +65.2M |
    | `delete default` (-> DROP) | +0 | +0.09M in flight |

    The small deltas on the "wrong" gate at each switch are batches that had
    already snapshotted the previous generation -- per-batch atomicity working
    as designed, and visible here for the first time. Both daemon runs show
    exactly one `*** All workers have been paused ***` (the test's own setup,
    before traffic started) and none for any route command; both exited 0
    with no coredumps.

    Verified: full build clean; `all_test` 185/185; `g++`/`clang++`
    `-fsyntax-only` clean under the tree's `-Werror` set (modulo this host's
    pre-existing protobuf-36 `[[nodiscard]]` warnings inside `module.h`, which
    CI does not see); `bessctl/module_tests/iplookup.py` is unchanged in its
    expectations and runs in CI -- it exercises add/delete/prefix validation
    against a paused pipeline, and could not run locally because the harness
    starts its daemon through `sudo`.

    Not done, on purpose: generalizing the pattern to other modules, and any
    BESS-wide RCU/QSBR design. Those were the review's explicit "not yet";
    with the mechanism and its live evidence in place they can now be argued
    from a working example instead of a proposal.

    Reclamation follow-up (`9db37492`, review-driven): the first cut dropped
    the command's reference at publish time, which made the *last dataplane
    batch* to finish run `~Generation()` -> `rte_lpm_free()` -- a 64 MiB
    tbl24 free plus DPDK's global tailq write lock, on a packet worker.
    `Publish()` now stores the replacement and then waits for the batches that
    already held the retired generation to drain, so the final reference --
    and the free -- is released by the command thread; the wait is a
    `std::this_thread::yield()` loop on a `use_count()` that can only
    decrease, under `mutation_lock_`, which also keeps rapid commands from
    accumulating retired generations. Measured, not argued:

    - temporary glog instrumentation under 233 add/delete updates with
      traffic flowing: every free ran on the *same thread as its own
      `Publish()`*, and all four control-plane thread handles involved
      differed from the worker's (`0x7ce048ff9670`); the drain took 0-1
      yields, so the RPC-side cost is negligible.
    - update-time continuity (2 ms counter sampler on its own client, 50 ms
      buckets, one daemon, one pipeline): control (no updates) 0.933 min/p50,
      fail-fast commands 0.946, add/delete with rebuilds 0.907 -- no zero
      trough. The ~3pp delta is the rebuild's memory traffic at ~39
      updates/s, orders of magnitude above realistic route churn. A first run
      reported 0.088 and was a measurement artifact: its sampler shared one
      pybess client with the command thread.
    - daemon RSS flat (876.7 -> 876.9 MB) across those 233 generations:
      reclamation is prompt, not deferred.
    - the instrumentation was temporary; the committed code carries only the
      `Publish()` helper and its preconditions.

    Multi-reader validation (reviewer-recommended before copying the pattern):
    four workers, each with its own `Source -> Rewrite`, all feeding **one**
    shared `IPLookup`, 221 add/delete updates again with traffic flowing.
    No forwarding errors (0 drops, 0 command errors), daemon RSS flat
    (877.4 -> 877.5 MB across the retired generations), and with the
    instrumentation back in, zero `~Generation`/`Publish` lines ran on any
    of the four worker threads (checked by searching the log for each
    worker's `pthread_self()` handle as the glog thread field; the same
    query returns dozens of hits for a real control-plane thread, so it can
    fail). The drain still took 0-1 yields with four readers in flight.
    Update-time continuity at 4 workers: min/p50 0.898 vs 0.949 for the
    no-update control at ~212 Mpps aggregate -- same ~5pp signature as the
    single-worker run, no stop-the-world.

    Status and sequence: `bessctl`'s `command module` still pauses
    unconditionally (deliberate -- `Command::THREAD_UNSAFE` commands need
    that, and a "retry after EBUSY" hack could duplicate side effects); the
    fix is to expose command thread-safety through the module-class
    introspection API so `bessctl` pauses only when it must. That, and any
    reusable snapshot/publication abstraction, come **after** `ExactMatch` is
    done as the second Phase J module -- two proven modules first, per the
    scope discipline above.

36. **`03e1b6f8`** — **Phase J module #2: `ExactMatch` rule updates without
    pausing workers**. `ExactMatch`'s four mutating commands (`add`, `delete`,
    `clear`, `set_runtime_config`) edited one live table in place, which is why
    they were `Command::THREAD_UNSAFE`. They now build a replacement
    *generation* (the rule list it was built from, the default gate, and the
    table built from them) behind
    `std::atomic<std::shared_ptr<const Generation>>` and swap it in, so a batch
    sees the old table or the new one, never a half-applied change.
    `ProcessBatch()` takes one snapshot per batch; `Publish()` (same helper
    shape as the `IPLookup` pilot) publishes, then waits for the batches that
    held the retired generation to drain, so its destructor runs on the command
    thread.

    Where this module forced a *different* shape than `IPLookup` -- precisely
    what running a second module was meant to reveal:

    - `CuckooMap` deletes copy and defaults move, so a generation cannot be a
      copy of the live table; every rebuild replays the stored rule list, and
      the module's field configuration (fixed at `Init()`) is re-applied to
      each new table.
    - Rule identity is field-vector equality, which *is* key equality here
      because `gather_key()` validates every field's size against the
      configuration -- so "add with the same match values" overwrites the gate
      in the rule list, exactly what inserting the same key into the live table
      did.
    - `set_default_gate` was already `THREAD_SAFE` (via `ACCESS_ONCE`); the
      default gate now travels inside the generation, so rules and default
      change atomically.
    - `SetRuntimeConfig` is now all-or-nothing: the old code warned that "the
      state may be partially restored" on error (`TODO(torek)`); a failed
      rebuild leaves the running configuration untouched and that TODO is gone.

    Pre-existing quirk preserved rather than fixed: the "Invalid gate" EINVAL
    path is unreachable for `add`/`delete` because `gate_idx_t` truncates the
    protobuf's uint32 gate before `is_valid_gate()` sees it. The one
    behavioural change to old behavior is the insertion-failure report in the
    follow-up below (a rule that could not be inserted used to be reported as
    added).

    Acceptance evidence (live, pybess, one daemon, 4 workers, each
    `Source -> Rewrite -> the same ExactMatch`, matching IPv4 dst at offset 30,
    traffic running throughout; `bessctl/module_tests/exact_match.py` remains
    the CI-side check of the same semantics):

    - 13 semantics checks with workers running: no rules -> default DROP;
      `add` -> gate 1; `add` with the same fields -> gate 0 (overwrite, not a
      duplicate); `delete` -> back to DROP with the counters frozen (a strong
      observable); `set_default_gate` -> gate 0; a rule beats the default gate;
      `clear` -> rules gone, default gate kept; EINVAL for empty fields and for
      a wrong field count; ENOENT for a missing rule; `get_runtime_config` and
      `get_initial_arg` round-trip.
    - 251 add/delete updates: 0 command errors, 0 drops, daemon RSS
      745.5 -> 745.7 MB (retired generations reclaimed promptly), no
      `~Generation`/`Publish` line on any worker thread (searched the log for
      each worker's `pthread_self()` handle -- empty, against a query that
      returns hits for real control-plane threads), drain 0-1 yields.
    - Update-time continuity, 4 workers, the same three-way comparison the
      `IPLookup` review used: control (no updates) 0.952 min/p50, fail-fast
      commands 0.961, add/delete with rebuilds 0.816-0.860 across runs -- no
      zero trough, and the fail-fast control shows the command path itself is
      free, so the delta is rebuild/drain work.

    Verified: full build clean; `all_test` 185/185; `g++`/`clang++`
    `-fsyntax-only` clean under the tree's `-Werror` set.

    Follow-up from review (`a0688fcf`): three defects, all fixed before this
    module is used as an abstraction input.

    - **A metadata-field table could not be rebuilt at all.** `ApplyFields()`
      called `AddField(this, attr_name, ...)` for every generation, which calls
      `Module::AddMetadataAttr()` again, and re-registering a module attribute
      fails with `EEXIST` -- so the first
      `add`/`delete`/`clear`/`set_default_gate`/`set_runtime_config` after
      `Init` failed for any ExactMatch matching on metadata. Attribute ids are
      now resolved once during `Init()` into `FieldSpec::attr_id`, and
      `ExactMatchTable` gained a narrow `AddResolvedAttrField()` (plus an
      `attr_resolved` path in `DoAddField`) that configures a table from an
      already-resolved id without registering anything: generation
      construction never mutates module metadata. The offset-field live tests
      could not see this -- the pre-existing `test_exactmatch_with_metadata()`
      is what catches it, which is the argument for keeping the module-test
      suite in the gate.
    - **`SetRuntimeConfig()` could make the stored rule list disagree with the
      table.** It pushed every protobuf rule, while the table it built holds one
      entry per match value, so `get_runtime_config` emitted duplicates the old
      implementation never produced and `delete` removed them all at once. Both
      `add` and `set_runtime_config` now upsert through one helper (last gate
      wins), and `Build()` asserts `table.Size() == rules.size()` so the two
      cannot silently diverge again.
    - **Silent `CuckooMap` insertion failure is no longer swallowed.**
      `ExactMatchTable::AddRule()` ignored `Insert()`'s `nullptr` (documented
      after excessive hash collisions): a command used to report success for a
      rule absent from the table, and with a stored rule list that became a
      phantom rule -- reportable, deletable, forwarding nothing, possibly
      reappearing on a later rebuild. `AddRule()` now returns `ENOSPC` and the
      command fails instead. A deliberate fix to the old quirk, chosen over a
      source of truth that knowingly disagrees with the dataplane.

    Evidence the regressions have teeth: the same module tests against the
    pre-fix binary fail exactly as predicted -- `test_exactmatch_with_metadata`,
    `test_exactmatch_selfconfig` and the new metadata-rebuild test error with
    `EEXIST: add_metadata_attr() failed`, the new duplicate-rule test fails
    (`Ran 6 tests` / 1 failure + 3 errors); the fixed binary passes all six.
    Drivers re-run: 13 metadata/canonicalization checks, 13 semantics checks,
    4-worker storm at 0 drops with RSS +168 kB over 251 retired generations,
    `min/p50` 0.884. `iplookup.py` module tests still pass, build clean,
    `all_test` 185/185, both compilers clean under the tree's `-Werror` set.

    New CI-path coverage: `test_exactmatch_metadata_field_survives_updates`
    and `test_exactmatch_setconfig_dedups_duplicate_rules`.

    Not done, on purpose: nothing in `bessctl` (its `command module` still
    pauses unconditionally) and no shared abstraction yet. With both planned
    modules landed, reviewed, and (for ExactMatch) reviewed again after these
    fixes, extracting the common snapshot/publication mechanism -- and exposing
    command thread-safety so `bessctl` pauses only when it must -- is the next
    Phase J step; these two implementations are what that extraction should be
    designed from.

37. **`b14f431a`** — **Phase J: the snapshot/publication/reclamation mechanism,
    extracted**. `IPLookup` and `ExactMatch` had grown the same writer protocol
    and the same reader rule independently (entries 35 and 36); both now use
    `bess::utils::PublishedGeneration<Generation>` (`core/utils/`), and their
    own `Publish()`/members/duplicated drain loops are gone (241 insertions,
    176 deletions across the two modules and the new header).

    The class owns exactly three things, per the review's split: `Snapshot()`
    (one acquisition per batch, held for the batch's duration); `Update(build)`
    (serialize writers, ask the caller's builder for a replacement, publish it
    with a release store); and the drain that follows (wait for the readers of
    the retired generation to drop their snapshots, so the retired generation's
    destructor runs on the control-plane thread, not on whichever packet worker
    finishes its batch last). Construction stays in the modules -- replaying
    routes into an `rte_lpm` with unique per-generation names, replaying
    canonical rules plus resolved field specs into an `ExactMatchTable` -- so a
    later QSBR backend can replace the shared class without forcing the two
    modules into one table-building model.

    One hardening while extracting: `Update()` hands the builder a
    `const Generation &`, not a `shared_ptr`. A builder that kept a
    `shared_ptr` would inflate the use count the drain loop waits on and stall
    it forever; a reference makes that impossible rather than merely
    documented. Builders that fail return `nullptr`, the installed generation
    is left untouched, and each module keeps reporting its own error type.

    Behavior-preserving, verified by re-running everything that covered the two
    modules *before* the change (no new tests, no changed expectations):

    | suite (all pre-existing) | result after extraction | before |
    |---|---|---|
    | `module_tests/exact_match.py` (sugar runner, CI path) | 6/6 OK | 6/6 OK |
    | `module_tests/iplookup.py` (same) | 2/2 OK | 2/2 OK |
    | ExactMatch metadata/canonicalization driver | all pass | all pass |
    | ExactMatch semantics driver | all pass | all pass |
    | ExactMatch 4-worker storm `min/p50` | 0.815, 0 drops | 0.816-0.884 |
    | IPLookup single-worker control / updates | 0.950 / 0.887 | 0.933-0.949 / 0.898-0.907 |
    | IPLookup 4-worker control / updates | 0.968 / 0.911 | 0.949 / 0.898 |

    Daemon RSS stayed bounded in every run (tens of kB across hundreds of
    retired generations), `core/all_test` is 185/185, and both modules compile
    clean under the tree's `-Werror` set with g++ and clang++.

    Next, and last for this phase: the `bessctl` command-thread-safety
    metadata, so the capability these two modules now have is reachable through
    `command module ...` rather than only through pybess/direct RPC.

38. **`8b1f0e90`** + **`afc7860f`** — **Phase J's last item: the capability through
    the normal CLI**. `command module` / `command gatehook` paused every worker
    unconditionally, so live table updates were reachable only through
    pybess/direct RPC. Two commits:

    - `8b1f0e90`: module/gatehook class introspection now reports command
      descriptors -- one shared `CommandInfo { name, arg_type, thread_safe }`
      in `bess_msg.proto` replaces the parallel `cmds`/`cmd_args` string arrays
      at tag 4 (tag 5 reserved), which is the clean cutover the
      no-backwards-compatibility policy calls for and implements the FIXME
      those fields carried. `ModuleBuilder::cmds()`/`GateHookBuilder::cmds()`
      return the real `Commands`/`GateHookCommands` instead of rebuilding
      pairs; pybess's dynamic wrapper and `show mclass`/`show gatehookclass`
      (which now prints thread safety) were updated in the same commit.
      `thread_safe` defaults to false on purpose: skipping a pause requires an
      explicit true.
    - `afc7860f`: bessctl skips pausing only when the daemon reports the named
      command as explicitly thread-safe. Unknown command, `thread_safe=false`,
      empty/missing metadata, an unresolvable module, or an unknown/ambiguous
      gatehook instance all keep the old pause-run-resume behavior. The
      daemon's `RunCommand()` EBUSY enforcement is untouched -- the CLI
      metadata is control-plane UX, the daemon remains the authority. The
      user-supplied `ARG_TYPE` contract is unchanged.

    Live acceptance (one daemon, workers running, commands issued through
    `bessctl`, pause/resume counted in the daemon log):

    | CLI command | workers paused? | result |
    |---|---|---|
    | `command module ipl add …` (THREAD_SAFE) | **no pause at all** | succeeded |
    | `command module acl clear …` (THREAD_UNSAFE) | pause + resume | succeeded |
    | `command module ipl nosuchcmd …` (unknown) | pause + resume | daemon's normal error |
    | `command gatehook nosuchhook ipl out 0 reset …` (unresolvable) | pause + resume | daemon's normal error |

    Not demonstrable live: a THREAD_SAFE *gatehook* command. The tree has
    exactly one gatehook command (`Track::reset`) and it is THREAD_UNSAFE, so
    the gatehook skip path is covered by the unit test only; the fallback and
    the instance lookup are both exercised above.

    Writing the unit tests (`bessctl/test_commands.py`, picked up by the CI's
    unittest step) caught a real bug in this change: the helpers were first
    inserted *between* `@cmd('command module ...')` and its `def`, and
    `cmd_decorator()` registers into `cmdlist` and returns `None` -- so the
    helper became the registered handler and both `command module` and
    `command gatehook` lost their registrations. A guard test now asserts no
    `cmdlist` entry is `None` and that both handlers are registered under
    their syntaxes.

    Follow-up from review (`d2fe52f6`): three defects in the consumers of the
    new metadata, one of them CI-confirmed.

    - **pybess module construction was broken** by the cutover:
      `setattr(self, cmd, ...)` passed the `CommandInfo` object instead of
      `cmd.name`, so every pybess module construction raised
      `TypeError: attribute name must be string, not 'CommandInfo'`. The claim
      in this entry's first draft that ordinary pybess construction exercised
      the new metadata end-to-end was wrong -- CI's sample configurations were
      the first thing to run that path, and they caught it.
    - **Gatehook resolution ignored direction.** Matching on `ogate` alone is
      wrong for gate 0 specifically, because an unset oneof scalar reads as
      0 there: a hook on an *input* gate looked like an output hook at gate 0.
      Direction is now part of the identity (`in` -> `igate`, `out`/None ->
      `ogate`, anything else refuses to guess), the match must be unique after
      filtering on which field the oneof actually set, and the tests cover
      in/out at gate 0, the pitfall case, nonzero gates, and the same hook
      name on both directions.
    - **The new test polluted `sys.path`** with an unnormalized
      `bessctl/../pybess`, which `pybess/bess.py`'s plugin scanner then
      visited twice, reporting duplicate protobuf definitions. The test uses
      `SimpleNamespace` instead of protobufs and keeps only one normalized,
      deduplicated path entry (needed solely because `commands.py` imports
      its sibling `sugar` by name).

    Evidence: the new `PybessWrapperTest` fails on the pre-fix code with the
    exact CI error and passes after; `unittest discover` runs 98 tests with no
    protobuf collision (the one remaining error is `test_samples`' subprocess
    python lacking `grpc` -- environment, not code); module tests and the
    metadata driver still pass; the live CLI acceptance re-run on a clean
    daemon yields exactly four pauses -- one setup, none for the THREAD_SAFE
    command, one each for the THREAD_UNSAFE, unknown, and unresolvable-gatehook
    cases.

39. **`c02f41ef`** — **Phase E: Meson is now the sole BESS build entrypoint.**
    DPDK bootstrap is checksum-pinned and separate; DPDK is consumed through
    `pkg-config`; C++/Python protobuf and the version header are generated
    only under the build tree; and the obsolete top-level `build.py` and
    `core/Makefile` paths are removed.  Native unit tests, benchmarks, Python
    tests, module integration, the sample plugin, install staging, sanitizer
    and coverage controls, and required AF_XDP artifact checks are first-class
    Meson targets.  CI now runs the GCC/Clang Meson matrix with `-j4`.

    Verification on the pinned DPDK 25.11.3 build:

    | check | result |
    |---|---|
    | GCC and Clang full Meson compiles | pass |
    | GCC native C++ tests | 28/28 |
    | Python protobuf tests | 2/2 |
    | module integration | 22/22 files |
    | benchmark smoke | 10/10 |
    | PMD null/ring smoke | pass |
    | sample plugin registry load | pass |
    | AF_XDP required configure/artifacts | pass |
    | install staging and source hygiene | pass |

    The only compiler-specific source adjustment is removing unnecessary
    `virtual` specifiers from destructors in `shared_obj_test.cc`; DPDK's
    intentional unaligned header casts remain diagnostics but are demoted from
    errors with `-Wno-error=cast-align`.

40. **`5ef2a971`** + **`23fdc84a`** — **Roadmap re-based on the reordered
    future-work phases, and Phase G0 fully specified** (docs only, no code).

    The completed record is untouched — chronological log, completed-phase
    detail, known issues and the benchmark/experiment backlog all keep their
    numbering, so source comments that cite entry or backlog-item numbers stay
    valid — and the updated future-work ordering is spliced in above it:
    modern-glog daemon mode → G0 → K1-K8 → G1 → D → F → H/I, with
    hardware-gated work parked under Phase C-HW and unable to block the
    sequence. A naming map resolves older section names (the old
    `Phase G`/"G1 compatible"/"G2 breaking" variants, old D/F/H/I) to their
    current homes, Phase E is marked complete with CI run `35615217363` at
    `e8c8e176` as evidence, the Meson build invariants are recorded in the
    build section, and the AF_XDP/Linux-I/O end-state policies plus the
    cross-cutting rules (static graph/dynamic state, transaction classes,
    G0↔K1 boundary, hardware-offload direction, performance and classifier
    acceptance discipline, OMEC relationship, rejected directions, execution
    plan, end-state definitions, current handoff) are folded in.

    §9 (Phase G0) is then replaced by the operative control-plane spec:
    ControlPlane extraction with its internal API and one error model, RPC
    handlers as pure adapters, RuntimeState ownership (type registries stay
    global, mutable instance registries get one owner, destructors stop
    mutating registries, WorkerManager, module init context, ModuleGraph split,
    task/TC and port-queue ownership), PipelineSpec with explicit
    desired-state names, deterministic PipelineSnapshot, side-effect-free
    validation including a stageable metadata layout, deterministic diff and
    typed dependency-ordered plan operations, the transaction state machine
    with engine-decided quiescence and a prepare/commit split, the atomicity
    caveat made explicit via a `Reversibility` classification, generation and
    optimistic-concurrency semantics, the failure-injection/test matrix with
    its 19-item acceptance checklist, hot-path and pause-time discipline,
    Meson source layout, the 7-commit landing structure with the final
    verification gate, and the G0 non-goals. Baseline: `e8c8e176`.

41. **`8449ed78`** — **G0 commit 1/7: `ControlPlane` extracted from the gRPC
    service.** `core/bessctl.cc` shrinks 1957 → 1143 lines and is now a
    protocol adapter: protobuf request → plain C++ spec → `ControlPlane` call
    → protobuf response/error. New `core/control/`:
    `control_error.{h,cc}` (one internal error model: semantic
    `ControlErrorCode`, errno-compatible `err`, legacy message text;
    `ControlResult<T> = std::expected<T, ControlError>`) and
    `control_plane.{h,cc}` (ports, modules, connections, workers, traffic
    classes incl. the `AttachTc`/`FindTc` placement logic, gate hooks, resume
    hooks, plugins, and `Reset()`).

    The service-level `std::recursive_mutex` is gone: handlers no longer call
    each other (`ResetAll` used to invoke four reset handlers), composition
    moved into `ControlPlane::Reset()`, and the control plane owns the single
    non-recursive writer lock. Delegating handlers take no lock; the read-only
    handlers that still read runtime state directly take it through
    `AcquireLock()`, the documented temporary seam until reads move behind
    snapshot accessors.

    Two legacy quirks are preserved verbatim and marked `NOTE(G0)` for the
    registry-ownership commit rather than hidden here: `CreatePort`'s
    silent-failure path when an existing name is reused (it leaves a stale
    registry entry), and the code-0 failure reports that `ModuleGraph`
    produces.

    Verification on this sandbox (GCC + Clang, DPDK 25.11.3, `-m 0`):

    | check | result |
    |---|---|
    | GCC Meson build | clean |
    | Clang Meson build | clean |
    | native C++ tests + benchmarks + sample-plugin load | 39/39 |
    | module integration (`bessctl daemon reset -- run file`, foreground daemon) | 22/22 files |
    | wire-error parity (12 negative cases + positive path) | identical codes/messages |
    | `git diff --check` | clean |

    The integration and Python suites' own `bessctl daemon start` needs root,
    so they still fail in this sandbox for that reason alone; the module tests
    were therefore run through the same gRPC reset/run path against a
    foreground `bessd -skip_root_check -m 0`.

    Remaining G0 commits: 2 RuntimeState ownership, 3 PipelineSpec/Snapshot/
    validation, 4 diff/planner, 5 transaction engine, 6 internal
    `ApplyPipeline`, 7 failure injection/integration/performance/docs.

42. **`00e961a0`** — **G0 commit 2a/7: `RuntimeState` owns ports and modules.**
    Mutable instance state now has an owner: `PortBuilder` and `ModuleGraph`
    keep only what they are (a type registry and graph topology), while live
    objects live in `bess::control::RuntimeState` as `unique_ptr`s in
    `PortRegistry` / `ModuleRegistry` (`core/control/runtime_state.{h,cc}`).
    The registry API is `Find`/`Contains`/`Size`/`All` (non-owning view),
    `Add` (refuses duplicates without consuming the argument), `Remove`
    (hands ownership back), `Destroy` (busy check → `DeInit` → destroy),
    `GenerateDefaultName`, `Clear`; `ModuleRegistry` also owns the
    task-membership set that used to be `ModuleGraph::tasks_`.

    Call sites migrated: `ModuleGraph` create/destroy/destroy-all, task graph,
    gate numbering, active-worker propagation and name generation;
    `metadata.cc`; the four port-resolving modules (`PortInc`, `PortOut`,
    `QueueInc`, `QueueOut` resolve through the runtime instead of a global
    map); the read-only RPC handlers; `port_test`/`module_test`.

    Two legacy bugs died with the ownership change instead of being carried
    forward: `CreatePort` with an existing name used to free the old port,
    leave a dangling registry entry and report success with an empty name (it
    now refuses with `EEXIST` and touches nothing), and a failed module `Init`
    can no longer leave a registered half-module because the registry takes
    ownership only after `Init` succeeds.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 39/39, module integration 22/22 files against a
    foreground daemon, wire-parity script passes (extended with the new port
    lifecycle: create → duplicate refused → destroy), `git diff --check`
    clean. `port_test`'s queue test needed a fix: it used the port after
    moving it into the registry.

    Still on the old globals (rest of commit 2): traffic classes
    (`TrafficClassBuilder::all_tcs_`, whose destructors mutate the registry)
    and workers (`workers[]`, `worker_threads[]`, `num_workers`,
    `orphan_tcs`).

43. **`28761cd3`** — **G0 commit 2b/7: `RuntimeState` owns traffic classes.**
    `TrafficClassRegistry` joins the runtime state: it owns `unique_ptr`s keyed
    by name (`Register`/`Find`/`All`) and exposes the ownership handoff that
    teardown needs — `Release`/`ReleaseTree`/`ReleaseAll` erase entries
    *without* destroying objects, so the code that actually deletes a tree
    (scheduler teardown, `AdjustDefault`, `Module::DestroyAllTasks`) stays in
    charge of destruction and the registry is not a second owner.
    `TrafficClassBuilder` keeps only the factory and forwards `all_tcs()`/
    `Find()`; `all_tcs_` is gone; the five destructors that called
    `TrafficClassBuilder::Clear(this)` no longer touch the registry; `~Scheduler`
    releases its tree before `delete root_`; `ClearAll()` keeps its legacy
    "forget, do not delete" meaning.

    Bug caught by verification: `Release`/`ReleaseAll` initially used
    `erase`/`clear` on the owning map, which destroys the object — the exact
    double free the model is meant to prevent. It appeared as SIGSEGV in
    `traffic_class_test`/`traffic_class_bench` and as a daemon abort ("double
    free or corruption") during the module tests; both paths now `release()`
    before erasing.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 39/39 (including the two that caught the bug), module
    integration 22/22 files, wire-parity script passes, `git diff --check`
    clean.

    Remaining from commit 2: the worker globals behind an explicit
    `WorkerManager`.

44. **`fb1259b8`** — **G0 commit 2c/7: `WorkerManager` owns worker slots,
    threads and orphans — commit 2 complete.** The last mutable-instance
    globals move into the runtime: `core/control/worker_manager.{h,cc}` owns
    the worker slots, the OS threads and the orphan-TC list, while `worker.cc`
    keeps `current_worker` (the thread's TLS `Worker`), pause/resume signalling
    and `WorkerPauser`, and reduces its free functions to forwarders.

    The worker slots became `std::atomic<Worker *>` instead of the legacy
    `Worker *volatile workers[]` — a correctness fix, not cosmetics: the old
    array relied on `volatile` to stop the compiler caching the pointer between
    the "slot filled?" test and the dereference in the launch spin. Without it
    the daemon segfaulted (null deref at address 0) in
    `WorkerManager::Launch` the first time a worker was launched from
    `AttachOrphans`; reproduced and diagnosed from the daemon's own crashlog
    before the fix. `num_workers`/`orphan_tcs` globals are gone, the thread
    entry point and its argument struct moved next to the manager, and
    `worker_threads[]` left the public header.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 39/39, module integration 22/22 files, wire-parity
    script passes, `git diff --check` clean.

    Commit 2's acceptance condition now holds end to end: ports, modules,
    traffic classes and workers each have one owner in `RuntimeState`, and no
    destructor mutates a global registry. Next: commit 3
    (PipelineSpec / PipelineSnapshot / side-effect-free validation).

45. **`7b62da94`** — **G0 commit 3/7: `PipelineSpec`, `PipelineSnapshot` and
    pure validation.** The desired-state half of the control plane exists and is
    read-only: nothing in this commit mutates the runtime.

    - `core/control/pipeline_spec.{h,cc}` — the desired-state IR
      (`PortSpec`/`ModuleSpec`/`ConnectionSpec`/`WorkerSpec`/`TrafficClassSpec`
      + `PipelineSpec`) with value equality (protobuf arguments compared by
      serialized bytes) and `Normalize()` (stable ordering; "0 queues" resolves
      to one queue) so equal descriptions compare equal. The structural types
      moved out of `control_plane.h`.
    - `core/control/pipeline_snapshot.{h,cc}` — deterministic structural
      snapshot: ports, modules, connections (derived from module gates in
      `(upstream, ogate)` order), workers (with the scheduler each was launched
      with — `WorkerManager` now records it) and traffic classes (parent,
      policy, worker, leaf task identity). Ordered maps, no pointer addresses,
      no transient statistics.
    - `core/control/pipeline_validator.{h,cc}` — `ValidatePipeline()`,
      side-effect free by construction (type registries and CPU topology only,
      never the instance registries): names, types, references, gates, workers,
      port shape, traffic classes (policy, resource, reserved names, wid range,
      task-id range, parent cycles), returning the canonical spec.
    - `ControlPlane::ValidatePipeline()` / `ControlPlane::GetPipeline()` expose
      both under the control-plane lock (now `mutable`, since the snapshot path
      is const).

    Deliberately recorded rather than faked: module metadata attributes exist
    only once a module instance exists (`Module::AddMetadataAttr` runs in the
    module's own `Init`), so metadata *layout* validation cannot be
    side-effect-free today. It belongs to `Prepare()` — where candidate modules
    exist — and the runtime's metadata pipeline must become stageable for it,
    exactly as section 9.5 already requires for driver-specific checks.

    Tests: `core/control/control_plane_test.cc`, 14 cases wired into Meson like
    every other native test — normalization, every rejection class, parent
    cycles, purity (rejected *and* accepted specs leave port/module/TC counts
    unchanged) and snapshot determinism/reflectivity.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load **40/40**, module integration 22/22 files, wire-parity
    script passes, `git diff --check` clean.

46. **`8f528f52`** — **G0 commit 4/7: deterministic diff and dependency-ordered
    planner.** `Diff(current, desired)` and `Plan(diff)`, both pure.

    `core/control/pipeline_diff.{h,cc}` classifies every change as
    create/remove/replace/update per resource class, comparing by name and
    normalized value, never by pointer: "0 means driver default" in a desired
    port matches what the runtime resolved (so re-applying an equivalent
    description is an empty diff, not churn); a different driver or module
    argument is a replace; connections are diffed from the graph itself;
    internal traffic classes (`!leaf_*`, `!default_rr_*`) are skipped on both
    sides because they belong to their modules and workers, not to desired
    state; unchanged entries are dropped and everything is sorted.

    `core/control/pipeline_plan.{h,cc}` turns that into typed operations
    (`std::variant` of twelve op structs, not closures) in three dependency
    phases: prepare (workers → ports → modules, since module Init resolves
    ports), commit (disconnect → connect → create/reparent TCs) and retire (TCs
    detach before their modules, modules release port queues before ports,
    workers last). `SpecFromSnapshot()` reconstructs the desired-state
    description of the running pipeline, which is what makes "apply what is
    already running" a no-op; `ControlPlane::DiffPipeline()`/`PlanPipeline()`
    expose both under the control-plane lock.

    Tests: 7 new cases (21 total in `control_plane_test.cc`) — empty diff/plan
    for identical state, create/remove classification, module-argument change
    as replace with prepare+retire, connection add/remove → ConnectOp/
    DisconnectOp, internal TCs invisible to desired state, phase ordering, and
    diff stability across runs.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 40/40, module integration 22/22 files, wire-parity
    script passes, `git diff --check` clean.

47. **`8be5cb8f`** — **G0 commit 5/7: transaction engine, generation,
    optimistic concurrency.** `ControlPlane::ApplyPipeline(desired, options)`
    is the transactional path — validate → expected-generation check → diff →
    plan → prepare → commit → retire, all under the control-plane lock so
    concurrent writers cannot interleave.

    `core/control/transaction.{h,cc}` holds the state machine and an explicit
    undo log: Prepare runs reversible setup while workers run; Commit takes the
    smallest quiesced window that `RequiredQuiescence()` decides (setup-only
    plans never pause anything); Retire destroys what the new state replaced
    *after* the transition succeeded and reports failures rather than pretending
    the transaction failed; Abort walks the undo log in reverse and logs loudly
    if an undo step fails instead of claiming the rollback worked. Generation
    lives in `RuntimeState` and is bumped exactly once per successful
    state-changing transaction — never for reads, validation, planning,
    failures, or a no-op apply (which returns zero operations and no pause).
    `expected_generation` is checked before any side effect and reports a
    conflict (`ESTALE`). `CheckReversibility()` refuses what cannot be staged
    reversibly — port reconfiguration, module replacement, traffic-class policy
    changes — with `kUnsupportedTransaction`, naming the object.

    `ControlPlane`'s mutating primitives were split into `*Locked` bodies so the
    engine can compose them under one lock; `RemoveTcLocked` is new. Planner
    fix: traffic classes are created parent-before-child and removed
    child-before-parent.

    Bug found by verification: `AttachTc` deleted an already-registered traffic
    class on failure without releasing its registry entry, leaving a dangling
    pointer that `ListTcs` followed — the daemon segfaulted. The entry is now
    released on every failure path, and the parity script covers the case (a
    priority child without a priority fails, the parent survives, the daemon
    stays up).

    Tests: 6 new cases (27 total) — generation bumps once and not on a no-op;
    validation failure leaves it untouched; stale generation is a conflict with
    no side effects; a mid-transaction failure rolls back what it created;
    replacement is refused with the right code; TC hierarchies plan
    parent-first.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 40/40, module integration 22/22 files, extended
    wire-parity script passes, `git diff --check` clean.

    Scope note: unit binaries have no DPDK EAL and therefore cannot launch a
    worker, so commit-phase failures (which need a scheduler root) are exercised
    through the daemon runs; commit 7's failure-injection matrix covers them
    systematically.

48. **`76cab6a8`** — **G0 commit 6/7: a complete pipeline applied from C++ end
    to end.** `core/control/apply_pipeline_test.cc` is a native test binary that
    brings up a runtime the way the daemon does (DPDK EAL with `--no-huge`,
    packet pools, port drivers — launching a worker needs a live EAL) and drives
    `ApplyPipeline()` directly, so the engine is exercised as a real
    multi-object transaction rather than through RPC adapters.

    Cases: a complete pipeline (worker, two modules, a connection, a TC
    hierarchy) applies in one transaction with exactly one generation bump and a
    worker-pausing commit; the snapshot of the active runtime reconstructs the
    desired state and diffs clean (idempotency, end to end); **a transaction that
    fails while committing leaves the previous pipeline active** — generation,
    module count, TC count and the structural snapshot all unchanged, and the
    still-active pipeline still diffs clean; and removal goes through the retire
    phase leaving a consistent runtime.

    Bug found by the third case and fixed here: undoing the operations was not
    enough, because leaving the quiesced window attaches orphan traffic classes
    — a scheduler that briefly held two roots keeps a `!default_rr_*` wrapper
    behind, and the failed transaction left it in the snapshot. `Abort()` now
    collapses scheduler defaults after replaying the undo log, so a failed
    transaction leaves no trace, internal traffic classes included. The
    collapse happens on a worker only while it is parked: the resume that
    unblocks a paused worker collapses its wrapper first (`WorkerManager::
    Resume`), `Abort()` covers the workers a pauser never resumes, and a
    worker still running keeps its wrapper until a pause parks it, because its
    thread reads that tree (`Scheduler::Next` → `PickNextChild`) with no lock.
    `SpecFromSnapshot()` also treats an internal parent as "no parent", which is
    what makes re-applying the running pipeline a no-op.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load **41/41**, module integration 22/22 files, wire-parity
    script passes, `git diff --check` clean.

49. **`f48e8dc0`** — **G0 commit 7/7: failure injection, leak assertions, phase
    timings — Phase G0 complete.** `SetFailureInjector()` /
    `ClearFailureInjector()` in `transaction.h` is a test-only hook the engine
    consults before every operation (phase + operation), empty by default, with
    deliberately no environment-variable switch. `apply_pipeline_test.cc` gains
    a failure-injection matrix that walks a *real* plan — a module to create, a
    connection to make, a traffic class to attach — and fails each operation in
    turn, comparing a full runtime fingerprint after every one: generation,
    port/module/TC/worker counts, orphan-TC count, per-queue `users` occupancy
    (no acquired queue left behind) and the structural snapshot, all of which
    must be identical, with the still-active pipeline diffing clean.

    Retirement is not undoable by construction, so an injected retire failure is
    logged and the transaction still counts as applied — the test pins that
    semantic down. `ApplyResult::timing` records validation / prepare /
    paused-commit / retire microseconds, so the quiesced window is measurable
    from the start (section 9.10).

    Docs: section 9 is marked COMPLETE with the seven-commit table and an
    explicit list of what G0 left out and where each item lands — metadata layout
    validation in `Prepare()`, transactional replacement refused by design, RCU
    in K1, the public desired-state API in G1. The order of work shows G0 done
    and K1 next; the status snapshot reflects the finished state.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 41/41, module integration 22/22 files, wire-parity script
    passes, `git diff --check` clean.

50. **`5fc0ee2a`** — **G0 closure follow-up: generation coherence,
    traffic-class fidelity, retire contract.** Three gaps found in a review of
    the finished G0 code.

    **Generation coherence.** The counter was only advanced by
    `ApplyPipeline()`, so a legacy structural RPC could mutate the runtime
    without moving it and a stale writer would then be accepted. Every public
    *structural* mutation now bumps exactly once on success (ports, modules,
    connections, workers, traffic classes, and `Reset()` once for the whole
    composition); the `*Locked()` primitives never bump, so `ApplyPipeline()`
    still bumps once per multi-operation transaction. Reads, validation,
    planning, diffing and pause/resume do not bump.

    **Traffic-class fidelity.** `TrafficClassSnapshot` carried only identity,
    placement and leaf ownership, and `Diff()` compared only parent and policy,
    so a changed weighted-fair resource/share, a child's priority, or a rate
    limit/burst was reported as *unchanged*. The snapshot now reconstructs the
    full spec semantics — own `resource`/`limit`/`max_burst`, plus the
    attachment parameters the parent holds (priority, share) — and the diff
    classifies: policy → `kReplace` (refused), parent/priority/share →
    `kUpdate` (detach and reattach), resource/limit/burst → `kUpdateParams`
    (applied in place, undone by restoring the old values). New
    `UpdateTcParamsOp` and `ReparentTcLocked()`; the latter purges the subtree
    from the scheduler wakeup queues before moving it, so a class attached to a
    worker can be moved safely (the legacy `UpdateTcParent` keeps its stricter
    orphan-only rule).

    **Retire contract.** `Retire()` only logged failures, so a successful
    `ApplyPipeline()` could leave an object the desired state says should not
    exist. Retirement preconditions are now proven before the commit: a plan
    removing a port still in use by a surviving module, or a worker still
    running a surviving module's tasks, is refused with
    `kUnsupportedTransaction`. If a retire step still fails, the generation is
    bumped (the commit happened) and the caller gets `kResourceFailure` saying
    the pipeline was committed but retirement failed — never an ordinary
    success. The new invariant test asserts
    `Normalize(SpecFromSnapshot(GetPipeline())) == Normalize(desired)` after
    creation, change and removal.

    Tests: 10 new cases (29 in `control_plane_test.cc`, 12 in
    `apply_pipeline_test.cc`). Verification: GCC + Clang builds clean, native
    tests + benchmarks + sample-plugin load 41/41, module integration 22/22
    files, wire-parity script passes, `git diff --check` clean.

51. **`9affd519`** — **Unit-test death tests stop reporting crashes.**
    `bessd_test` (8 death tests) and `memory_test` (3) assert on fatal paths by
    forking a child that really aborts; each child reached systemd-coredump, so
    a `bessd_test` run left six cores, a `memory_test` run one, every one logged
    as a crash and firing a desktop notification — noise that buried the real
    daemon cores during G0 development.

    The unit-test binaries now link our own `core/gtest_main.cc` (dead code
    since the Meson cutover, which is also why its death-test-style setting was
    not in effect) instead of the packaged `gtest_main`. It makes the test
    process non-dumpable and zeroes its core limit, both inherited by death-test
    children. `RLIMIT_CORE=0` alone is insufficient — with a piped
    `core_pattern` the kernel skips the limit, and systemd-coredump still logged
    "terminated abnormally without generating a coredump" (measured) —
    `prctl(PR_SET_DUMPABLE, 0)` is refused a core before that path, so nothing
    is reported at all.

    Measured: one run produced 7 entries before, none after; a full native-suite
    run goes 458 → 458 entries while the suite stays 41/41 and the death tests
    still execute their fatal paths. `BESS_TEST_CORE_DUMPS=1` opts out for
    debugging. Scope is the unit-test binaries only: the daemon keeps its core
    dumps, and no system configuration was touched.

    Follow-up (not done, deliberate): the asserted fatal paths are environment
    preconditions (no root, no hugepages, bad arguments) rather than programming
    errors; returning errors instead of aborting is a product decision with
    startup-semantics ripples, unlike the client-reachable paths where G0
    already returns errors.

52. **`20d9fe2a`** — **G0.1: reparent must not destroy the class it moves.**
    `ReparentTcLocked()` detached an existing class and called `AttachTc()`,
    which owns cleanup for a *newly created* class — on failure it released the
    registry entry and let its `unique_ptr` destroy the object. A refused move
    therefore destroyed the class being moved, and since the transaction records
    the reparent undo only *after* success, `Abort()` could not restore it; for
    a non-leaf class it could recursively destroy descendants while their
    registry entries still existed. Reachable through an ordinary desired-state
    edit (priority collision, missing priority, `share == 0`, any parent-specific
    `AddChild()` refusal).

    Attachment ownership is split: `AttachExistingTcLocked()` attaches a class
    that already exists and never unregisters or destroys it; creation keeps its
    semantics (release the entry, destroy the new class); reparent snapshots the
    current attachment (`AttachmentSpecOf`), detaches, tries the new attachment
    and *reattaches the old one* when it is refused; the legacy
    `UpdateTcParent` gets the same failure semantics while keeping its stricter
    orphan-only rule for non-leaf classes.

    `ValidatePipeline()` now refuses impossible attachment up front: a priority
    parent's child must carry a non-reserved, sibling-unique priority, a
    weighted-fair parent's child must carry a share greater than zero,
    `rate_limit` takes a single child, and policies that take no attachment
    parameter reject children carrying one.

    Bug found while fixing this: `Diff()` compared the raw snapshot parent, so a
    root class the scheduler had placed under its internal `!default_rr_*`
    wrapper looked like an attachment change on every apply — hand-written
    desired state could never reach an empty diff. The diff now treats an
    internal parent as "no parent", matching `SpecFromSnapshot`.

    Tests: 4 new (15 in `apply_pipeline_test.cc`) — the review's acceptance case
    (refused priority move: generation, snapshot, both children and their
    priorities unchanged, no dangling entries), an attach failure validation
    cannot see (rate limiter's current child retired later in the same
    transaction) rolling back cleanly including the class created for it,
    `share == 0` refused before any change, and the policy-change refusal against
    a validation-clean setup.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 41/41, module integration 22/22 files, wire-parity script
    passes, `git diff --check` clean.

53. **`3f49a18a`** — **G0.1 follow-up: snapshot the old attachment before the
    legacy detach.** `UpdateTcParentLocked()` captured `AttachmentSpecOf(c)`
    *after* detaching the class, so the description it kept was no longer where
    the class had been: a leaf that had been a child of a priority class with
    priority 10 was recorded as a root/orphan, and a refused reattach
    "restored" it to the orphan list instead of back under its parent. The class
    was no longer destroyed (that part of `20d9fe2a` was right) but it was still
    moved. The snapshot now happens immediately after `FindTc()`, the same
    ordering the transactional `ReparentTcLocked()` already used.

    Tests: 2 new (17 in `apply_pipeline_test.cc`) — a real leaf class created by
    a `QueueInc` module is homed under a round-robin parent through the legacy
    path, then a move colliding with a sibling's priority is refused: failure,
    generation unchanged, class still registered *and still under its original
    parent*, pipeline still diffing clean. Verified to fail against the pre-fix
    ordering and pass after. The second pins the stricter legacy rule for
    non-leaf classes (they may only move as orphans) leaving the snapshot
    byte-identical.

    Verification: GCC + Clang builds clean, native tests + benchmarks +
    sample-plugin load 41/41, module integration 22/22 files, wire-parity script
    passes, `git diff --check` clean.

54. **`05413f53`** — **Daemon-mode glog recursion fixed by deletion.**
    `CloseStdStreams()` redirected the C `FILE*` streams through
    `fopencookie()` callbacks that called `LOG()`. On any glog that writes
    through libc's stderr — absl-based glog 0.7+ does — that is a feedback loop:
    `LOG → glog → fwrite(stderr) → cookie callback → LOG → …` until the stack
    was exhausted.

    Reproduced before the fix on this machine (google-glog 0.7.1-2, absl LTS
    20260817): daemon mode died with SIGSEGV during `Daemonize()`, the launcher
    reported "Failed to launch a daemon process", and the symbolized core shows
    the exact loop — `LogMessage::Flush → SendToLog → fwrite → _IO_file_xsputn →
    bessd.cc:303 (stderr cookie) → LOG(WARNING) → LogMessage::Flush → …`, with
    the recursive message literally containing the previous line's text.

    The fix deletes the machinery (production file: 41 lines added, 55 removed):
    `stdout`/`stderr` are no longer replaced as `FILE*`, C stdio output in daemon
    mode goes to `/dev/null` by design, buffers are flushed before the `dup2()`
    calls so pre-fork output is not carried across, and the C++ streams keep
    their one-way bridge into glog (`std::cout → LOG(INFO)`,
    `std::cerr → LOG(WARNING)`), which is safe because glog writes through fd 2
    and never through those streambufs. `FLAGS_stderrthreshold = FATAL + 1`
    stays, but correctness no longer depends on it. The contract comment at the
    top of `bessd.cc` describes the real behaviour instead of the deleted one.

    New regression test `Daemonize.LoggingAfterDaemonizationDoesNotRecurse`
    exercises `LOG(INFO)`, `fprintf(stdout)`, `fprintf(stderr)`, `std::cout`,
    `std::cerr`, `LOG(WARNING)` and `LOG(ERROR)` after daemonizing and then
    reports readiness — process survival is the assertion. Verified to fail
    against the pre-fix code (10s timeout: the child died) and pass after.

    Verification: GCC + Clang builds clean; native tests + benchmarks +
    sample-plugin load 41/41; module integration 22/22 files; wire-parity script
    passes; real daemonized daemon smoke (launcher exit 0, child alive, gRPC
    request served, clean SIGTERM shutdown, no cores) and real foreground smoke
    (unchanged: normal stderr logging, gRPC served); `git diff --check` clean.

55. **`45e5723a`** + **`81f62180`** — **K1.1/K1.2: the RCU domain, and workers as
    its readers.** `core/rcu/rcu_domain.{h,cc}` is the BESS semantic interface
    over DPDK's `rte_rcu_qsbr` backend: reader identity is the BESS `WorkerId`,
    readers register/unregister and go online/offline, grace periods are started
    and checked (or synchronised), and retired objects of any type are destroyed
    by `ReclaimReady()`/`Drain()` on the calling control thread — never on a
    packet worker. One grace period can retire several objects (the shape K2/K3
    need), the retirement queue is bounded with control-side back-pressure, and
    the QSBR memory is ordinary cache-line-aligned memory so a domain needs no
    EAL (14 unit tests, including the teardown assertion as a death test).

    `RuntimeState` then owns exactly one domain, and the worker lifecycle drives
    it: the thread registers its reader on startup and stays *offline*;
    `BlockWorker()` goes **offline before blocking** and **online before
    dataplane work resumes** (reporting quiescence on the way); the thread
    unregisters before teardown, so a destroyed worker stops blocking grace
    periods and its id can be reused. 3 worker-level tests cover launch/resume/
    pause/destroy/recreate and the pause-during-grace case.

    Verification: GCC + Clang clean; 43/43 native tests + benchmarks + plugin
    load; module integration 22/22; wire-parity passes.

56. **`0a635e2f`** — **K1.3: quiescence is reported at the scheduler boundary.**
    An online worker now advances grace periods while it runs: the report
    happens at the scheduler's existing periodic boundary (every 256 rounds,
    where the pause request is already checked), which is exactly "the previous
    task invocation returned and the next has not started" — the definition of a
    BESS quiescent state, and a worker execution-state property rather than
    something a module reports. Both schedulers report, and because the boundary
    is reached whether or not there is work, an *idle* worker still advances
    grace periods: reclamation does not stall when traffic stops.

    Tests: `core/rcu/rcu_scheduler_test.cc` — a task that holds a published
    pointer keeps the old object alive until it returns and the worker reaches
    the boundary; an idle worker completes a grace period promptly.

    Two bugs found while writing them, both in the test: the release flag was
    set outside the mutex guarding the wait predicate (lost wakeup — the task
    slept past its release), and teardown destroyed the worker before the module,
    leaving `Module::tasks_` dangling (only visible under meson, which sets
    `MALLOC_PERTURB_`; the test now follows the daemon's order — modules under a
    pause, then workers).

    Verification: GCC + Clang clean, 44/44 native tests + benchmarks + plugin
    load, module integration 22/22, wire-parity passes.

57. **`45e5723a` … `8207d913`** — **K1: the generic RCU/QSBR substrate, and the
    two modules that used to do this by hand.** Landed as seven bisectable
    commits (entries 55-57 cover the first six; the benchmarks and this closure
    are the rest).

    - **`RcuDomain`** (`core/rcu/`): one dataplane reader domain per runtime,
      reader identity is the BESS `WorkerId`, DPDK's `rte_rcu_qsbr` behind a
      BESS interface. Readers register/unregister and go online/offline; grace
      periods are started/checked/synchronised; retired objects of any type are
      destroyed by `ReclaimReady()`/`Drain()` on the calling control thread --
      never on a packet worker; one grace period can retire several objects; the
      queue is bounded with control-side back-pressure; the QSBR memory is
      ordinary cache-line-aligned memory, so no EAL is needed.
    - **Worker lifecycle**: the thread registers its reader on startup and stays
      *offline*; `BlockWorker()` goes offline **before blocking** and online
      **before dataplane work resumes**; the thread unregisters before teardown,
      so a destroyed worker stops blocking grace periods and its id is reusable.
    - **Scheduler**: quiescence is reported at the existing periodic boundary
      (every 256 rounds) -- previous task returned, next not started -- so an
      online worker advances grace periods whether or not it has work.
    - **`RcuPtr<T>`**: `Read()` is one acquire load (measured equal to a raw
      atomic pointer load); `Publish()` encodes build → release-store → start
      grace period → retire old; `Exchange()` supports retiring several objects
      against one grace period; `ResetQuiesced()` is the named teardown path;
      writers are serialized; destroying it with online readers is a debug
      failure.
    - **Migrations**: `IPLookup` and `ExactMatch` publish and retire through the
      domain, each with one private `Publish()` helper that owns the writer
      protocol; `core/utils/published_generation.h` is deleted (no consumers
      left). Rule semantics, gates, keys and update APIs unchanged.
    - **Benchmarks** (`core/rcu/rcu_bench.cc`): read path 66 ns vs 68 ns for the
      raw-atomic baseline (256 loads per iteration), publish with an idle reader
      39 ns, publish while a reader holds 123 ns (bounded), grace-period latency
      16 ns. A 2000-generation publication storm with a live reader reclaims
      everything and never touches the active generation.

    Tests: 34 RCU cases across `rcu_test`, `rcu_ptr_test`, `rcu_worker_test` and
    `rcu_scheduler_test` (unit, publication, worker lifecycle and scheduler
    boundary), plus the existing module suites for the two migrated modules.

    Bugs found while building it, all in the tests and all the same family --
    boundary ordering: a wait predicate changed outside its mutex (lost wakeup),
    a worker destroyed before the module that owns its task, and a blocking
    `Synchronize()` while the reader was still online. Each is now pinned by the
    test that found it.

58. **`35fdbbb1`** — **K2.1/K2.2: strongly typed ids and immutable object
    tables.** The generic mechanism for when a lookup result is better carried as
    a compact id than as an inline value: `Id -> const T *`.

    - **`core/dataplane/strong_id.h`**: `StrongId<Tag, Rep>` — zero-overhead,
      trivially copyable, standard layout, no implicit conversion from an integer,
      none to one, and none between different id types, so an action id cannot
      silently become a gate index or a next-hop id.
    - **`core/dataplane/action_id.h`**: `ActionId = StrongId<ActionIdTag,
      uint32_t>`, `ActionId{0}` reserved as invalid. It is a *continuation token*,
      not a dispatch result: an output gate stays `gate_idx_t`, nothing in K2
      requires classification to produce action ids, and no drop/pass ids exist
      (§38 — invalid means "no object", the caller decides what that means).
    - **`core/dataplane/object_table.h`**: `ObjectTable<Id, T>` (immutable) and
      `ObjectTableBuilder<Id, T>` (mutable). One-based ids with slot 0 reserved,
      so there is no subtract-one arithmetic and invalid-id handling is obvious.
      `Lookup()` is an index, a bounds check and a validity check — no hashing, no
      allocation, no lock, no refcount — plus a batch form over spans. Capacity is
      runtime-configured; the id width never sizes the allocation. Storage is flat
      and inline, so `T` need only be movable.

    Two rules are deliberate and enforced where documented: published tables never
    mutate (every update builds a replacement generation), and erasing an id leaves
    a hole that is *never* automatically reused — RCU protects object memory
    lifetime, not semantic id reuse, and handing a stale id to a different object
    is an ABA problem the table cannot reason about. Stable ids across generations
    are trivial, because nothing is compacted or renumbered. `ObjectTable` owns no
    RCU domain and contains no RCU code: publication is `RcuPtr<ObjectTable<...>>`
    plus the runtime's domain (K1).

    Tests: `core/dataplane/object_table_test.cc`, 13 cases — the compile-time
    contract (§29, including the uint64 `StrongId` escape hatch), lookup,
    invalid/out-of-range ids, holes, no automatic reuse, replacement keeping the
    id, capacity enforcement, move-only objects, exactly-once destruction, batch
    lookup matching scalar lookup for valid/invalid/hole/out-of-range mixes at
    batch sizes 1/8/32, and the introspection counters.

    Two bugs found while writing the tests, both in the tests: the batch result
    span was sized for one batch while the comparison indexed the whole id list,
    and a replacement case used an id above the builder's capacity (correctly
    rejected by the implementation under test).

59. **`1be7deb1`** — **K2.3: the ObjectTable is proven through K1's publication
    path.** Three integration tests, no production module involved — K2 has no
    natural consumer yet, and inventing one so the phase looks used would be worse
    than saying so (§35). The harness is a test-only task module in the test
    binary.

    - **A worker holding an old generation keeps it alive**: the task reads the
      published table once, blocks, the control plane publishes a replacement for
      the same `ActionId`, and only then does the task resolve the id — through the
      old generation, still seeing the old object while a fresh read of the
      published pointer sees the new one. The retired generation is not destroyed
      while the worker holds it, becomes reclaimable once the worker reaches its
      next quiescent state, and its destructor runs on the control thread, not on
      the packet worker.
    - **One grace period covers several tables** (§33): an action table and a
      next-hop table are exchanged and retired against the same token, neither is
      reclaimed while the reader is online, both are reclaimed after it reports
      quiescence, and both replacements are active.
    - **Publication storm** (§34): 10000 generations of the same table with a live
      reader publishing and reclaiming continuously; exactly the active generation
      remains, every retired generation is destroyed exactly once, the retirement
      queue returns to zero.

    The file is split by EAL dependence: the worker-holding test needs a real
    worker and lives in `object_table_rcu_test.cc`; the shared-grace-period and
    storm tests need nothing but the domain, so they live in
    `object_table_publication_test.cc` and run under ASan/UBSan. That split is
    forced by DPDK, not by taste: `rte_eal_init()` cannot succeed under ASan here
    ("IOVA exceeding limits of current DMA mask"), so anything that launches a
    worker is out of the sanitizer lane's reach, which is what §34's "non-EAL
    parts" means in practice.

    One bug found, again in the test: an assertion that expected one live action
    where the retired generation plus the active one are both alive.

60. **`38467dbb` plus `9049ba11`** — **K2.4/K2.5: the representation
    question, measured and decided — flat inline remains the generation
    ownership model.** `core/dataplane/object_table_bench.cc` contains the
    dense cross-product baseline: raw indexed storage, bare flat storage,
    `ObjectTable`, and benchmark-only indirect slots across payload sizes,
    table capacities, access distributions, batches, full builds and
    one-object replacements. Uniform and mixed access walk the table rather
    than sampling a fixed 4096 ids, and every lookup consumes the payload tag,
    so the benchmark measures cache footprint and the loaded object rather than
    an optimized-away pointer calculation.

    The original K2.4 numbers were recorded before K2.6 corrected the benchmark
    payload layout. They are retained in the earlier history for provenance,
    but are not treated as final numbers: `Payload<4>` was eight bytes because
    its tag followed a zero-length `std::array`, and the consumed field was at
    the end of the object. K2.6 reruns the dense rows with exact sizes and a
    front-loaded hot field.

    The indirect replacement row is intentionally not a production comparison.
    Its pooled object replacement destroys the old object immediately; a
    published pointer table could still reference that object. An RCU-correct
    indirect representation would defer object retirement or version ownership,
    so the replacement result is a lower bound for the unsafe/simple lifetime
    model. The flat generation remains the boring correct baseline.

61. **`f6624799`** — **K2.6 hardening** — the narrow follow-up requested
    before K3:

    - **`core/dataplane/strong_id.h`** now constrains `Rep` with
      `std::unsigned_integral` and provides `StrongIdHash<Id>` without adding
      implicit representation conversions. `object_table_test` proves the
      typed id works as an `unordered_set` key.
    - **`core/dataplane/object_table.h`** now treats unequal `LookupBatch`
      spans as a caller precondition (`promise`); it no longer silently
      truncates to the shorter span. The old shorter-result test was removed
      because it tested the rejected contract.
    - The benchmark payload has exact sizes (`sizeof(Payload<4>) == 4`,
      `sizeof(Payload<16>) == 16`) and places the consumed tag first.
    - The benchmark adds the requested sparse high-water matrix: 100/75/50/
      10/1% occupancy, compact-low/uniform-high-water/churn-style hole
      distributions, 64K and 1M high-water capacities, 16/64/256-byte
      payloads, and three benchmark-only representations:
      `ObjectTable`, flat raw storage plus a validity bitmap, and indirect
      pointer slots. Uniform sparse lookup walks every high-water id, so
      holes are part of the measured working set. The bitmap candidate reduces
      validity metadata to one bit per slot but still reserves the full flat
      object range; indirect storage reduces sparse memory but needs deferred
      object retirement under RCU. Neither alternative becomes a public
      representation in K2.6.

    The sparse matrix completed as 270 registered rows in the focused
    benchmark run. It is a workload characterization, not a claim that one
    layout wins every occupancy/payload regime: K3 must keep generation
    ownership, result semantics, and any storage policy independently
    selectable.

    Verification for this follow-up: `core/object_table_bench` builds with
    GCC; `core/dataplane_object_table_test` passes all 13 cases; and the
    sparse benchmark executes all 270 rows. The full Meson graph remains the
    required closeout check after the final K2.6 edit.

62. **`9420ba12`** — **K3.1 classifier substrate** — the reusable runtime and
    typed frontend contracts now exist under `core/classifier/`, without
    changing `ExactMatch`, `WildcardMatch`, or `ACL`:

    - **`classifier.h` / `runtime_schema.h`** define `bess::classifier`,
      `ClassifierError`/`std::expected` construction results, explicit packet
      versus metadata sources, checked versus caller-guaranteed bounds, result
      modes, backend vocabulary, `BackendInfo`, and `ResultSlot` as a strong
      type distinct from `ActionId`.
    - **`ExtractPlan`** compiles resolved arbitrary-width runtime fields into
      coalesced operations, exact-size `memcpy` kernels, explicit batch stride,
      and single-packet/single-metadata/generic batch kernels. **`ResultPlan`**
      independently compiles and coalesces value-to-metadata placement.
      Neither plan carries protobuf objects, metadata names, strings, or
      `Module` pointers into packet execution.
    - **`byte_key.h` / `typed_exact.h`** provide canonical `ByteKey<N>`,
      explicit `KeyTraits`, safe endian/bit-cast helpers, constrained backend
      concepts, and a metadata-free `ExactTable<Key, Result, Backend>`.
      Typed lookup remains ordinary template code with no mandatory virtual
      dispatch; empty and move-only backends are covered by static/runtime
      tests.
    - **`backend.h` / `generation.h`** provide generation-level runtime
      function-pointer type erasure (one batch dispatch), immutable ownership of
      extraction/backend/result state, and the `RuntimeClassifierGeneration`
      seam for K1 `RcuPtr` publication. The fake-generation test proves an old
      generation remains coherent until its grace period completes.
    - Meson registers eight classifier unit-test binaries and
      `core/classifier_bench`. The benchmark compares direct versus compiled
      extraction and placement independently, and direct versus typed-wrapper
      lookup. These are smoke/abstraction-cost measurements, not backend
      winner claims. K3.2 remains responsible for Cuckoo/rte_hash implementations
      and selection measurements.

63. **`e41f2044`** — **K3.2 exact-backend laboratory and contract pressure fixes** —
    the exact classifier backends, runtime result transport, and normalization
    contracts now exist and are measured across multiple representation and
    workload axes, leaving `ExactMatch` untouched until K3.3:

    - **Result transport and hit masks (`backend.h`)**: `RuntimeExactBackend<Result>`
      is parameterized on the semantic result type (`gate_idx_t`, `ResultSlot`,
      or `ActionId`) rather than hard-wiring `ResultSlot`. Batch lookup
      returns a 64-bit hit mask (`uint64_t`) where bit $i$ is set iff `results[i]`
      is valid, avoiding per-packet optional allocations and sentinel values.
    - **Orthogonal concepts and native batch dispatch (`typed_exact.h`)**:
      replaced monolithic `ExactBackend` with `ScalarExactBackend<B, Key>`,
      `BatchExactBackend<B, Key>`, and `MeasurableBackend<B>`.
      `ExactTable::lookup_batch` dispatches natively via `if constexpr`
      when `BatchExactBackend` is satisfied, and gracefully falls back to a
      scalar loop setting one hit bit per valid result otherwise.
    - **Packed value store (`packed_value_store.h`)**: contiguous, generation-owned
      store indexed by 1-based `ResultSlot` (slot 0 reserved for invalid/miss).
      Allows arbitrary runtime byte payloads to be resolved from internal position
      tokens without leaking semantic IDs.
    - **Per-field normalization mask (`runtime_schema.h`, `extract_plan.h`)**:
      `RuntimeKeyField` carries a byte-width `Normalization` mask (empty = plain exact
      all-ones). `ExtractOp` applies the mask in-place after copying, preserving
      odd-size generic key boundaries while supporting field masking without
      regressing to 8-byte integers.
    - **CuckooMap exact adapter (`cuckoo_exact.h`)**: typed `CuckooExactBackend<Key, Result>`
      wrapping `bess::utils::CuckooMap`, satisfying `ScalarExactBackend` and
      `MeasurableBackend`. Internal storage classes (`8`, `16`, `32`, `64`, `128`,
      `256` bytes) under `detail::` adapt CuckooMap to runtime keys while hashing
      and comparing only logical key bytes.
    - **DPDK hash backend (`rte_hash_exact.h`)**: `RteHashPositionBackend` and
      `RteHashDataBackend<Result>` provide position-mode and direct-data lookups.
      `lookup_batch` utilizes DPDK's native `rte_hash_lookup_bulk` and
      `rte_hash_lookup_bulk_data` with hit masks. DPDK concurrency features
      (`RW_CONCURRENCY`, `RW_CONCURRENCY_LF`, internal QSBR) are kept off;
      whole-generation RCU handles updates.
    - **Small and Direct baselines (`small_exact.h`, `direct_exact.h`)**:
      `SmallExactBackend` provides a linear-scan baseline for $\le 64$ rules;
      `SortedFlatBackend` provides binary search over packed arrays;
      `DirectExactBackend` provides bounded direct array indexing for 1-byte
      and 2-byte key domains.
    - **Measurements (`classifier_bench.cc`)**: added smoke-baseline coverage for
      DirectExact (1.08 ns / 1.51 Glookups/s), SmallExact (~4.1 ns/lookup),
      CuckooExact (~5.8 ns/lookup), and rte_hash position/data bulk (~10 ns/lookup)
      across batches of 1, 8, 16, and 32. These are **not a backend-selection
      experiment**: fixed 8-byte keys, all-hit traffic, fixed 32-rule Small and
      64-rule Cuckoo/rte_hash cases, no rule-count sweep, miss mix, key-width
      sweep, runtime-erased Cuckoo, SortedFlat measurement, build/rebuild cost,
      or memory comparison. Cuckoo uses `ByteKeyHash`/FNV while rte_hash uses
      its default hash, so the numbers measure backend + hash choice, not just
      the table implementation. Do not derive `Auto` thresholds from them.

 64. **K3.3 `ExactMatch` cutover to the runtime classifier** — the module no
     longer owns `ExactMatchTable`/`ExactMatchKey`/`MakeKeys()`; each immutable
     generation owns a compiled `ExtractPlan` (kCheck), a forced-Cuckoo
     `RuntimeExactBackend<gate_idx_t>` over densely packed keys, the default
     gate, and the control-plane rule vector, published through the existing
     `RcuPtr`:
     - **Matching semantics preserved**: rule bytes pack verbatim (legacy
       `gather_key` applied no mask) while packet/metadata bytes are masked on
       extraction with the legacy BE/LE converted mask bytes, so rules with
       nonzero masked-off bits stay unmatchable exactly as before. Module
       limits (8 fields, 1-8 bytes, packet offset 0-1024) are unchanged;
       protobuf API, commands, gates, duplicate-overwrite, delete-not-found,
       clear-keeps-default, runtime-config replacement, and introspection
       output are unchanged. `GetInitialArg` emits the same converted mask
       bytes. `utils/exact_match_table.h` stays for `hash_lb` (key
       construction only).
     - **Metadata offsets at the right lifecycle point**: attribute IDs are
       still registered once at `Init()`; physical offsets are baked into the
       plan at every build and refreshed at `PreResume` (which runs after
       `SetupMetadata` recomputes offsets on the global-resume path and for
       every module attached to paused workers on the `WorkerPauser` path).
       `ControlPlane::ResumeWorker()` runs no hooks and recomputes no
       offsets, so it cannot stale the plan (audited, not changed). Refresh
       failure cannot leave a stale plan: the dispatcher ignores ordinary
       `OnEvent` errors, so failure publishes a fail-closed generation that
       routes everything to the default gate and logs the cause.
     - **No over-reads**: the packet span is the first segment only
       (`head_data`/`data_len`); metadata is the 128-byte region. Short
       packets fail extraction per packet under kCheck and take the default
       gate. Batch key scratch is zeroed over the used region only, so every
       hashed byte is initialized and `valid & hits` selects the gate.
       `ProcessBatch()` does one RCU read, one extraction dispatch, one
       backend dispatch, and no allocation, name resolution, or config
       parsing (verified by inspection).
     - **Proof**: `modules/exact_match_migration_test` differentials the
       legacy table against the new path over thousands of random
       packet/metadata inputs across 5 field/mask/rule configurations plus
       planted hits (including unmatchable masked-off-bit rules), short
       packets, and multisegment tails; `extract_plan_test` pins gap-byte
       behavior; `exact_match.py` gains a masked-off-bits integration test.
       `modules/exact_match_bench` measures complete old
       (`MakeKeys`+`CuckooMap`) vs new (`ExtractPlan`+runtime Cuckoo) paths:
       at 2 fields/batch 8 the new path costs ~2.5x per packet (~14ns vs
       ~6ns; new also pays bounds checks while legacy loads are unchecked),
       scaling similarly at 1/8/16/32 and 1/2/4/8 fields across hit/miss/mixed
       traffic. Rebuild costs 117us/1K, 968us/10K, 9.1ms/100K rules.
       Follow-ups: compact-scatter for invalid keys, CRC-family hashing for
       the runtime Cuckoo backend, and richer miss/key-width sweeps before any
       `Auto` policy work.
     - **Deliberate deviations from legacy** (all previously UB or crash):
       value_bin masks longer than 8 bytes are rejected instead of
       overflowing the stack mask word; zero-field modules fail `Init`
       instead of OOB-crashing on the first batch; commands fail fast when a
       metadata attribute has no valid offset instead of serving crashes.

65. **`6e074b86` — K3.3.1 runtime exact fast-path recovery (2026-09-22)** —
     review follow-up to K3.3, intentionally before K3.4:
     - `RuntimeCuckooKey<StorageBytes>` now stores only fixed-width key bytes;
       logical length is stateful hash/equality configuration, entries are
       naturally aligned without per-entry size metadata, and duplicate
       generic rule keys are rejected while `BackendInfo::rule_count` reports
       the actual map count.
     - Runtime Cuckoo hashing uses DPDK CRC32C instead of the retired FNV-1a
       byte loop. `exact_match_bench` now measures FNV, runtime CRC, legacy
       CRC, and the key-materialization cost over identical 8-byte values.
     - `ExtractPlan` precomputes required packet/metadata extents, executes
       exact-width masked copies for 1/2/4/8-byte fields, returns a per-packet
       validity mask, and exposes dense key coverage. `ExactMatch` skips dense
       scratch zeroing on the all-valid path and zeroes only invalid rows
       before the backend lookup.
     - `modules/exact_match_bench` splits extraction, prebuilt lookup,
       end-to-end, hashing, zeroing, and rebuild measurements. Its matrix now
       covers default-mask contiguous, masked, non-contiguous packet, and
       packet-plus-metadata schemas. The mixed-source legacy comparison uses a
       safe semantic mirror because `MakeKeys(const void **)` has no metadata
       input.
     - Focused GCC and Clang tests, the ExactMatch differential suite, and the
       complete K3.3.1 benchmark matrix pass in the current tree. GCC, Clang,
       and ASan+UBSan full builds complete. ASan+UBSan focused coverage passes
       ExtractPlan, Cuckoo, and migration tests; the Rte hash classifier test
       cannot initialize DPDK EAL under sanitizer because its memory allocation
       fails in this environment. The prior full GCC suite run recorded 66
       passes; after temporary 1440-minute passwordless sudo was enabled, the
       Python and module-integration targets each pass individually, covering
       all 68 registered targets.

66. **`0e1d00fd` — K3.3.2 borrowed/prehashed runtime Cuckoo lookup recovery
    (2026-09-22)** —
    - `CuckooMap` now exposes heterogeneous `FindAs`, raw-hash
      `FindPrehashedAs`, and diagnostic `FindPrehashedAsWithStats` APIs. The
      probe type is distinct from the stored fixed-width key, so the runtime
      batch loop can compare directly against packed key bytes without
      constructing a `RuntimeCuckooKey` per packet.
    - `cuckoo_exact.h` uses a short-lived borrowed `RuntimeCuckooProbe`,
      computes each raw hash once, and binds exact-width 1/2/4/8/16-byte
      probe hash/equality kernels at backend construction. The 1/2/4/8-byte
      kernels use DPDK's scalar CRC entry points; other widths retain the
      generic byte-range path.
    - The lookup ladder is now explicit in `modules_exact_match_bench`:
      legacy lookup, direct prebuilt runtime keys, materialized runtime keys,
      borrowed lookup, prehashed borrowed lookup, fixed batch lookup, and the
      type-erased production path. At variant 0 / batch 8 / alternating
      hit-miss traffic, one final five-repetition run gave mean times of 33.3,
      51.7, 41.4, 39.4, 22.9, 28.5, and 29.0 ns/batch respectively (CPU
      scaling was enabled; absolute values are noisy).
    - The same run measured 40.6 ns/batch for legacy extraction plus lookup
      and 41.8 ns/batch for ExtractPlan plus the production runtime backend.
      The complete schema/batch/mix matrix exits
      successfully. Probe instrumentation observed 100% primary hits on
      all-hit traffic, 100% misses on all-miss traffic, and
      46.875% primary / 3.125% secondary / 50% miss at mixed batch 32.
    - Fixed probe hashes for widths 1/2/4/8/16 are tested against
      `rte_hash_crc`; the benchmark fixture also checks stored-key CRC and
      the legacy 8-byte CRC helper on identical values. Focused Cuckoo,
      runtime-backend, and migration tests pass, and the full GCC Meson build
      passes.
    - No batch pipelining or separate `rte_hash` comparison was justified:
      the production type-erased lookup is within the legacy lookup rung and
      the end-to-end result is within measurement drift. K3.4 remains
      untouched.

67. **K3.4 typed exact-classifier author surface** — the second first-class
    consumer model, proven without touching any module:
    - **Typed keys need no registration.** `CuckooExactBackend` and
      `SmallExactBackend` no longer require `ClassifierKey`. They accept an
      author's own `Key`/`Hash`/`Equal`, so a natural `struct FlowKey` with
      `operator==` and a hand-written hash works with no `KeyTraits`
      specialization and no `ByteKey`. `DefaultTypedEqualT<Key>` uses a
      registered `KeyTraits<Key>::equal_type` when present and otherwise falls
      back to the author's `operator==`; hashing has no fallback, because
      object representation is never hashed implicitly. The
      `ClassifierKey`/`CanonicalByteKey`/`TypedClassifierKey` concepts stay for
      the generic paths that do want representation-level hashing.
    - **`ExactTable` is decoupled from the key concept** and now requires only
      `std::is_object_v<Key>` plus `ScalarExactBackend<Backend, Key>`. It owns
      the backend with `[[no_unique_address]]`, has no virtuals, and adds no
      storage (`static_assert(sizeof(ExactTable) == sizeof(Backend))`).
    - **`BatchExactBackend` names the result type explicitly**
      (`BatchExactBackend<Backend, Key, Result>`). This replaced a
      `detail::backend_result_type_t` trait that defaulted to `void`; a backend
      with a native `lookup_batch` but no `result_type` alias previously
      hard-errored while forming `std::span<void>` inside the concept. Scalar
      lookup stays mandatory, native batch stays an orthogonal capability, and
      `ExactTable` selects it with `if constexpr`.
    - **Typed results are unrestricted.** `gate_idx_t`, `ActionId`, 2/4/8/16/32
      byte structs, `ResultSlot`, and pointer-returning backends all work
      directly; a 32-byte decision needs no `ResultSlot` and no indirection.
      `Small`/`Direct`/`Cuckoo` are asserted to agree on hits and results for
      identical rules and keys, and a backend whose native batch path is
      reachable is asserted to have that path reach the caller unchanged.
    - **Assembly equivalence is exact, not approximate.** Two translation
      units, one exercising the author-written `backend.lookup()` loop and one
      calling `ExactTable::lookup_batch`, compiled with the production flags:
      the Cuckoo configuration used by the benchmark is byte-identical (122
      instructions, zero `call`s) and Small is identical modulo label
      numbering (34 instructions, zero `call`s). Neither unit contains
      `operator new`/`malloc`, and neither references `ExtractPlan`,
      `RuntimeExactBackend`, `RuntimeClassifierSchema`, `ConstBytes`, or
      protobuf — the typed path pulls in no runtime-generic machinery.
    - **`classifier/typed_exact_bench.cc`** measures three rungs over one
      logical workload: the author-written loop, the same backend behind
      `ExactTable`, and the runtime-generic equivalent. Both sides hash with
      DPDK CRC32C so a rung difference is framework cost rather than a hash
      artifact. Workloads are generic (4/8/16/32-byte byte keys, a `uint16_t`
      domain for `Direct`/`Small`, a 13-byte natural flow struct parsed from
      packet bytes, 2/4/8/16/32-byte results, 4/16/64/1K/10K/100K rules, batch
      1/8/16/32, hit/miss/alternating/hot-four distributions); 2112
      registrations complete with zero errors. One packet-parser benchmark
      compares `Packet → authored parser → typed Key → typed backend` against
      `Packet → ExtractPlan → packed bytes → runtime backend`, so neither side
      imitates the other's representation.
    - **Representative means** (5 repetitions, batch 8, alternating hit/miss,
      CPU scaling enabled — absolute values are noisy): Cuckoo K8/R4 at 64
      rules 33.8 / 39.6 / 24.8 ns, Cuckoo K32/R32 at 10K rules 67.6 / 71.8 /
      76.4 ns, Small K4/R2 at 64 rules 99.5 / 108 / 31.3 ns, scalar `Direct`
      R4 at 64 rules 6.29 / 5.39 / 29.6 ns, and the packet-parser flow
      workload 38.8 / 46.8 / 110 ns for Direct / Table / Runtime. The rungs
      differ by backend, hash-free framework cost, and representation; the
      Cuckoo K8 gap is code layout, since that exact configuration is
      byte-identical in assembly. **No universal backend winner is declared.**
    - **Deliberate non-changes**: no `Auto` policy, no batch-prefetch
      machinery, no migration of another module, and no runtime-generic
      machinery in the typed path. `FindPrehashedAsWithStats` stays diagnostic
      with a caller-owned `LookupStats&`; probe counters are not production
      `CuckooMap` state.
    - **Verification**: GCC and Clang full builds; `classifier_typed_exact_test`,
      `classifier_cuckoo_exact_test`, `classifier_small_exact_test`,
      `classifier_direct_exact_test`, `classifier_rte_hash_exact_test`, and
      `modules_exact_match_migration_test` pass under GCC, Clang, and
      ASan+UBSan; the full 2112-registration typed benchmark matrix exits 0; the
      whole registered suite passes (54 non-benchmark targets in one run, 15
      benchmark smoke targets in another).

68. **K3.5 generic masked/tuple-space substrate** — the mechanism behind
    `WildcardMatch`, extracted as a library with no module changes:
    - **Contract** (`classifier/masked_exact.h`): `RuntimeMaskedRule<Result,
      Priority>` is `{value, mask, priority, result}`; `RankedResult<Result,
      Priority>` is the per-tuple candidate `{priority, ordinal, result}`;
      `RuntimeMaskedBackend<Result, Priority>` owns one tuple per distinct mask,
      each holding a `RuntimeExactBackend<RankedResult<…>>` keyed by the masked
      value. Lookup is tuple-major, batch-minor: mask the batch once per tuple,
      exact-look it up, merge by rank. No second hash table — the packed keys,
      borrowed probes, hit masks, and immutable generations are the K3.3.2
      machinery reused as-is.
    - **Semantics fixed in the substrate, not inherited from the module**:
      `value & ~mask == 0` is required and a violation is rejected at build time
      rather than normalized; tuple count is unbounded (the module's
      `MAX_TUPLES = 8` stays a wire-compatibility concern); priority is
      `int64_t` by default with no narrowing; equal priorities resolve by
      `(priority, ordinal)` with the later rule winning, so the outcome does not
      depend on tuple iteration order — proven by a test that swaps the rule
      order and asserts the winner swaps with it. Duplicate `(mask, value)`
      entries collapse deterministically to the better rank instead of
      depending on insertion order. Key width is capped at 64 bytes at build
      time, which bounds the packet path's stack scratch.
    - **`MaskedBackendInfo`** (new, in `classifier.h`) reports tuple-space
      metrics through `WildcardBackendKind::kTupleSpace` rather than being
      forced through the exact-matching `BackendInfo`.
    - **`classifier_masked_bench.cc`** compares three rungs — naive linear rule
      scan, legacy-style tuple-space (per-tuple `CuckooMap` over 8-byte-word
      keys with the module's CRC32C-chained hash, reimplemented so no module
      code is involved), and the substrate — plus two isolations, mask-only and
      a single tuple's exact lookup. Masks are arbitrary bit patterns, never
      prefixes; each configuration reports its measured average tuple-match
      count so the distribution labels are checked against the data. The sweep
      varies key width 4/8/16/32/64, tuple count 1/2/4/8/16/32, rules per tuple
      4/16/64, mask density 50/75/100, identical-vs-diverse masks, batch
      1/8/16/32, and one-tuple/multi-tuple/all-miss traffic; 162 registrations
      exit 0.
    - **Representative means** (5 repetitions, batch 8, 8-byte keys, 16
      rules/tuple, density 75, diverse masks, one-tuple traffic; CPU scaling
      enabled): tuple count 1/2/4/8/16/32 gives substrate 66.6/101/167/349/621/
      1187 ns against legacy 63.2/127/247/496/818/1364 ns and naive
      174/271/485/900/1723/3432 ns. The substrate and the legacy mechanism are
      equal within noise at one tuple (where the substrate still runs its merge)
      and separate from two tuples upward. At four tuples the isolation
      measures mask-only ≈ 31 ns and one tuple's exact lookup ≈ 22 ns, so
      31 + 4×22 ≈ 119 ns of the measured 167 ns is masking plus exact lookup and
      the remainder is the merge — the decomposition the isolation exists to
      provide.
    - **Deliberate non-changes**: `WildcardMatch` is untouched. Its defects
      (`ProcessBatch()`'s unchecked fixed 8-byte loads, the
      `total_key_size_ == 0` underflow, `DelEntry()`'s inverted
      `CuckooMap::Remove()` handling, `Clear()` leaving tuple objects behind,
      partially-applied `SetRuntimeConfig()`, `int64` priority narrowed to
      `int`, and unvalidated value/mask lengths) are K3.6 work with regression
      tests written first; none of them is encoded in the substrate.
    - **Verification**: `classifier_masked_exact_test` (15 tests) passes under
      GCC, Clang, and ASan+UBSan. ASan caught a real defect while writing it —
      rule spans pointing into temporary byte vectors — which is why the tests
      now build rules through an owning `RuleSet` instead of a helper that
      accepts temporaries. GCC and Clang full builds pass; the full 73-target
      Meson suite passes in one run.

69. **K3.6 `WildcardMatch` cutover to the masked substrate** — the module no
    longer owns `wm_hkey_t`, `wm_hash`, `wm_eq`, per-tuple `CuckooMap`s, or a
    mutable rule set; it converges on the K3.3 `ExactMatch` structure:
    - **Generation ownership**: `Generation { rules, default_gate, extract,
      backend, key_size, extraction_valid, baked_source_offsets }` published
      through `bess::rcu::RcuPtr` on the runtime `RcuDomain`. One acquire load
      per batch, no in-place mutation a worker can observe, retired generations
      destroyed on the control thread. `add`, `delete`, `clear`, and
      `set_runtime_config` are now `THREAD_SAFE` — they only build and publish
      immutable generations.
    - **Extraction**: dense `field0 || field1 || ...` key from a compiled
      `ExtractPlan` under `BoundsPolicy::kCheck` and **no normalization masks**
      (wildcard masks belong to rules, not to extraction). The legacy
      `align_ceil(size_acc, 8)` padding is gone; it never affected matching
      because the legacy mask zeroed those bytes, and the differential tests
      confirm identical gates. Fields reaching past the packet or into a later
      segment fail extraction and take the default gate instead of being
      over-read.
    - **Matching**: `RuntimeMaskedBackend<gate_idx_t, int64_t>`, one tuple per
      distinct mask, highest `(priority, ordinal)` wins. No second hash table
      and no module-owned tuple machinery.
    - **Rule canonicalization**: identity is `(mask, value)`. `UpsertRule`
      erases the previous occurrence and appends the new one, so a later
      command overwrites an earlier one **regardless of priority** — what
      inserting the same key into the live tuple table did — and the substrate's
      ordinal then represents command order. Both `add` and `set_runtime_config`
      use it. This is pinned by a module test (priority 100 then priority 1 on
      the same `(mask, value)` leaves priority 1) and by the pre-existing Python
      `test_wildcardmatch`.
    - **Limits**: `kMaxFields = 8` and `kMaxFieldSize = 8` are module
      constants; the tuple ceiling is `WildcardMatchArg.max_tuples` (1-1024,
      default 8 as in master; ENOSPC beyond it), checked only by the writer.
      Zero fields and more than eight fields fail `Init()`
      (the legacy code had no `MAX_FIELDS` check at all). The tuple ceiling is
      enforced on the *active distinct masks of the candidate generation*, after
      canonicalization, so a rejected candidate leaves the published one
      serving and `clear()` genuinely restores capacity.
    - **Metadata lifecycle**: attribute IDs registered once at `Init()`; physical
      offsets baked per generation and compared at `PreResume`; a moved offset
      rebuilds, and a rebuild failure publishes a fail-closed generation that
      routes everything to the default gate rather than serving a plan with
      stale offsets.
    - **Legacy defects fixed by the new model** (not emulated): unchecked fixed
      8-byte packet/metadata loads; the `(total_key_size_ - 1) / 8` underflow at
      zero fields; missing `MAX_FIELDS` enforcement; `DelEntry()`'s inverted
      `CuckooMap::Remove()` handling (a successful removal returned early, so
      empty tuples were never erased, and a missing key in an existing tuple
      reported success); `Clear()` leaving tuple objects behind; partially
      applied `SetRuntimeConfig()`; `int64` priority narrowed to `int`; and
      unvalidated binary value/mask lengths.
    - **Binary length compatibility**: `value_bin`/`mask_bin` shorter than the
      field are accepted and zero-padded (the legacy stack-local decode started
      zeroed); longer input is rejected instead of copied past the field word.
      `value_int` keeps its legacy big-endian field encoding.
    - **Proof**: `modules_wildcard_match_test` (12 tests) covers the module
      limits, duplicate overwrite, the tuple ceiling and clear-restores-capacity,
      wide-gate rejection before narrowing, delete existing/missing, binary
      length rules, non-canonical rejection, full `int64` priority round trip,
      atomic failed `set_runtime_config`, `get_runtime_config` byte-identical
      round trip, `get_initial_arg`, and integer-encoded rules.
      `bessctl/module_tests/wildcard_match.py` has 9 packet-level tests:
      non-prefix masks, mixed 1/3/7-byte fields, multi-mask priority plus
      equal-priority tie order (asserted both ways), delete/clear with capacity
      reuse, and a short packet taking the default gate. The pre-existing tests
      (priority override, metadata matching, `get_initial_arg`/`set_runtime_config`
      parity) still pass unchanged.
    - **Integration tax** (`modules_wildcard_match_bench.cc`, 5 repetitions,
      mean ns/batch, packet-only, single-hit traffic): after the scratch-buffer
      fix the migrated path is slower at one field/small batch — 55.6 vs 48.6
      at 1 tuple/batch 8, 174 vs 199 at 1 tuple/batch 32 — and faster from two
      tuples upward: 4 tuples/batch 32 539 vs 655, 8 tuples/batch 32 986 vs
      1480. The one-tuple deficit is the price of `kCheck` extraction and the
      merge; the >=2-tuple win is the substrate's masking/merge against
      per-tuple `CuckooMap` lookups.
    - **K3.7 attribution**: the benchmark's existing `metadata` selector now
      controls four explicit layouts: `0` is one 4-byte packet field, `1` is
      packet 4 + metadata 2, `2` is packet 4 + packet 2 (same six-byte width,
      source control), and `3` is one six-byte packet field (width control).
      The old priority oracle and the layout-2 source bug are fixed. Dedicated
      `BM_Wm_Extract` and `BM_Wm_Backend` rungs isolate extraction and masked
      lookup; the complete binary lists 245 registrations.
    - **Measured decision**: same-width packet+metadata and packet+packet
      extraction/backend stages remain within run noise; the one six-byte
      control prevents attributing a width effect to metadata. No
      metadata-specific backend branch was justified. The only accepted
      extraction specialization is `ExtractPlan::kTwoOp` for exactly two
      coalesced operations, with the generic checked semantics retained for
      bounds failure. `ExtractPlanTest.TwoOpKernelCopiesMixedFields` pins the
      selection and copied bytes; the stage matrix and end-to-end module rung
      both exit successfully under the performance-governor benchmark wrapper.
    - **Rebuild cost**: plan compile + masked-backend build is 0.7 us (1 tuple,
      8 rules), 3.05 us (4 tuples, 8 rules), 6.8 us (8 tuples, 8 rules), 112 us
      (8 tuples, 64 rules), and 500 us (8 tuples, 256 rules).
    - **Two real defects found while doing this**: `detail::MaskBatchVariable`
      was a non-inline function defined in a header, which only linked because a
      single TU had included it — `wildcard_match.cc` made it a multiple
      definition. And `RuntimeMaskedBackend::lookup_batch` carried rank and
      result objects in inline arrays on every call. The cleanup now stores
      `{ priority, ordinal, result }` once per generation-owned candidate and
      makes each exact tuple table return a `MaskedCandidateId`. Packet scratch
      is two fixed-width candidate-ID arrays, so it no longer default-constructs
      or copies `Result` objects and its size is independent of `sizeof(Result)`.
      Candidate IDs are checked for `uint32_t` exhaustion at build time.
    - **K3.7.1 benchmark**: `BM_Masked_Substrate/8/4/16/75/1/32/0` measured
      402 ns mean / 400 ns median before the candidate-ID cleanup (5
      repetitions) and 467 ns mean / 467 ns median after it (10 repetitions).
      The benchmark wrapper reported 493 MHz and low load for the first run but
      5200 MHz and load 6.77 for the second, so this pair is a recorded smoke
      comparison, not a performance verdict; the fixed-width scratch contract
      is the accepted result.
    - **Wide-gate regressions**: both `WildcardMatch` and `ExactMatch` reject
      `set_runtime_config` with protobuf gate `65536` before narrowing it to
      `gate_idx_t`; `WildcardMatch` also retains the direct `add` and
      `set_default_gate` checks.
    - **Verification**: GCC and Clang full builds with `ninja -j8`; the full
      Meson suite passes 73/73, including the 9-test WildcardMatch integration
      suite and 17 benchmark smoke targets. Direct GCC and Clang checks pass:
      `classifier_extract_plan_test` (14), `classifier_masked_exact_test` (14),
      `classifier_typed_exact_test` (8), `modules_wildcard_match_test` (12),
      and `modules_exact_match_migration_test` (8). The live `bessctl` run
      passes all 9 packet tests against the GCC daemon; the WildcardMatch
      benchmark lists 245 registrations and exits successfully. ASan+UBSan
      extract-plan (14), masked-backend (14), and the seven legacy migration
      paths pass; the migration path retains an existing misaligned-store UBSan
      diagnostic. The new ExactMatch gate regression and the WildcardMatch
      module test cannot run under this ASan build because generated protobuf
      `CommandResponse`/`Any` handling hits the known null-descriptor SEGV;
      this leaves the module-facing sanitizer coverage unavailable while the
      classifier substrate remains covered.

70. **`71f0f9aa`** — **K4.1 read-only packet cursor substrate.** Added
    `bess::packet::PacketCursor` in `core/packet_cursor.h` with logical
    `pkt_len` bounds, cached-segment traversal, transactional `Skip`/`ReadBytes`,
    contiguous borrowing, typed trivially-copyable reads, and copy-based
    mark/restore. The cursor has no mutation or linearization primitives.
    Adversarial coverage exercises widths `1/2/3/4/7/8/16/32`, every
    two-segment split, three-segment traversal, empty and malformed chains,
    direct/external/cloned storage, null packets, and failed-operation
    transactionality. The packet benchmark adds direct/cursor contiguous and
    chained matrices across the requested widths, offsets, batches, and chain
    shapes, with bytes-copied and segment-transition counters.
    Verification: GCC and Clang full builds and full Meson suites pass 73/73;
    the six cursor tests pass under both compilers. The ASan+UBSan build
    succeeds; cursor runtime is blocked by DPDK EAL's IOVA/DMA-mask allocation
    failure, while the ASan extract-plan and masked-backend tests pass.
    The GCC benchmark wrapper completes three repetitions and reports the
    requested counters; measurements are recorded in the K4.1 section above,
    not treated as a performance verdict.

71. **`433a042f`** — **K4.1.1 cursor hardening and benchmark attribution.**
    `PacketRef` now preserves native `rte_mbuf` length widths, the cursor's
    contiguous typed-read path uses a private non-failing advance, and the
    failed-read destination-write contract is explicit. The regression suite
    pins a high-bit logical length on a tiny malformed chain. New benchmark
    isolations separate construction, pre-positioned copy plus typed read, and
    packet cursor and benchmark targets build under GCC and Clang with
    `ninja -j8`; the six cursor tests pass under both. The ASan+UBSan targets
    compile, while cursor runtime remains blocked by the known DPDK EAL
    IOVA/DMA-mask allocation failure.

72. **`3a6417f1`** — **K4.2 checked in-place mutation and payload ownership.**
    Added `core/packet_mutation.h` with allocation-free, topology-preserving
    `PrependInPlace`, `AppendInPlace`, `RemovePrefixInPlace`, and
    `TrimSuffixInPlace` wrappers returning `std::expected`. The six explicit
    errors distinguish null packets, `uint16_t`/`pkt_len` length rejection,
    headroom, tailroom, cross-segment requests, and shared backing storage.
    `PayloadWriteabilityOf` derives payload exclusivity from direct mbuf,
    indirect backing, or external shinfo reference counts; header-only
    removal and trimming remain valid on shared payloads.
    The registered mutation target has eight tests covering direct,
    indirect/clone, external, zero/max length, segment-boundary, failure
    snapshot, returned-span, and null-packet behavior. Raw `PacketRef`
    prepend/adj/append/trim methods remain documented native DPDK escape
    hatches; checked wrappers are the generic module-facing boundary.
    The packet benchmark compares raw and checked prepend/append/adj/trim
    across linear and two-segment edge shapes, widths, and batches, and
    isolates the writeability helper across direct, indirect, and external
    storage.
    Verification: GCC and Clang full Meson suites pass 74/74; the filtered GCC
    benchmark smoke completes all K4.2 registrations. These measurements are
    environment-specific smoke data, not a performance verdict.

73. **`0bdc77e6`** — **K4.2.1 descriptor ownership and external lifecycle.**
    The checked mutation contract now explicitly requires caller-exclusive
    ownership of the mbuf descriptor chain; `PayloadWriteabilityOf` only
    answers whether backing bytes are exclusive and does not prove descriptor
    alias absence. External-buffer coverage pins the `shinfo` lifecycle:
    clone refcnt `2` rejects writable append, freeing the clone returns refcnt
    `1`, and the original packet can append and write again. GCC and Clang
    mutation targets both pass all eight tests.

74. **`0844129a`** — **K4.3a transactional packet writability and full-packet
    COW.** Added `EnsureWritable(PacketHandle&) noexcept`, returning
    `std::expected<void, ReshapeError>` with the fixed null, length,
    allocation, contiguous-capacity, and malformed-chain error set.
    `ChainPayloadWritable` validates the complete descriptor topology and
    checks every non-empty segment's direct, indirect, or external payload
    ownership. Unique payload storage returns the original handle unchanged;
    shared storage uses `PacketCopy` from the source pool, copies the complete
    logical packet-head `BessPacketPrivate` region, then atomically replaces
    the caller's handle. Allocation failure leaves the original chain intact.
    Regression coverage includes direct, indirect, external, lifecycle,
    payload-isolation, metadata/private-state, malformed-chain, and
    allocation-failure paths. The new COW benchmark reports bytes copied,
    segments, head replacement, and allocation attribution for unique direct,
    unique multisegment, and shared deep-copy paths. GCC and Clang full Meson
    suites pass 75/75.

75. **`3061c9d0`** — **K4.3b transactional topology reshape and contiguous
    mutable ranges.** Added `EnsureLinear(PacketHandle&) noexcept` with exact
    already-linear no-op semantics, native DPDK linearization when the head
    backing and tailroom are safe, and a transactional one-mbuf replacement
    fallback with source-pool capacity preflight. Added
    `EnsureContiguous(PacketHandle&, size_t, size_t)` with zero-length
    no-COW semantics, same-segment writable borrowing, and whole-packet
    writable-plus-linear slow paths. The replacement copies logical payload,
    DPDK head metadata, and `BessPacketPrivate` while clearing representation
    flags. GCC and Clang focused reshape targets pass 22 tests; the full Meson
    suites pass 75/75. The benchmark reports allocation, copied-byte,
    freed-segment, and head-replacement attribution for all K4.3b paths.
76. **`8240aab3`** — **K4.3b.1 transactional contiguous slow path.**
    `EnsureContiguous` now calls `EnsureWritable` only for a single-segment
    source and goes directly through `EnsureLinear` for multisegment packets,
    preserving the original shared chain on capacity/allocation errors. Added
    regressions for both atomic error paths, native linearization with a
    writable head/shared tail, and shared linear COW. Added
    `BM_EnsureContiguousCrossesTwoSegmentsSharedTail` with allocation, copied-
    byte, freed-segment, and head-replacement attribution. The shared-segment
    jumbo limitation and follow-on milestone order are recorded in the section
    above.
    GCC and Clang focused reshape targets pass 24 tests each; the full Meson
    suites pass 75/75 under both compilers. Meson compiles used `-j8`; test
    runs used `--no-rebuild --num-processes 8`. The DPDK-linked shared-tail
    smoke, run through `omarchy-benchmark`, reported `150 ns`,
    `allocations=0`, `bytes_copied=64`, `segments_freed=1`, and
    `head_replacements=0`. CPU2 diagnostics observed 126 `iwlwifi:queue_2`
    IRQs and 126 `NET_RX` softirqs, plus timer/scheduler/RCU activity; this is
    smoke data only, not a performance result.
77. **`e9fb5ab3`** — **K4.3c allocation-free topology-changing edge removal.**
    Added validated `RemovePrefix` and `TrimSuffix` with preflighted errors,
    exact zero-byte no-op semantics, no payload allocation/copy, logical-head
    metadata promotion, preserved survivor storage/representation, and
    zero-length original-head retention on full removal. GCC and Clang focused
    reshape targets pass. Each ordinary full 75-target Meson invocation ran
    73/75 targets; `python_unittest_discover` and `module_integration` failed
    at root-dependent daemon startup. A foreground `bessd -skip_root_check -m 0`
    supports a separate module-integration gRPC reset/run path. Six benchmark

    attribution counters; CPU2 diagnostics observed IRQ/softirq traffic, so no
    timing result is treated as a performance verdict. GCC and Clang builds
    used `-j4`, respecting the existing hard cap.
    Fresh independent review of `e9fb5ab3` found no actionable findings.

78. **K5** — **generic software metering on `rte_meter`.** Added
    `core/meter/meter.{h,cc}` (`MeterColor`, `MeterAlgorithm`, typed
    `MeterProfileSpec` variant, `MeterError`, `MeterProfile`, one-cache-line
    `MeterState` bound to its profile, `MeterSharing`, `MeterId`) and
    `core/meter/meter_set.{h,cc}` (`MeterSet` generation + long-lived
    `MeterSetBuilder` with profile interning and per-socket state slabs).
    `rte_meter` owns all algorithm mechanics; BESS adds validation reasons,
    EAL-on-demand for the TSC frequency, a monotonic clock clamp, explicit
    exclusive/shared (spinlock) concurrency, generation-shared state with
    RCU-deferred slot reuse, and prefetching batch checks. 31 new tests,
    including a 9-mode randomized differential against raw `rte_meter`
    (20,000 packets each) and mutation-verified clamp and lock tests.
    Benchmarks via `omarchy-benchmark --isolate`: exclusive check 5.42 ns vs
    4.71 ns raw; 32-packet batches within 3-15% of raw up to 1 MiB of state,
    1.6-1.9x the prefetching raw floor beyond L3; exclusive meters scale
    113 -> 451 M/s on 1 -> 4 CPUs while one contended shared meter falls
    54 -> 9 M/s. GCC and Clang full Meson suites pass 83/83. Details in the
    K5 section.

79. **K6** — **worker-local statistics and snapshots.** Added
    `core/dataplane/worker_id.h` (typed `WorkerId`) and `core/stats/`:
    `WorkerLocal<T>`, `WorkerSlots` (single-writer atomic cells plus a
    one-writer seqlock per worker slot), `CounterSet` and `WorkerHistogram`
    (log2 / linear) with source/generation/epoch/TSC-stamped snapshots,
    controller-side baseline `Reset()`, and checked `Delta()`. Migrated the
    `Track` gate hook (grouped batch/packet/byte update, one-snapshot
    `Totals` in `bessctl`, reset no longer pauses workers). 12 new tests,
    EAL-free (ASan lane), 12/12 under a standalone TSan build; both
    concurrency tests fail 3/3 with the seqlock removed. Benchmarks via
    `omarchy-benchmark --isolate`: a batch's 3-counter update costs 0.52 ns
    ungrouped / 1.25 ns grouped vs 10.7 ns for shared `fetch_add`s;
    worker-local scales 850 -> 3374 M/s on 1 -> 4 CPUs while shared atomics
    fall 88.7 -> 41.7 M/s. GCC and Clang full Meson suites pass 85/85.
    Details in the K6 section.

80. **K7** — **routes and next hops.** Added `core/route/`:
    `Ipv4Prefix`, `LpmRouteTable`/`RouteTable<Value>` (live `rte_lpm` changed
    in place by one serialized writer; lock-free readers; tbl8 reclamation
    through the runtime QSBR via new `RcuDomain::dpdk_qsbr()`; /0 as an
    atomic default; `Clear()` as an RCU swap; x4 batch lookup with SIMD hit
    mask), `Router` (`NextHopId` -> `NextHop` {egress, neighbor state, MACs}
    in a K2 `ObjectTable` generation; next hop published before routes that
    use it, readers fence between route and next-hop loads, referenced hops
    cannot be removed, removals wait a grace period) and `RewriteL2`.
    Migrated `IPLookup` off per-change full rebuilds. 11 new tests including
    entry 34's arbitrary-order LPM gate (32K routes, 98K keys, through churn)
    and two mutation-checked concurrency tests (QSBR removed: 3/3 fail with
    unjustified answers; removal grace period removed: 3/3 fail with lost
    next hops). Benchmarks via `omarchy-benchmark --cpu 2 --isolate`:
    `RouteTable` batch lookup (single-pass scalar, chosen by a body study)
    117-127 ns per 32 vs 114-134 ns for the old x4 loop on hugepages; one route
    change 0.53/7.96/32.7 us in place vs 9.4/34.5/341 ms by rebuild at
    1K/16K/64K routes. GCC and Clang full Meson suites pass 89/89 (with
    K4.6). Details
    in the K7 section.

81. **K4.6** — **K4.5 revisited; stage-major batch pipelining where it
    pays.** Found K4.5's prefetch evidence blind to dependent-miss tables
    (<= 1 MiB tables, packet-head prefetch only). Added
    `dataplane/batch_stages.h` (`RunStages`, typed `Prefetch`), `CuckooMap`
    bucket/entry prefetch hooks, `classifier_cuckoo_scale_bench` (tables 256
    to 4M entries; keys 8/32/64 B; values 2/16/64 B), and the opt-in
    `BESS_DPDK_HUGEPAGE_MB` EAL knob. ExactMatch's cuckoo batch lookup is now
    staged: -26% at 16K entries, -32..-48% at 1M-4M, growing with key size;
    ~8% slower only in the hot-repeat 256-rule microbenchmark. `MeterSet`
    uses the helper with no regression. `rte_lpm` gets no prefetch (measured
    no win). Details in the K4.6 section.

82. **K4.6b** — **cross-structure sweep, table-aware body selector, and two
    L2Forward bugs.** Added `dataplane/batch_tuning.{h,cc}`
    (`CacheGeometry` from sysfs per CPU, `LookupShape`, `ResolveLookupBody`),
    `RunBatch`, `modules/l2_table.h` (L2Forward's table moved out for
    testing), `modules_l2_table_test`, `modules_table_scale_bench`. The cuckoo
    backend (ExactMatch, WildcardMatch tuples) now chooses its body at build;
    L2Forward at Init; NAT per batch. Measured beyond L3: L2Forward -41%, NAT
    -30..-34%, WildcardMatch -26..-40%; L1d-resident tables stay plain. Fixed
    L2Forward's 2017 `alignas(32)` slot-stride bug (75% of entries unreachable
    in full 4-way tables) and a cuckoo-move slot bug. Details in K4.6b.

83. **CI on GCC 14.** The CI GCC job now uses `gcc-14`/`g++-14` (Ubuntu 24.04
    `noble-updates`), installed by `env/install-deps.sh build`; the distro
    default GCC 13 lacks deducing `this`. Verified in a clean `ubuntu:24.04`
    container following the workflow's steps: install deps, bootstrap DPDK
    with `CC=gcc-14`, build the whole tree, unit suite 65/65 (integration,
    python and benchmark suites excluded). Entry 20's GCC 14 link failure
    (an LTO-tagged static `libunwind.a`) does not occur with the current
    shared-link build.
84. **External-review audit and Phase L.** The earlier BESS-vs-VPP / DPDK-audit
    design conversation was re-read and every proposal dispositioned
    (section 27): adopted items mapped to K4.5-K7, rejected-on-evidence
    items recorded, and the unrecorded VPP-derived batch-runtime program
    added as Phase L (L1 measurability -> L2 bulk output partitioning -> L3
    cross-worker handoff -> L4 batch-size study -> L5 ready set), with
    SoA/AVX kernels and frame scheduling deferred behind evidence. A
    follow-up the same day made the module author's default experience a
    hard rule for Phase L (invisible or opt-in only): columnar module APIs,
    32-bit handles and VPP-style macros moved from deferred to rejected, and
    L2 became "make EmitPacket cheaper first; optional EmitBatch only if a
    gap remains". DPDK-audit leftovers: RX buffer split -> C-HW,
    mbuf history -> F debug lanes, `rte_ptr_compress` -> L3, `--legacy-mem`
    newly testable on hugepages.

85. **Small open items closed.** (1) `run_module_tests.py` stopped its daemon
    in a `finally` (it started a root `bessd -k` via `bessctl` and never
    stopped it, leaving one behind after every integration run). (2) NAT and
    L2Forward module loops made plain again by moving K4.6b staging into the
    tables: `CuckooMap::PrefetchBatch` (hint-only, safe under reallocating
    inserts) and `l2_find_batch` with the body fixed at `l2_init`; new tests
    `L2TableBatchTest.MatchesSingleLookupsUnderBothBodies` and
    `CuckooMapTest.PrefetchBatchIsOnlyAHint`. (3) `rte_fib` revalidation made
    a one-command gate (`BESS_FIB_GATE=1 fib_bench`), run on every DPDK
    change; rerun on 25.11.3 reproduces entry 34 exactly.
86. **G1.1 — v2 pipeline API.** `protobuf/control_v2.proto`
    (`bess.pb.v2.Control`: Get/Validate/Diff/Plan/ApplyPipeline, desired-state
    `Pipeline`, `PipelineDiff`, `PlanStep`, `ErrorDetail`),
    `core/control/api_v2.{h,cc}` (adapters, gRPC code mapping, typed
    `bess-error-bin` trailer, `ControlV2Service`), `ControlPlane::*Versioned`
    reads (result and generation under one lock), and one `ControlPlane`
    shared by the legacy and v2 services in `ApiServer::Run`.
    `control_api_v2_test` (5 tests): lossless proto round-trip, code mapping,
    and the full flow over an in-process gRPC channel (validate, diff, plan
    in phase order, apply with the diff's generation, get, no-op reapply,
    stale-generation `ABORTED`/`CONFLICT` with nothing applied, invalid
    pipeline rejected with a typed detail and nothing applied). Smoke-tested
    against a running unprivileged `bessd` from Python: diff -> plan
    (prepare worker/modules, commit connect) -> apply (generation 0 -> 1,
    4 ops) -> stale reapply `ABORTED` -> get.

87. **G1.2 planned against the UPF consumer.** Read the user's v4 UPF
    end-state document and `omec-project/upf` `pfcpiface` (`bess.go`,
    `messages_session.go`). Recorded the concrete controller burden (a
    goroutine and `ModuleCommand` per PDR/FAR/QER, unordered; Cartesian
    port-range expansion; client-side establishment and modification
    rollback; unknown partial state on timeout). Wrote the G1.2 design
    (section 14.5): registered resources with stage/commit/abort, scopes and
    `ReplaceScope`, one staged-then-committed transaction per RPC with
    reference validation and dependency-ordered publication, `request_id`
    idempotency and `GetTransaction`, precisely stated semantics, and worked
    PFCP examples. Revised the same day for the user's performance direction
    (single-module inserts must not regress; hot path untouched): measured
    that K3 inserts are O(table) today (ExactMatch rebuild 86 us / 0.78 ms /
    7.9 ms per add at 1K/10K/100K rules), and redesigned G1.2 around live
    single-writer tables (write-once object slots, in-place cuckoo with
    signature publish and copy-then-clear displacement), reserve-then-publish
    transactions whose publish phase is infallible atomic stores, and an
    opt-in scope cell for one-store session switches. Added section 28, the BESS-side items the v4 document
    needs that the roadmap lacked: K7.1 route domains, K3.8 `rte_acl` range
    backend, the `ActionId`/`ResultSlot` contract, the K2 scale gate, the G1.4
    event channel, K9 bounded packet store, and plugin packaging.

88. **G1.2 update modes.** Following the user's questions (why rebuild? use
    DPDK's concurrent `rte_hash`? message-pass inserts to workers between
    graph rounds? cover existing modules, not just UPF), replaced the
    bespoke live-cuckoo plan in section 14.5 with three per-table update
    modes. C: a concurrent shared table with direct O(1) control-thread
    insert, using DPDK 25.11's `RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF` +
    `rte_hash_rcu_qsbr_add` on the runtime QSBR (as K7 does for `rte_lpm`)
    and write-once object slots. W: per-worker SPSC op rings drained at the
    end of each scheduler round into worker-private replicas or owned
    shards, giving zero hot-path synchronization and per-worker
    all-at-once visibility of a transaction. G: generation swap for bulk
    and tiny tables. Automatic mode selection by size and workers.
    Existing-module mapping recorded: ExactMatch/WildcardMatch rebuild per
    add today; L2Forward/ACL/HashLB pause every worker per command; NAT
    writes on the data path. G1.2a now starts by measuring LF `rte_hash`
    lookup cost against today's cuckoo.

89. **G1.2a experiments E1-E3.** `core/dataplane/update_scale_bench.cc`.
    Lock-free `rte_hash` (+QSBR) has no lookup regression against today's
    ExactMatch table (hits equal or better; misses 30-35% faster from 1M up)
    and brings inserts from O(table) to 52-270 ns (1K-10M). With 4 workers,
    1M modifications/s into a shared 10M table costs lookups <2% and a
    quarter of one writer core (writer peak 4.2-4.5M ops/s). Worker-owned
    partitions scale modifications to 34-148M ops/s but did not improve
    multi-worker lookups on this laptop (unexplained 3-4-worker penalty;
    Phase L1 counters). Headroom rule: spare slots >= rate x grace period.
    Mode G restricted to bulk loads and structures with no incremental
    update (`rte_acl`), per the user. Recorded the design for 1M
    modifications/s at 30 Mpps (C tables, per-table writers, W-shards
    beyond one writer or for data-path-written state, batched/packed ingress
    as the likely bottleneck -- E4 next). Harness bugs fixed and recorded
    (correlated CRC partitioning; timing before inputs were ready).

90. **E-core runs and E4 ingress.** E1/E2 on E-cores: the same shapes at
    55-60% of P-core throughput; today's cuckoo is 13-20% faster than
    `rte_hash` for cache-resident tables on E-cores (not on P-cores), and
    `rte_hash` wins from 1M up. E4 (`ingress_bench`, benchmark-only proto):
    one RPC per op caps ingress near 15K ops/s; a client-streaming RPC with
    packed 16-byte op records carries about 20M ops/s including the apply;
    a pinned two-process shared-memory ring decodes 78-275M ops/s. Decision:
    keep gRPC, with a streaming, packed-record transaction API. Shared memory
    stays a measured option past about 20M ops/s per stream. Recorded the
    capacity per layer and the plan to consolidate the backend laboratory
    after mode C lands.
91. **G1.2a mode C in ExactMatch.** ExactMatch no longer rebuilds per rule.
    Rules live in `classifier::ConcurrentExactTable`
    (`core/classifier/concurrent_exact.{h,cc}`): DPDK `rte_hash` with
    `RW_CONCURRENCY_LF`, attached to the runtime QSBR in defer-queue mode.
    `add`/`delete`/`clear` write it in place from the command thread while
    workers keep reading. A generation now carries only the extraction plan,
    the default gate and a `shared_ptr` to the table; it is republished only
    for configuration changes (default gate, metadata offsets, restore) and
    for growth (copy into a 2x table past 3/4 load, amortized O(1)).
    `set_runtime_config` stays a bulk build (mode G, restore only).
    Module API and semantics are unchanged; the authoring model is untouched.
    - Insert, through the module command API (`modules_exact_match_update_bench`,
      one add + one delete per iteration, per op; `omarchy-benchmark --cpu N
      --isolate`). The same bench was built against the previous commit:

      | rules | before P-core | after P-core | before E-core | after E-core |
      |---|---|---|---|---|
      | 1K | 426 us | 0.31 us | 600 us | 0.42 us |
      | 10K | 4.35 ms | 0.30 us | 6.3 ms | 0.42 us |
      | 100K | 47 ms | 0.30 us | 69 ms | 0.42 us |
      | 1M | 645 ms | 0.35 us | not measured (killed after 52 min) | 0.45 us |

      That is 1,400x at 1K and 1.8Mx at 1M. The insert cost is now flat in
      table size: about 3.2M ops/s on a P-core, 2.3M on an E-core,
      protobuf decode included.
    - Lookup, the packet-path call (`BM_Lookup`, 32 random 8-byte keys per
      batch, ns per batch):

      | rules | hit P cuckoo / LF | miss P cuckoo / LF | hit E cuckoo / LF | miss E cuckoo / LF |
      |---|---|---|---|---|
      | 1K | 326 / 341 | 136 / 202 | 414 / 552 | 221 / 354 |
      | 16K | 342 / 340 | 150 / 204 | 483 / 583 | 268 / 390 |
      | 128K | 369 / 362 | 188 / 210 | 522 / 631 | 319 / 397 |
      | 1M | 639 / 572 | 658 / 369 | 1036 / 796 | 784 / 463 |

      Hits on P-cores are unchanged up to 128K, and 10% faster at 1M. Misses
      in cache-resident tables cost more: +0.7 to 2 ns per packet on P-cores,
      +2.5 to 4 ns on E-cores, as E1 predicted. From 1M rules both hits and
      misses are faster (misses 44% on P, 41% on E). Recorded rather than
      hidden: a miss-heavy flow on a small table on E-cores pays up to
      4 ns per packet. The remedy, if it matters, is our own LF probe over
      the same layout (Phase L), not a return to rebuilds.
    - **`rte_hash` modes, read from the DPDK 25.11.3 source**
      (`lib/hash/rte_cuckoo_hash.c`, `lib/rcu/rte_rcu_qsbr.c`). This is the
      basis for the flag choices. Layout: buckets of 8 × (16-bit signature,
      32-bit key index), one cache line each, `align32pow2(entries)/8` of
      them. The key store is separate: `align16(8 + key_len)` bytes per slot
      (value pointer, then key), with slot 0 a dummy. Free slots sit in an
      `rte_ring`.

      | flag | effect | used? |
      |---|---|---|
      | `RW_CONCURRENCY` | readers take an `rte_rwlock`; the writer takes it too | no: a lock on the packet path |
      | `RW_CONCURRENCY_LF` | lock-free readers; cuckoo moves bump `tbl_chng_cnt`, readers retry; forces `NO_FREE_ON_DEL` | **yes** |
      | `MULTI_WRITER_ADD` | writer lock plus per-lcore free-slot caches (reserves up to 63 extra slots per lcore) | no: one writer (the control thread) |
      | `TRANS_MEM_SUPPORT` | TSX for the writer lock | no |
      | `NO_FREE_ON_DEL` | delete leaves the slot allocated; `rte_hash_free_key_with_position` frees it | implied by LF |
      | `EXT_TABLE` | linked overflow buckets; an add fails only when slots run out; overflow buckets are recycled with the key slot | measured below |

      - RCU is attached with `rte_hash_rcu_qsbr_add`.
        - **DQ mode (used):** a delete takes a token (`rte_rcu_qsbr_start`,
          one atomic on the QSBR variable the workers read at each
          quiescent report) and queues the slot.
        - The queue holds entries+1, so it can never be full. If an enqueue
          did fail, DPDK falls back to a blocking `synchronize`.
        - Every enqueue past `trigger_reclaim_limit` (default 0) reclaims up
          to `max_reclaim_size` (default 16) ready slots, and `add` reclaims
          once more when the free ring is empty.
        - **SYNC mode** blocks every delete until all readers pass
          quiescence. That is unusable from the command thread.
      - Lookup order under LF (both single and bulk):
        1. signature compare (SSE2 over the 8 signatures of both buckets);
        2. acquire-load the key index;
        3. full key compare;
        4. only then acquire-load the value.

        That order is why a slot reused inside a grace period could give a
        reader another key's value, and why QSBR is required.
      - Deletes do not bump the change counter; only cuckoo moves and
        overflow-bucket compaction do.
      - Updating an existing key swaps the value with an atomic exchange, so
        a gate change is atomic to readers. `rte_hash_add_key_data` returns
        0 for both insert and update; `Upsert` distinguishes them with a
        lookup first.
      - Key compare: specialized SIMD compares exist only for 16/32/.../128-
        byte keys; every other length uses `memcmp` through a function
        pointer. The hash is `rte_hash_crc` through a function pointer (the
        x86 default).
      - The bulk lookup computes hashes and prefetches buckets for all keys,
        then compares signatures and prefetches the first matching key slot,
        then compares keys. On x86 it zeroes two 64-entry hit-mask buffers
        every call, whatever the batch size. These are the likely sources of
        the small-table miss overhead above.
      - Two options measured and **not adopted**. Medians of 5, ns per
        32-key batch, `omarchy-benchmark --isolate`:

        | rules, kind | P: LF / prehash | E: LF / prehash |
        |---|---|---|
        | 1K hit | 348 / 332 | 591 / 537 |
        | 1K miss | 183 / 169 | 397 / 324 |
        | 128K miss | 184 / 178 | 392 / 332 |
        | 1M hit | 573 / 634 | 976 / 982 |
        | 1M miss | 240 / 273 | 426 / 417 |

        - *Prehashing* (compute the CRC inline, call
          `rte_hash_lookup_with_hash_bulk_data`) removes the per-key
          indirect hash call. It helps cache-resident tables, most on
          E-cores (misses −18%), but costs 10-14% at 1M on P-cores, where
          DPDK's own loop interleaves each hash with its bucket prefetch.
          It is not a uniform win, and adopting it means a size-selected
          second path.
        - *`EXT_TABLE`* was within about 5% of plain LF everywhere (P-core
          1K miss 214 vs 203, 1M miss 404 vs 381) and costs 8 bytes per
          entry. Growth-on-`kFull` already covers what it would buy.
        - What remains for small-table misses (P-core 169-183 vs cuckoo's
          118) is inside `__bulk_lookup_lf`: the hit-mask buffer zeroing and
          the change-counter protocol. Closing that gap means our own LF
          probe over the same layout (Phase L), which is noted, not
          scheduled.
        - Adopted from the reading: `Upsert` hashes once and passes the hash
          to both the lookup and the add.
    - Correctness:
      - `concurrent_exact_test`:
        - CRUD and iteration; full, then erased slots reused.
        - `ErasedSlotWaitsForOnlineReaders` (deterministic): with a
          registered reader online and not quiescent, 60 deletes and 50
          add/delete churns release no slot (`slots_in_use` 150, live 90).
          After it reports quiescence, reclaim returns all 60 slots.
        - `ConcurrentReadersOnlySeeJustifiedAnswers` (stress): two readers,
          a 256-slot table at its limit, more than 100K churn ops in 500 ms.
          Stable keys must always hit, and any hit must carry that key's
          own value.
      - Mutations, each failing 3/3 with its own message:
        - Free the slot at delete time without QSBR: "a deleted slot was
          released while a reader was mid-grace-period".
        - No QSBR attach: "slots never came back". With the LF flag, DPDK
          never frees a slot on delete by itself.
        - No LF flag: the writer loses keys.
      - Why the grace period matters: DPDK's LF lookup compares the key and
        then loads the value. A slot freed and refilled between those two
        steps would hand a reader another key's value. That window is a few
        instructions, which is why only the deterministic test catches the
        first mutation; the stress test alone passed it.
      - Fixed after independent review (opus reviewer, pre-commit):
        - Growth quadrupled instead of doubling; it now doubles.
        - The growth copy and the restore ignored a cuckoo `kFull`, which
          could drop a rule. `FillTable` now retries at twice the size, and
          no rule is ever dropped.
        - An add hitting `kFull` below the load limit (deleted slots still in
          their grace period behind a slow worker) returned ENOSPC. It now
          grows. `ChurnDuringLongGracePeriodGrowsInsteadOfFailing` has one
          reader never quiescent across 2,000 add/delete churns on a
          700-rule module; without the fix it fails at churn 324 with
          "rule table is full".
        - Corrected the `rte_hash_free` comment: the defer queue must already
          be past its grace period. Owners guarantee that because the table
          dies with its last generation, which is retired through the same
          QSBR.
      - `modules_exact_match_test`: add/update/delete/ENOENT/clear; the
        default gate survives rule changes; field count and size are
        rejected; 20K adds with 4K interleaved deletes across growths;
        restore replaces rules and collapses duplicates, and a bad restore
        changes nothing.
      - Also passing: `exact_match_migration_test` 8/8, the live-daemon
        `exact_match.py` 7/7 and all 22 module-test files, and the full
        suite on GCC 14 and Clang (97/97 each).
92. **Table docs and DPDK contract tests.** `docs/dataplane-tables.md` is
    now the source of truth for table choices. It covers the structures
    module authors can use, the update modes, the table and update mode of
    each built-in module, and the decisions with their measurements. It
    also lists the DPDK behaviours we rely on, each pinned by a CI test.
    It does not depend on this file.
    - New deterministic test: `RouteTableTest.FreedTbl8GroupWaitsForOnlineReaders`.
      A one-group tbl8 pool shows a freed group is not reused while a
      reader is online, and is reclaimed after quiescence. Without
      `rte_lpm_rcu_qsbr_add` it fails 3/3.
    - Added the `rte_hash` update-in-place slot check.
    - Policy: behaviour we depend on from DPDK (an API or ABI guarantee) is
      written as a regular deterministic test in CI. Mutation checks are a
      one-time validation at authoring time, not kept as artifacts.
    - Found while writing the doc (not fixed): DRR allows several workers
      but writes its flow `CuckooMap` from `ProcessBatch` without
      synchronization.
93. **Wire-range narrowing fixed, v1 and v2.** An external review found that
    the v2 `FromProto()` cast `uint32` gates and queue counts to
    `gate_idx_t`/`queue_t` before validation, so wire gate 65536 became
    gate 0 and 256 queues became "one queue". Both look valid, so no later
    validator could see it.
    - The audit found the same bug in more places:
      - the **v1** API: `ConnectModules`/`DisconnectModules` narrowed
        `uint64` gates implicitly, and `CreatePort` narrowed `uint64` queue
        counts into `uint8_t`;
      - the shared apply path (both APIs): `AddTc` narrowed an `int64`
        priority to `uint32_t` (2^32 + 5 became 5) and an `int64` share to
        `int32_t` (2^32 + 1 became 1; negative shares passed), and
        negative limits and bursts became huge `uint64_t`.
    - Fix:
      - `control/wire_narrow.h` `WireNarrow<To>()` checks before the cast,
        at every API boundary;
      - v2 `FromProto` is fallible;
      - the spec validator and `AddTc` range-check priority (0 to 2^32−1),
        share (1 to 2^31−1), limit and burst (≥ 0), before any mutation.
    - Tests:
      - `ApiV2AdapterTest.NarrowingIsCheckedBeforeTheCast` (max+1, max+2
        and 2^32−1 rejected, max accepted, for all four fields);
      - `OutOfRangeWireValuesAreRefusedEverywhere` (all four RPCs, typed
        detail, no side effects);
      - `TrafficClassRangesAreValidatedNotNarrowed`;
      - `LegacyAddTcRangeChecksBeforeNarrowing`;
      - the live-daemon `module_tests/api_wire_ranges.py`, which fails
        2/2 against the unfixed v1 code ("connect_modules(..., 65536, 0)
        was accepted").

94. **D-010 sizing (in part), occupancy follow-ups, tuning documented.**
    - `ConcurrentExactTable::CapacityFor/Headroom/HasRoomForOne/ReclaimAll`:
      3/4-power-of-two capacity, and growth when live keys plus pending
      deletes eat into the headroom.
    - The headroom constant (256, or 5%) is provisional until the QSBR
      grace-period distribution is measured; the review's point, recorded
      in D-010.
    - In-process lookup A/B against the old sizing: no sizing effect.
    - NAT's real key shape does not have `CuckooMap`'s low-occupancy
      problem.
    - The daemon logs the cache geometry and lookup-body override it
      detects.
    - `docs/dataplane-tables.md` section 6a and D-011 document what is
      decided once per process (host facts) versus per table at build
      (lookup body, sizing), and what is deliberately not done.
95. **Grace periods measured; quiescence by time (D-012).**
    `core/rcu/grace_period_bench.cc` runs real workers with real pipelines.
    - Workers reported quiescence every 256 scheduler rounds, so a grace
      period was 256 × one round: 19-35 µs for plain pipelines, 863 µs
      behind a 10K-cycle module, **85 ms** behind a 1M-cycle one.
    - Now they report every 10 µs of scheduler time, checked against the
      TSC the loop already reads. That gives p99 about 11 µs, or one task
      invocation when that is longer (300 µs for the 1M-cycle module).
    - Cost with 1M grace periods/s being started: none at 10 µs (238 vs 236
      Mpps), against −9% for reporting every round and −3% every 2 µs.
    - D-010 accepted with the measured distribution.
    - D-013 records what needs a grace period under each update mode, and
      why pauses can go but quiescence stays.

96. **`Router::RemoveNextHop()` defers instead of blocking.** It records a
    grace-period token and returns.
    - The next hop stays published but *retiring*: routes cannot name it,
      and `SetNextHop()` refuses to reuse the id (new
      `RouteError::kNextHopRetiring`), so a reader holding it from a removed
      route never reaches a different next hop.
    - Every control call, and `ReclaimRetired()`, drops completed
      retirements with one republish.
    - New deterministic test `RouterTest.NextHopRemovalIsDeferredNotBlocking`.
      A reader stays online and silent: removal returns at once (the old
      code would hang), reuse is refused, and after quiescence the id is
      reusable. Without the reuse guard it fails ("a retiring id was
      reused").
    - `ConcurrentChurnNeverLosesANextHop` now also counts reuse refusals.
97. **WildcardMatch on mode C (D-014).** `classifier::ConcurrentMaskedTable`:
    - one `ConcurrentExactTable` per mask;
    - write-once rule records with retire-then-reuse ids (grace period);
    - an RCU-published tuple list;
    - the result packed with the id, so single matches skip the record
      load.

    add/delete/clear change it in place; the default gate and restore go
    through a generation.
    - Measured on native release builds (8-pair ABBA):
      - updates: 1.1 ms / 12 ms / 145 ms per add+delete (1K/10K/100K
        rules) → ~1 µs, flat across 1-8 masks;
      - lookups: 1 tuple −11..−51%; any tuple count at 1M rules −33..−50%;
        multi-tuple small tables **+15..+31%** (a trade-off the user
        accepted; see D-014 for why).
    - Tests: ConcurrentMaskedTable 6, including the deterministic
      id-retirement test (fails 3/3 without the grace period);
      WildcardMatch 12/12; live `wildcard_match.py` 9/9.

98. **`rte_hash` lookup overheads removed (D-015).** Profiling showed
    ~20% in hashing through a function pointer into the generic
    any-length CRC, and ~9% in libc `memcmp` for keys that are not
    multiples of 16.
    - Now: an inline fixed-width CRC32C with DPDK's prehashed bulk lookup
      (bit-identical, tested for widths 1-64 at all alignments), and an
      equality-only fixed-width compare (`mov; cmp; setne`). The first
      compare attempt still tail-called `memcmp`; generated-code review
      caught it.
    - ExactMatch, native: hits −16..−37% against the old cuckoo; misses
      +33/+43% at 1K rules and faster from 128K-1M. What remains is
      `rte_hash`'s per-call bulk setup.

99. **Benchmark methodology, builds and ISA (D-016).**
    - `tools/ab_bench.py`: ABBA order, paired ratios, a ±3% band with ≥3/4
      of pairs agreeing, pairing inside one binary, and a busy-machine
      pre-flight check.
    - `docs/benchmarking.md`: generic rules.
    - Release builds fixed: protobuf's generated code keeps
      `(maybe-)uninitialized` as warnings.
    - Benchmark numbers now come from native release builds; earlier
      entries used `corei7` builds.
    - CI moves from `corei7` to `x86-64-v3`, with a runner check step.
      GitHub runners are EPYC 7763 (Zen 3): v3 yes, v4 no.
    - Native against corei7 on the same code: 3-8% on the new paths on the
      P-core, nothing on the E-core. So no multiversioning for now.
    - The survey of ISA features beyond v3 (AVX-512/AVX10, APX, WAITPKG,
      and others) and when to target each: D-016 and §31.4.
    - Incident: a benchmark hung since the previous day was found spinning
      at 100% CPU. Isolation kept it off the benchmark CPUs; the ABBA
      ratios are valid, but absolute numbers may read a few percent low.
      The pre-flight check now prevents it.

100. **Modules off the worker pause (D-017).**
    - HashLB: G, one `RcuPtr<Config>`.
    - ACL: G, a copy-append-publish rule list; `add` is all-or-nothing.
    - L2Forward: C. `l2_table` is single-writer with lock-free readers
      (whole-word slot stores, a single-word re-check, alternate-first
      moves, no grace period).
    - Bugs fixed:
      - the old AVX probe used a floating-point compare, which matches
        every denormal under DAZ;
      - `populate` with `gate_count` 0 divided by zero;
      - an ACL prefix went through `std::stoi` and could throw and take
        the daemon down;
      - gates and ports were narrowed without range checks.
    - L2 lookups are −11..−27% on the P-core and −13..−44% on the E-core
      (native, ABBA).
    - A deterministic move-hook test catches the reversed move order; the
      stress test does not.
    - Still on the pause: BPF (deferred with the `rte_bpf` decision) and
      URLFilter (legacy); see §31.6.

101. **External review fixes (2026-09-27).**
    - **L2Forward's AVX2 probe raced in the C++ memory model:** a vector
      load of slots the writer stores atomically.
      - Now an inline-asm vector load plus an atomic re-check. It is the
        same speed as before; ThreadSanitizer reported 8 races before
        and none after.
      - Five alternatives were measured. The fully conforming one costs up
        to +56% on the E-core, so it is recorded as the fallback (D-017
        amendment).
    - **HashLB accepted an empty gate list** (Init or live `set_gates`),
      after which every packet indexed an empty list. It is now refused,
      with live regressions.
    - **Review items folded in:**
      - transaction acceptance criteria (§31.3 item 6);
      - `rte_bpf` cutover conditions (§31.6);
      - the grace-period benchmark as a regression gate, the rule on
        atomic reads of shared words, and input validation before joining
        the no-pause catalogue (§31.7).

102. **DRR: the task's worker owns all flow state (D-019).**
    - Producers on other workers used to create and resize flow queues
      that the task dequeued from. The new cross-worker test crashed the
      old daemon in 3 of 3 runs.
    - Now there is an MP/SC ingress ring and task-side classification;
      the commands are atomics and `THREAD_SAFE`.
    - Also fixed: a `Flow` field read uninitialized, map mutation while
      iterating it, and a leak on allocation failure.
    - Cost: −3% throughput in the single-worker case (paired ABBA,
      isolated). Classifying directly on the owning worker is queued.

103. **Second external review round (2026-09-27), and live-traffic
     coverage.**
     - **L2Forward's default gate** was written atomically but read through
       `ACCESS_ONCE` (a volatile cast, not an atomic read). It is now
       `std::atomic`, relaxed on both sides. The same pattern was fixed in
       five legacy modules whose `THREAD_SAFE` commands set `burst_` or
       `pkt_size_`: PortInc, QueueInc, Queue, Source and FlowGen.
     - **DRR:**
       - flow creation completes or is undone, tested with fault injection
         at every step;
       - the flow id is read through `PacketCursor`, with malformed or
         foreign packets on one fallback flow (D-019 amendment).
     - **L2Forward:** multi-entry commands are documented as all-or-nothing
       per command, but not dataplane-atomic; that guarantee is G1.2b's.
       The asm probe is restricted to x86-64 builds.
     - **Testing gap closed:** every module taken off the worker pause now
       has a live test that issues its commands while a worker forwards
       traffic (`run_with_live_commands` in `bessctl/test_utils.py`):
       ExactMatch, WildcardMatch (masks appearing and disappearing),
       HashLB, ACL, IPLookup, L2Forward and DRR.
     - Also fixed: `run_for`'s mutable default argument grew its field
       list on every call.
     - **Daemon shutdown, found by the new live tests.**
       - Every stop of a daemon with workers aborted. KillBess leaves
         worker threads running, and `main` only detached them, so they
         stayed registered, sometimes online, RCU readers.
       - Static destruction then destroyed the runtime's `RcuDomain`
         before the modules publishing through it (the modules map is
         declared first, so it is destroyed last). The failures were
         `RcuPtr destroyed while 1322 reader(s) are online`, reading a
         dead domain, and the domain's registered-reader check.
       - This went unseen because harness daemons are stopped with
         SIGTERM, and nothing checked their exit status.
       - Now `ApiServer::Run` calls `ControlPlane::Reset()` (modules,
         ports, traffic classes, workers) as soon as the server stops,
         and `main` stops any remaining workers in order, never detaching
         them.
       - The regression test is `bessctl/test_shutdown.py`. It starts an
         unprivileged daemon, builds a running pipeline with a worker and
         WildcardMatch, stops it through the API, and requires exit
         status 0. With the reset removed it exits with SIGABRT (−6).
     - WildcardMatch under 21K live add/delete commands, with masks
       appearing and disappearing, forwarded traffic with no fault.

104. **Independent audit of checkpoint 9f6afe54 (Opus, high rigor,
     2026-09-27).** It verified the concurrency core as correct: the l2 table
     protocol, RcuPtr, the concurrent exact and masked tables, Router
     retirement and the shutdown order. Its findings, all fixed with tests:
     - **P1: a never-resumed worker held every grace period.**
       - A new worker's first scheduler round reported quiescence before
         checking for a pause. DPDK's `rte_rcu_qsbr_quiescent` then counts
         the thread as online, and `RcuDomain::Offline()` skipped
         `rte_rcu_qsbr_thread_offline` because its own flag said offline.
       - Reclamation stalled until the first resume. Past 4096 pending
         retirements, `Synchronize()` spun while holding the control-plane
         lock, and the daemon wedged.
       - Fix, two layers: `Offline()` always tells DPDK for a registered
         reader (idempotent), and a worker reports quiescence only while it
         is an online reader (a thread-private flag).
       - Tests: the audit's two reproductions (`rcu_worker_test`), a
         deterministic domain test, and a daemon-level test
         (`test_shutdown.py`: 600 rule changes with a never-resumed worker,
         then a clean stop). Mutation-checked for each layer.
     - **P1: `L2Forward(size=1)` read about 100 GB out of bounds.**
       `l2_alt_index` shifted by `size_power - 1 = -1`; the int64 size also
       narrowed, so 2^32 + 1 became 1. Size must now be ≥ 2 and is
       range-checked before narrowing. New table tests cover sizes 2-8 with
       buckets 1/2/4, and churn with 1- and 2-way buckets.
     - **P2: wire values narrowed unchecked** despite the `WireNarrow`
       contract. Fixed for:
       - IPLookup's gate (65536 + g routed to g);
       - gate-hook igate/ogate (65536 hooked gate 0);
       - `PauseWorker`/`ResumeWorker` worker ids (2^32 was worker 0);
       - L2Forward size/bucket;
       - DRR quantum (2^32 + 1 became 1) and num_flows.

       Each is tested at 65536, 2^32 and -1. The worker-id test also
       showed that the v1 `PauseWorker`/`ResumeWorker` handlers discarded
       the control plane's error and always returned OK; they now report
       it.
     - **P2: DRR queue growth failure** nulled and leaked the flow's queue.
       The flow now keeps its queue; fault-injection test added.
     - **P2: L2Forward `populate`:**
       - an extra shift started it two bytes low (base
         aa:bb:cc:dd:ee:ff populated 00:00:aa:bb:cc:dd onward);
       - it now rolls back on ENOMEM like `add`, and refuses more entries
         than the table has slots;
       - `add`'s duplicate check is O(n), no longer O(n²) under the
         control-plane lock.
     - **Outside scope, also fixed:**
       - Queue's statistics counters lost updates under several
         producers; they are now relaxed atomics;
       - Replicate narrowed its gates unchecked; they are now validated
         against its 32 output gates, all or nothing.
     - **New tests the audit asked for:**
       - the DRR scheduler's byte fairness across packet sizes, which was
         untested (a packet-round-robin mutation is caught);
       - L2Forward `add`/`delete` under live traffic;
       - `add` rollback when the table fills;
       - `populate`'s MAC values.

105. **G1.2b transaction core (D-021).**
     - **Resources, `TransactionEngine`, `SlotTable` (mode-C id → object),
       and adapters** (`SlotResource`, `ExactRuleResource`).
     - **`Apply`:** a generation check, then reserve, then reference checks
       (engine-held counts), then a publish with upserts referents-first
       and erases referrers-first, then one grace period. All or nothing,
       with per-operation results.
     - **The removal cascade:** erased keys stay readable until their rank's
       stage, each rank one grace period after the one above. A
       ThreadSanitizer harness found the need for it (73 dangling reads
       when each table reclaimed on its own).
     - **Resources whose erases are immediate** (rte_hash) cannot be
       referenced.
     - **Evidence:** 13 tests, four mutation checks, a clean TSan harness,
       and 241K sessions/s (P-core) / 177K (E-core) against a 100K target.
     - **Next:** Router's next hops on `SlotTable` (removing its O(n)
       republish), modules as resource providers, the scope cell, then
       G1.2c RPC.

106. **G1.2b review fixes (D-021 amendment).**
     - **Findings fixed:**
       - `Unregister` waits for pending removal steps (use-after-free);
       - ranks are validated against every new reference;
       - `ExactRuleResource` places new keys in prepare (`kPending`), so
         crafted bucket-pair collisions reject cleanly instead of
         aborting the daemon; the in-place update it relies on is pinned
         as a DPDK behaviour test;
       - the RCU retire queue reclaims from the front, O(reclaimed).
     - **Mutation checks:** each finding's check, removed, reproduces the
       bug (a CHECK on the destroyed table, a rank test failure, the
       daemon abort).
     - **Cost** (answering "do non-transactional users pay?"):
       - packets never pay;
       - direct module commands on tables in no reference relationship
         stay direct (44 ns per operation);
       - one-operation transactions cost 307 ns;
       - sessions run at 216K/s with a reader online (P-core).
     - **Queued:** trimming the engine's per-operation overhead (§31.4).

107. **G1.2b hardening from two external design documents (D-021
     amendment 2).**
     - **Adopted, with tests:**
       - declared dependency graph (derived order, undeclared references
         refused);
       - the full Register/Unregister lifetime contract;
       - a publication phase with zero allocations (counted with a global
         `operator new`);
       - `kBusy` backpressure instead of blocking in `Synchronize()` under
         the lock (proven by a hang without it).
     - **Checked and not adopted as a change:** `rte_hash_del_key`
       blocking on a full defer queue cannot occur with the default
       `dq_size`; pinned by a test.
     - **Cost:** +0-4% on the control-side transaction path (paired ABBA),
       and nothing on the direct path.
     - **Recorded for later:** scope-cell rules, rte_lpm's generation
       requirement, ID lifetime across asynchronous queues, meter
       policy/state separation, G1.2c idempotency digest and daemon epoch,
       the transaction record, and the acceptance matrix.

108. **Router next hops on `SlotTable` (G1.2b follow-on, §31.0 row 1).**
     - A neighbor update is one pointer store instead of rebuilding the
       whole next-hop `ObjectTable`. A removed next hop is retired, stays
       readable, and has its slot emptied after its grace period.
       References, id-reuse refusal and route-then-hop fencing are
       unchanged; all 13 route tests pass, including the concurrent churn
       test.
     - **ABBA** (8 rounds, native release, isolated):

       | | P-core | E-core |
       |---|---|---|
       | next-hop update, 1K next hops | 1.23 µs → 63 ns | 1.73 µs → 79 ns |
       | next-hop update, 64K next hops | 101 µs → 63 ns | 136 µs → 79 ns |
       | route lookup, 1K / 16K routes | −8.1% / −3.8% | no clear difference |
       | route lookup, 64K routes | no clear difference | no clear difference |

     - **Next:** Router as a resource provider (next hops via the slot
       resource; routes with tbl8 reservation in prepare, per D-021
       amendment 2), then the modules.

109. **G1.2b hardening round 3 and the lifecycle suite (D-021 amendment
     3).**
     - **Review findings,** each verified in the source, fixed, and
       mutation-checked:
       - deferred destructors now tracked per resource (Unregister waits);
       - the aggregate deferred-removal backlog counted in admission and
         bounded in the reclaimer;
       - exception-safe exact-key preparation;
       - an explicit per-operation publication footprint, with a
         reservable RCU queue so even the post-commit handoff does not
         allocate.
     - **New adversarial suite:** faults at every reserve position,
       throwing callbacks, backlog attacks, destructor lifetime, footprint
       violation, and a 4000-transaction model-checked random lifecycle
       with a stalling reader. All six mutations are caught.
     - **Scaling benchmark:**
       - linear reader scaling;
       - 4-6% packet-path cost at 10K sessions/s on P-cores, 9-15% with
         the writer flat out;
       - E-cores 6-26%;
       - **gap:** the writer reaches 79-90K sessions/s (P) with busy
         readers, against a 100K target. Next: trim the engine's per-op
         overhead.
     - The Router provider and the first module provider follow.

110. **Transaction engine per-operation overhead trimmed (D-021 amendment
     4).**
     - **What changed** (profiled first; the tree maps with string keys
       dominated): one registration record per resource, `Reserve()`
       reporting existence and previous references, flat per-transaction
       bookkeeping, and reused scratch.
     - **ABBA:** sessions −35..−38%, one-op −24%, and per-session time
       under busy readers −53..−57%, all 8/8.
     - **The writer now sustains 100K sessions/s** with 1-4 busy readers on
       P- and E-cores (flat out: 194-241K P, 117-168K E); packet-path cost
       at 100K sessions/s is 6-11%. The §14.5 gap is closed.
     - **A rejection-path leak** introduced by the rewrite was caught by an
       existing test; a lifecycle test now guards every post-reservation
       rejection reason.

111. **ExactMatch is the first module resource provider (D-022).**
     - **What:** the runtime owns one transaction engine
       (`runtime().transactions()`, used under the control-plane lock);
       each ExactMatch registers its rules as `<module>/rules` from
       `Init()` to `DeInit()`; the table grows during prepare when needed
       (`ExactRuleResource::Hooks`), and staged operations follow the
       replacement table. The commands are unchanged.
     - **Packet path:** a vectorized pending-key mask; no clear difference
       in 12-round ABBA on P- and E-cores (a first, scalar version cost 4.2%
       on an E-core and was replaced).
     - **Tests:** 6 module tests, including a registered reader
       classifying through two modules while 20K sessions come and go and
       the tables grow; 5 mutations, each caught.
     - **Scaling:** readers show no cost up to 100K sessions/s; the writer
       reaches 465-695K sessions/s flat out (two rules per session).

112. **Review of 9cb5314: allocation failures anywhere in `Apply()`, and
     an allocation-proof Retirer (D-021 amendment 5).**
     - **Two exception windows** (a pending key leaked, or `EndTransaction()`
       skipped, when the engine's own bookkeeping failed to allocate) are
       fixed.
     - **New test:** it fails each of the 59/98/30 allocations of a
       first-use, a larger-than-ever and a cascade-advancing transaction
       in turn; both windows reproduced by mutation.
     - **Retirer callables** now live in fixed inline storage
       (`utils::InlineFunction`), so an oversized capture is a compile
       error instead of an allocation inside `noexcept` publish; the
       contract for custom `Publish()` code is documented.
     - **Cost:** sessions unchanged; one-op transactions +2.3% on a P-core
       (code layout mostly), none on an E-core.
     - **Agreed and recorded for later:** Router's shared writer when it
       becomes a provider; G1.2c naming visibility (dependency-ordered vs
       atomic scope); an ExactMatch -> action -> meter -> Router
       acceptance test over virtual PMDs as the vertical slice's gate.

113. **Router as a resource provider (D-023).**
     - **What:** `Router::Enroll(engine)` registers next hops and routes;
       an enrolled router has one writer (direct setters refuse), so no
       change bypasses the reference ledger (the review's integration
       boundary). New routes are placed during prepare with the value their
       addresses already resolve to (covering route, default, or miss), so
       a full table rejects before anything is visible. Resources that
       reference only each other now unregister together.
     - **Tests:** 7 router transaction tests (placeholders invisible from
       inside the publish window, tbl8 exhaustion, cross-resource
       references, readers resolving under churn, every allocation
       failed); a DPDK behaviour test pinning that rte_lpm deletes never
       fail under a stalled reader; 4 mutations caught, plus a real naming
       bug found by one.
     - **Cost:** 0.23/0.59/0.74 µs per next-hop update/route re-point/route
       add or remove as a transaction vs 0.06/0.22/0.29 µs direct; the
       unenrolled path is unchanged.

114. **WildcardMatch as a resource provider (D-024).**
     - **What:** `ConcurrentMaskedTable` gains prepare/commit/cancel: new
       masks, tuple growth and rule records happen in prepare; a new rule
       waits as a pending entry that loses to every rule and alone reads
       as a miss (the table filters it); commit is one in-place store;
       freed ids return through the removal cascade. `MaskedRuleResource`
       is the ready-made adapter; WildcardMatch registers `<module>/rules`.
       0xFFFF is now a reserved result.
     - **Tests:** 1 table test and 7 module tests, including one
       transaction across ExactMatch and WildcardMatch and a reader
       classifying through the module under 8,000 rule changes; 5
       mutations caught.
     - **Packet path:** no clear difference in 18 ABBA cases (1-8 masks,
       1K-1M rules, P and E). The ABBA also caught the benchmark relying on
       result 0xFFFF.

115. **The dataplane transaction RPC (G1.2c, D-025).**
     - **What:** `ApplyTransaction`, `GetTransaction` and
       `ListTransactionResources` on the v2 service; typed keys and values
       per resource through a `ResourceCodec` (ExactMatch and WildcardMatch
       rules), packed server-side exactly as the commands pack them;
       per-operation results; request-id idempotency with a content digest;
       a daemon epoch; visibility named (`DEPENDENCY_ORDERED`). pybess
       wrappers.
     - **Tests:** 5 in-process gRPC tests against real modules and 3 live
       daemon tests (packets steered by RPC-added rules, cross-module
       all-or-nothing, replay, churn while traffic flows).

116. **gRPC and protobuf practice, evidence-backed (D-026).**
     - **Bug fixed:** pybess caught the private `_Rendezvous`; since grpcio
       1.26 failed calls raise `_InactiveRpcError`, so callers got raw gRPC
       errors instead of `RPCError` (test fails before, passes after).
     - **Limits:** 64 MiB messages each way on the server and in pybess
       (the 4 MiB defaults refused a 50K-rule transaction and any reply
       over 4 MiB; both tested).
     - **Operability:** standard health service and server reflection
       (tested; `grpc_cli ls` works against a live bessd).
     - **Hygiene:** `<grpcpp/>` headers; `gate.h` drops unused gRPC
       includes (−73% preprocessed lines for every module); enum zero
       values `*_UNSPECIFIED`; `reserved "cmd_args"`; the one warning a
       fresh build showed.
     - **CI:** `buf breaking` (wire + JSON) on every push and pull request.
     - **Measured and dropped:** lazy request dicts in pybess (2.4 µs of
       ~100 µs); `buf lint` as a gate (legacy API shape). Editions, the
       callback API, rich errors and default deadlines declined with
       reasons.

117. **Placement inside the inherited CPU set; control threads off worker
     CPUs (D-027).**
     - **Found by the live transaction benchmark:** bessd's own threads
       were allowed on the worker's CPU; ~8K transactions/s cut the
       worker's packet rate by 45% (−8% at 1K/s, −20% at 3K/s).
     - **Fix:** everything is placed inside the CPU set bessd inherited
       (container cpuset, Kubernetes, taskset): DPDK lcores, the default
       worker (`-c` now automatic: CPU 0 if allowed, else the first CPU
       of the set), requested workers (refused with a clear error outside
       it, instead of a worker CHECK aborting the daemon), and control
       threads, which leave worker CPUs on every worker launch/destroy.
     - **ABBA, live, isolated:** idle rate unchanged (median 31.8 vs 31.6
       Mpps); under 1K/3K/max transactions/s the loss is gone (30.5-32.9
       Mpps); p99 1.3 ms -> 0.2 ms. Tested unrestricted and as a two-CPU
       "container" (taskset), and live under `taskset -c 4-7`.

118. **Packet-path writers: partitioned or shared tables (D-028).**
     - **What:** `ConcurrentExactTable::Writers::kShared` (writers from
       any thread under the table's lock, `InsertIfAbsent`, exact size),
       beside the single-writer mode; DPDK's multi-writer mode rejected.
     - **Numbers** (`shared_writer_bench`, P and E): one writer pays
       nothing for the lock; DPDK multi-writer is 20-25% slower; shared
       keeps 81-88% of partitioned lookups when new flows are rare, but a
       single lock collapses with frequent new flows (only partitioning
       scales: 6.5M inserts/s on 4 P-cores); 16-way striping halves
       lookups. Guidance: partition when flows can be steered or creation
       handed off; shared when new flows are rare.
     - **Tests:** a 4-writer insert race with a live reader, and churn with
       exact counts; removing the lock fails both.

119. **DPDK memory, part 1: dynamic hugepages, in-memory EAL, IOVA by
     DPDK (D-029).**
     - **What:** `--legacy-mem` dropped (hugepages mapped as needed, `-m`
       a cap, passed as N+1 because DPDK's limit is exclusive -- found when
       bessd could not start on a one-page host); `--in-memory
       --single-file-segments`; IOVA mode left to DPDK (VA with an IOMMU:
       the VFIO norm); `utils/dpdk_memory.h`, the one allocator for
       dataplane memory.
     - **Evidence:** startup unchanged; live suite 25/25 under IOVA PA and
       VA; live packet rate balanced ABBA −1.4% median (no clear
       difference); a large table's lookups +13..+99% on DPDK hugepages
       over 4 KiB pages (the 1M P-core case open).

120. **bessd container startup (D-030).**
     - **What:** any flag from `BESSD_<FLAG>` (command line wins); `-m`
       automatic (hugepages if usable within the pod's remaining cgroup v2
       hugetlb capacity, `max - current` along its ancestors, else normal
       pages with a warning); NICs from `-pci_allow` or the device plugin's
       `PCIDEVICE_*`; containers run `-f` or set `BESSD_F=true` (legacy
       daemon mode remains the default); SIGTERM/SIGINT graceful (exit 0);
       root not required; a short packet pool reports what it lacked and
       which knobs to turn. `-buffers` stays user-sized (its 256K default
       was never derived from demand). `docs/running-in-containers.md`.
     - **Evidence:** 4 unit tests (env flags, hugepage detection over fake
       sysfs/cgroup trees, device-plugin parsing); live: `bessd -f` in a
       cpuset with env config, SIGTERM with a worker forwarding traffic
       -> ordered teardown, exit 0; non-root with normal pages.

121. **The session vertical slice: ExactMatch -> ActionTable -> Meter ->
     Router (D-032).**
     - **What:** the three missing provider modules, and ExactMatch's action
       mode, so a session -- the rule that selects it, the action it names,
       the meter that polices it, the next hop it forwards to and the route to
       that hop -- is one transaction. `ActionTable` resolves an action id
       from metadata to `{meter, next hop}`; `Meter` polices with K5's
       MeterSet (colour -> output gate 0/1/2, so the policy is the graph) and
       keeps meters as a resource whose erases defer; `Router` enrolls K7's
       router (D-023) and forwards to the egress the next-hop id names.
     - **Engine lifecycle:** declared references bind when their resource
       registers; `ReleaseForTeardown()` releases resources independently of
       module destruction order. Registration and teardown reconcile incoming
       counts from surviving values, so releasing a referrer removes its edges
       and replacing a referent restores edges held by surviving referrers.
     - **Review fixes:** action-mode commands and bulk restore use the engine's
       reference ledger; a mixed meter erase/upsert keeps the retiring meter
       readable until its removal stage; Router rejects out-of-range prefix
       lengths and capacities before narrowing; mode introspection retains
       `action_resource`.
     - **Layering and teardown:** `bess_core` stays separate from
       `bess_modules`; the generic RCU reader domain returns its own
       registration error instead of importing control-layer types.
       Teardown release deduplicates resource names before unbinding them.
     - **Evidence:** 8 in-process session tests (including mixed meter
       erasure, command reference counts, wide action ids, router prefix and
       capacity bounds), 4 engine registration tests, and 4 live daemon tests
       (packet policing/steering, misses and unresolved hops, referenced
       removal and transactions under live traffic).
     - **Superseded (D-174, 2026-10-20):** ActionTable was removed. The slice
       is ExactMatch → Meter → Router, the rule's result fields write
       `meter_id` and `next_hop_id` directly, and those fields declare the
       references. The action id, the module and its messages no longer exist.

122. **Standalone release link fix (D-043).**
     - **What:** the release job's `bessd` link failed (`_Unwind_Resume`
       defined by both `libunwind.a` and `libgcc_eh.a`; non-PIC `libunwind.a`
       under PIE). `static_binary` builds now name `-l:libgcc_eh.a` in the
       target link arguments; `standalone` links `-no-pie`.
     - **Evidence:** failure reproduced in an `ubuntu:24.04` container with
       GCC 13; after the change the link succeeds, `ldd` shows no `librte`
       libraries, and `bessd --help` starts.

123. **M3: module initialization capabilities (D-042).**
     - **What:** `framework/module_init_context.h` gives modules `resources()`,
       `rcu()` and `ports()` through `Module::init_context()`. All 17 non-test
       files in `core/modules` that called `runtime()` or included
       `runtime/runtime_state.h` migrated, including ActionTable (since
       removed, D-174), Meter, Router, ExactMatch and WildcardMatch. `check_includes.py` rejects
       `runtime/` includes under `core/modules` (tests and benchmarks exempt);
       the header is part of the installed API (52 headers).
     - **Not done:** the context is still bound to the process runtime; per-
       instance binding is M5. No worker-topology capability yet.
     - **Evidence:** GCC Meson suite 128/128; staged-header verifier 52/52;
       include checker and its 5-case self-test pass.

124. **M4: wire codecs leave the dataplane Resource (D-044).**
     - **What:** `Resource::codec()/SetCodec()` removed; codecs are bound
       through `framework::ResourceBindings` (RAII `ResourceBinding` handles)
       by ActionTable (since removed, D-174), Meter, Router (two resources),
       ExactMatch and WildcardMatch; `DataplaneTransactions` reads them from the bindings.
       The include checker rejects protobuf/gRPC includes in `core/dataplane`.
     - **Not done:** a protobuf-free `ResourceSchema` interface with a
       protobuf helper above it; the codec still takes protobuf type URLs.
     - **Evidence:** GCC and Clang Meson suites 129/129 each, including 5 new
       binding tests and the live session-pipeline tests; include checker 6-case self-test.

125. **M5: explicit application instances (D-045).**
     - **What:** `framework::InstanceRegistry` with `Create`/`Lookup`/`Destroy`
       /`Describe` and counted `InstanceLease<T>`, owned by `RuntimeState`
       and exposed as `init_context().instances()`. Lookup never creates;
       duplicate create, type mismatch and destroy-while-leased are explicit
       errors. `SharedObjectSpace` is unchanged.
     - **Reference example:** `modules/shared_instance_test.cc` shares one
       counter between two module instances, caching the raw pointer for the
       packet-side method.
     - **Not done:** instances over the management RPC (no schema/constructor
       binding exists); packet-path "zero lookup" is by construction and
       review, not measured.
     - **Evidence:** GCC and Clang Meson suites 131/131 each, including 10
       registry unit tests and 4 reference-example tests; installed-header
       verifier 53/53; include checker passes.

126. **M6: route domains consolidated into the one Router (D-046).**
     - **What:** `MultiDomainRouter` is deleted. `Router` owns every domain's
       FIB and the shared next hops; domains are a dense `SlotTable`
       (`Router::Create(..., max_domains)`, default 1) read with one acquire
       load, an unknown/removed/out-of-range domain is a miss, and
       `CreateDomain`/`RemoveDomain` are safe while readers run (the old
       `std::map` was read unsynchronized during `CreateDomain`: a data race).
       Route identity is `RouteKey{domain, prefix}`; one routes resource
       carries the domain in key bits 40-63 (domain 0 is byte-identical to the
       old key), next-hop reference counts span domains, D-023 placement is per
       domain. `SetRoute`/`RemoveRoute` are the live in-place update;
       `ReplaceRouteSetAtomic` builds a replacement FIB beside the live one,
       validates next hops and rte_lpm rules/tbl8 before publishing, publishes
       once and retires the old FIB, leaving the old generation and the counts
       untouched on any failure (it refuses on an enrolled router).
       `Resolve`/`ResolveBatch`/`LookupRoute(domain, ...)` need no
       Module, metadata or gates. Module RPC: `RouterRouteKey.domain` and
       `RouterArg.max_domains` (optional fields, wire compatible).
       `BESS_DPDK_NOHUGE_MB` (default unchanged, 512) sizes the no-hugepage EAL
       heap for tests and benchmarks.
     - **Found:** the K7.1 benchmark's "1.69-2.41 ns" for 64 domains was
       measured with `CreateDomain` errors discarded; each domain is a 64 MB
       tbl24 and the EAL heap was 512 MB, so most domains never existed and
       the 16/64-domain rows measured misses. Only its 1- and 4-domain rows were
       real (1.66 / 2.46 ns id-only).
     - **Numbers (release, one P-core):** real FIBs, `LookupRoute` 1.03 / 1.04 /
       1.06 ns at 1 / 4 / 16 domains; `Resolve` 1.49 / 1.50 / 1.92 ns; hot
       domain 1.35 ns (0.91 ns through the default-domain overload); 32-wide
       batch in one domain 45.7-54.6 ns; 64K-route FIBs 62.6 ns; reader CPU
       time 48-49 ns/batch under concurrent updates vs 45.7 idle.
       Single-domain `BM_LookupRouter` (32-wide `ResolveBatch`) is 2-11% slower
       than HEAD (213 / 239 / 267 vs 236-239 / 256-264 / 270-278 ns at
       1K / 16K / 64K routes) with identical instruction streams and cache/TLB
       misses; the gap is branch mispredicts and moved between 216 and 237 ns
       when only the benchmark's earlier heap allocations changed, so it is
       a layout effect I could not remove, recorded rather than hidden.
     - **Not done:** `NextHop::egress` is still a `gate_idx_t` (an
       `InterfaceId` touches the modules and tests outside the route files;
       M7); 64 real domains (4.2 GB of tbl24) were not measured on this host;
       the flat-vector and sparse alternatives to the dense `SlotTable` were
       not benchmarked; domains are frozen once enrolled and are not
       created over the RPC after `Init()`; `ReplaceRouteSetAtomic` is not on
       the RPC.
     - **Evidence:** GCC (`build/gcc`, debugoptimized): 98/98 non-benchmark
       tests and the two route benchmarks pass, including the rewritten
       `route_domain_test` and `router_transaction_test`. Clang runs in CI.
       The timing figures above were measured by the implementing agent in
       `build/perf-release`; I re-ran only that they build and pass, not the
       numbers.

127. **Phase A closure (D-047).**
     - **What:** a link-graph checker against an allowlisted DAG (17 libraries,
       47 edges, 7 grandfathered with owners), a committed dependency graph,
       descriptor API range and capabilities validated by `bessd`, packet and
       classifier conformance plugins, and the missing contract sections in
       `docs/architecture.md`.
     - **Audit finding:** M0-M2 were not complete when logged. Still open: the
       M0 measured baselines (benchmarks, memory, assembly, sanitizer subset,
       one-command rerun), M1's code-size comparison, and the `execution`
       split.
     - **Evidence:** GCC 98/98 non-benchmark tests; installed-tree verifier
       54/54 headers; three conformance plugins build from the staged package.

128. **Fast build profile (D-048).**
     - **What:** `tools/profiles/fast.ini` (`-O1 -g0`, mold, ccache, no
       benchmarks), unit tests linked with `link_with` unless they need static
       registration, and the physical-memory-layout dump moved behind `--v=1`.
     - **Found:** the 125 MB log came from one `rte_dump_physmem_layout` call
       that prints a line per 4 KB page in no-hugepage mode, and a full `/tmp`
       (my scratch plus earlier sessions') made `test_shutdown` fail.
     - **Numbers:** 12 GB to 240 MB; core-file edit to all binaries 4 s; link of
       a 55 MB test 3.1 s (GNU ld) to 0.27 s (mold); cold build 174 s.
     - **Accepted non-goal:** the tree is 240 MB (205 MB of test binaries), not the
       aspirational 100 MB. The user chose to keep per-test isolation and parallel
       scheduling rather than merge binaries (2026-10-02). Revisit only if growth
       makes tree size a practical limit. Also not done: slimmer widely-included
       headers.
     - **Evidence:** fast tree 98/98 tests after the change.

129. **M7: logical network identities (D-049).**
     - **What:** `dataplane::InterfaceId` replaces `gate_idx_t` in
       `route::NextHop`; the Router module maps interface `n` to gate `n - 1`
       and anything else to a drop; the wire still carries `egress_gate`.
       `route/router.cc` moved into `bess_route`, which removed the
       `framework` -> `route` link edge and its exception. `GenerationHandle`
       added for ids that outlive an RCU read. The include checker now covers
       all of `core/route/` and forbids `gate.h` there.
     - **Checked:** `InterfaceId` compiles to the same instructions as a raw
       `uint32_t`; `GenerationHandle` equality is one `cmpq` (the first version
       branched, which is why it compares as a word).
     - **Not done:** no Router-module benchmark, so the per-packet mapping cost
       is not timed; the other ids wait for their milestones.
     - **Evidence:** fast tree (GCC 16, `-O1`) 99/99 tests including the new
       `identity_test`, the route, route-domain, transaction and session
       pipeline tests on the new type, and the live Python suite; both route
       benchmarks build and run in the debugoptimized tree; link-graph checker
       46 edges, 6 grandfathered; include checker 7-case self-test. Clang and
       GCC 14 run in CI.

130. **M8: explicit transaction consistency (D-050).**
     - **What:** a transaction now asks for a level -- *referential* (default;
       reported `VISIBILITY_DEPENDENCY_ORDERED`) or *scope-snapshot*
       (`ApplyTransactionRequest.consistency`, reported
       `VISIBILITY_SCOPE_SNAPSHOT`). A resource declares what it can provide
       (`Resource::ProvidedConsistency`); a scope-snapshot request that names
       any other resource is refused (`Outcome::kUnsupported`; over gRPC
       `UNIMPLEMENTED` / `UNSUPPORTED_TRANSACTION`, field `consistency`, the
       resource and reason), never served as referential. The meter-and-next-hop
       `ScopeCell` that nothing used is gone; the generic primitive is
       `ScopeTable<Version>` (a `SlotTable` keyed by `ScopeId`) and
       `ScopeResource<Version>`. `VISIBILITY_ATOMIC` is deprecated and never
       sent. `check_includes.py` now forbids `core/dataplane/` from including
       `meter/`, `route/`, `classifier/`, `stats/` (11-case self-test); the
       architecture, dataplane-tables and performance-contract docs no longer
       claim an atomic visibility nothing provided.
     - **Checked:** the old packed `ScopeCell` was used by nothing but its own
       test (no engine, RPC or module), so the docs' claim had no code behind
       it; `SlotTable` already gives one acquire load, a pointer-store publish,
       id quarantine and reference tracking, so no second cell class was added.
     - **Not done:** no shipped module reads a scope (the two acceptance
       applications, a per-session policy and a VFP-like policy group, are
       test applications); no cross-scope atomicity or mixed
       referential+snapshot transaction; no packet-path code changed, so no
       benchmark; `buf` is not installed here (descriptors were compared with
       `protoc` instead) and no live-daemon Python test was added.
     - **Evidence:** fast tree (GCC 16, `-O1`) 99/99 tests, including
       `dataplane_scope_snapshot_test` (18: every reader/publication
       interleaving enumerated, threaded readers, failure injection at every
       reservation position, refusal) and 4 new `ConsistencyRpcTest` cases
       over a real in-process gRPC channel; link-graph checker 46 edges, 6
       grandfathered (unchanged); staged install: 57 curated headers present
       and compiling. Clang and GCC 14 run in CI.

131. **DPDK build profiles (D-051).**
     - **What:** `tools/bootstrap_dpdk.py --profile {bess,full}`; apps never
       built, all 64 libraries always enabled. `bess` = PCI/vdev buses, ring
       and stack mempools, null/ring/af_xdp/af_packet/tap ports; `full` (the
       default) = every NIC family. CI builds `bess`, the release job `full`,
       with separate cache keys.
     - **Numbers** (cold, `-j8`): `bess` 38 s / 21 MB installed / 372 compile
       units; `full` 141 s / 68 MB / 1,624; previously 2,246 units and a 703 MB
       build directory.
     - **Plugins:** unaffected at the API level (identical library sets); a
       plugin needing a specific device runs on whatever `bessd` it loads into.
     - **Not done:** a curated NIC set; cleaning the old install (old trees
       still use it); linking BESS against the `full` install locally.
     - **Evidence:** BESS built against the `bess` install, fast tree 99/99.

132. **M9: generic flow-state substrate (D-052).**
     - **What:** new library `bess_flow` (`core/flow/`, experimental API, headers
       installed except `shared_flow_table.h`): `WorkerFlowTable` (worker-owned,
       fixed capacity chosen at `Create`, no allocation or resize afterwards,
       State built in place with a stable address, a full table refuses and
       changes nothing), `FlowId`/`FlowHandle` with a generation per slot (a
       stale handle never reaches the flow that reused its slot; an exhausted
       generation retires its slot), alias keys (a reverse key finds the same
       State and leaves with the flow), an observer seam for the M10 expiry
       engine, an injected owner token with debug-checked ownership, and
       `SharedFlowTable` (rte_hash directory holding handles, State in the
       library's own slots, readers lock-free, writers on one spinlock, State
       destroyed and slot reused only after an `RcuDomain` grace period;
       `kSharedMutable` vs `kOwnedByCreator` state). The worker table's
       directory (`FlowIndex`) is new and small because `CuckooMap` resizes and
       allocates and rte_hash cannot hold a typed State without a second miss.
       `check_includes.py` has a `core/flow/` rule (13-case self-test);
       `layer_dag.json` lists `bess_flow`; `docs/flow-state.md` is the guide.
     - **Found:** a default hash built from one multiply per word confined
       structured keys to a few buckets (caught by the new hash tests; the index
       now always mixes and the default hash folds high bits down); a 5.5-per-
       bucket load made a missing lookup walk 3.4 buckets under churn, so the
       index is sized for 50% load; prefetching the slot record in batches only
       helps all-hit batches over huge tables, so it is off by default; the
       committed dependency-graph baseline was stale since D-049 and was
       regenerated.
     - **Numbers** (i9-13900H P-core, GCC 16, `-O3 -march=x86-64-v3`, pinned,
       governor `powersave`): 16-byte key, 32-byte State, 76 bytes per flow,
       uniform hit in a batch of 32 6.3 ns at 64K flows and 19.4 ns at 1M (the
       best other backend 8.7 and 26.8); scalar level with `CuckooMap`; 10M
       flows (8-byte key, 16-byte State) 52 bytes per flow, 19.5 ns; shared
       directory 105/216/416 M lookups/s for 1/2/4 readers at 64K. Full tables,
       latency tails and the assembly note are in D-052.
     - **Not done:** timers and aging (M10); 10M flows beyond the smallest key
       and State; cache-miss counters; ThreadSanitizer; GCC 14 and Clang 19 runs
       (Clang 22 syntax check only); a module that uses a flow table; hugepage or
       NUMA allocation.
     - **Evidence:** fast tree (GCC 16, `-O1`) 103/103 tests: the 99 before plus
       `flow_flow_index_test` (10 cases), `flow_worker_flow_table_test` (21,
       including a random differential test against std containers and failure
       injection), `flow_shared_flow_table_test` (14, including a stalled RCU
       reader and concurrent lookup against create/erase) and
       `flow_reference_apps_test` (4: a NAT, an L2 table and a shared
       load-balancer table on the public API only); seven mutations of the
       table logic each failed a named test; staged install: 64 curated headers
       present and compiling with `-Wall -Wextra -Werror`; link-graph checker
       18 libraries, 46 edges, 6 grandfathered; include checker 13-case
       self-test.

133. **Concurrent tests no longer depend on machine speed (commit 58aa8765).**
     - **What:** CI's GCC 14 job failed once in `route_route_domain_test`. The
       writer swapped 64 MB route tables in a loop while descheduled readers
       delayed their reclamation, which exhausted the 512 MB test heap; the
       failed `ASSERT` then terminated the process with joinable threads. The
       tests now drain retired tables after each swap and join readers through
       a `ReaderGroup` on every exit. Three more tests
       (`concurrent_exact`, `concurrent_masked`, `l2_table`) asserted a
       throughput floor after a fixed 500 ms and failed on two CPUs; the
       operation count is now part of the loop condition.
     - **Found by:** pinning the suite to one and two CPUs with `taskset`,
       which reproduced the first failure immediately. The full non-Python
       suite on two CPUs then passed except for in-progress work.
     - **Rule:** a test may bound its run by time, but not assert how much work
       fit in that time; guarantee the volume instead.
     - **Evidence:** each fixed test passes 4/4 to 6/6 on one CPU and on two.

134. **M10: expiry substrate (D-053).**
     - **What:** `dataplane/expiry_wheel.h`, a worker-owned hierarchical timing
       wheel (6 levels of 64 slots, 32-byte nodes, 32-bit indices, one
       allocation in `Create`), and `dataplane/tick_rate.h` for the
       seconds-to-ticks conversion at the control boundary. `Poll(now, budget,
       fn)` delivers or moves at most `budget` timers and resumes exactly where
       it stopped. `ExpiryHandle` is a generation handle, so a cancelled or
       fired handle stays dead after its node is reused. Experimental API,
       installed. `flow/` is a consumer through M9's observer seam; the edge
       never runs the other way (three new `check_includes.py` rules).
     - **Decided by measurement:** `build/perf-release`, CPU 2, `powersave`.
       At 64K timers the wheel costs 5.8 ns to schedule and 3.2 ns to cancel,
       against 244 and 237 ns for `rte_timer`, in 32 bytes against 120. A flat
       periodic scan is cheaper than the wheel on every raw cost (it is
       recorded in D-053 and `docs/expiry.md`), but its detection delay grows
       with the table and its poll is not bounded unless budgeted. Per packet
       over a flow table: owner-side `last_seen` store costs nothing measurable,
       the engine's lazy refresh 1.4 ns at 1K flows and 17 ns at 1M.
     - **Process note:** two agents working on M10 died before reporting
       (the user reported terminal crashes). The parent took over from the
       agent's last state: the tests were green but the benchmark numbers, the
       decision record and this entry did not exist. The parent re-ran the
       packet-loop benchmark on the final header, tabulated the per-size
       benchmark files from the agent's runs, and ran four mutations of its own.
     - **Not done:** `rte_timer` at 1M timers (its output file is truncated);
       10M timers re-run after the last edit; ThreadSanitizer; assembly
       inspection of the refresh; any production module using the wheel; wiring
       counters to `stats/`.
     - **Evidence:** 36 wheel, 7 tick-rate and 15 consumer cases pass; each
       passes 3/3 on one CPU and on two; four mutants (no generation check,
       budget off by one, early firing, unclamped backwards time) each fail named
       tests; include checker 16-case self-test; link graph 18 libraries, 46
       edges, 6 grandfathered; staged install 66 curated headers.

135. **M11: handoff, punt and resume (D-054).**
     - **What:** `dataplane/handoff.h` (+ `handoff.cc`), `HandoffChannel<Context,
       Topology>`: one `rte_ring_elem` of `{packet, context}` slots, topology a
       template argument, one allocation (DPDK heap on a requested node, placement
       reported), `Close`/`Drain`/destructor teardown, exact counters.
       `dataplane/continuation.h`: `ContinuationId`, `ContinuationHandle =
       GenerationHandle<ContinuationId>` and `ContinuationTable<Target>` (FIFO slot
       reuse, lock-free concurrent `Resolve`, generation quarantine). Experimental
       API, installed. No new library; `check_includes.py` keeps both headers off
       the packet view (22-case self-test).
     - **Deviation from the roadmap sketch:** the primary call is a burst,
       `TryPuntBurst(span<PuntItem>) -> PuntResult`; the accepted items' `packet`
       is set to nullptr (moved-from) and the refused tail stays the caller's. The
       sketch's per-packet `TryPunt` is kept as a thin form. A per-packet-only
       API measured 3.6x slower at burst 32, and `PacketHandle` is a raw
       `rte_mbuf *`, so a by-value sketch leaves a live-looking pointer after
       success.
     - **Decided by measurement:** `build/perf-release`, CPUs 2 and 4, `powersave`,
       loaded desktop, paired ABBA. Round trip against the Queue's pointer ring:
       parity or better (-6%, -10%, none at bursts 1, 8, 32). Context in the ring
       slot beats context in the packet by 21-31% at bursts 8 and 32 (the packet
       wins by 12-20% at burst 1). A cached-index ring is 21-40% slower in the
       round trip, 12-31% faster streaming; not adopted (roadmap: no new queue).
     - **Not resolved:** one-way streaming with the SP/SC channel is 35-52%
       slower than the bare pointer ring at bursts 8 and 32; software cost is 2-5 ns
       per burst, so the rest is coherence behaviour I could not pin down (D-054).
     - **Not done:** cross-NUMA measurement (one node); a graph adapter; an SP/SC
       misuse detector; ASan on the EAL-free cases only; GCC 14 / Clang 19 (Clang 22 syntax
       check only); the TSan run used the C11 ring variant, not the one that ships.
     - **Evidence:** 35 + 10 + 18 cases pass, each binary 3/3 pinned to one CPU
       and to two and standalone under `timeout 60 prlimit --as=3000000000`;
       ThreadSanitizer clean (35 + 10 + 12; the allocator-refusal test skipped, a
       hook artifact); include checker 22-case self-test; link graph 18 libraries,
       47 edges, 6 grandfathered; staged install 68 curated headers.

136. **Release build repaired; one CI authority; unsafe modules contained (D-055).**
     - **What:** the release job went red when it was pinned to GCC 14: Ubuntu's static
       `libunwind` archives are GCC 13 fat-LTO objects and GCC 14's linker plugin rejects
       their bytecode. Reproduced in an `ubuntu:24.04` container; fixed with `-fno-lto` on
       static links (BESS does not use LTO). The release steps now live in
       `tools/ci_profile.py` beside the gating lanes, and `tools/ci_container.sh release`
       runs them in the CI image. An outside review of `451ccd47` also found, and the tree
       confirmed: `Bridge` and `PacketStore` declared `kMaxWorkers` while mutating
       unsynchronised `std::unordered_map` / `std::map` state on the packet path (both now
       `max_allowed_workers_ = 1`, which the module graph enforces as a fatal constraint; Bridge's pin stands, and
       PacketStore's was lifted on 2026-10-17 when it became single-owner - D-129 amendment);
       and `docs/performance-contract.md` stated cache-line counts as global invariants
       (rewritten as kernel-specific targets).
     - **Own mistake:** the GCC 14 pin was mine and caused the red release job; the earlier
       green run had used GCC 13.
     - **Not done in this entry:** the full `bessd` standalone link under GCC 14 (a minimal
       link was reproduced and fixed; the next `publish-release` run is the full one);
       `SharedFlowTable` placement failure and alias visibility, the `framework` to
       `runtime` cycle, `ProcessDefault()` exposure and the paired M0 baseline, which the
       same review raised and are tracked as separate work.

137. **M1/M2 closure: enforceable include rules, classified installs (D-058).**
     - **What:** an outside review found M1/M2 exit criteria that were prose. `check_includes.py`
       now resolves each include as the compiler does and judges the resolved path (`"../runtime/x.h"`
       is `runtime/x.h`), bans `..` includes outright (the 359 existing ones are grandfathered as
       exact pairs in `tools/include_dotdot_baseline.txt`; a new or stale entry fails, so it only
       shrinks), shares one judge between scanner and self-test, and its self-test is a Meson test.
       `bess-dev` installs exactly the five generated `pb/*.pb.h` the public headers need (was 36 files
       including `.grpc.pb.h` and `.pb.cc`); `tools/public_proto_closure.py` computes that from the
       real include graph. `tools/api_classes.json` classifies every installed header public or
       experimental and `check_installed_headers.py` requires the installed set to equal it, a public
       header to include only public ones, and the generated set to be the closure. `ci_profile.py`
       gained `clean-tree`. Docs: plugin descriptor (`api_min/api_max`, `BESS_CAP_*`, what a refused
       plugin is), API classes, and a control-vs-dataplane section in `docs/architecture.md`.
     - **Not done in this entry:** `<bess/...>` includes (needs an install-layout change; recorded as a
       non-goal with a revisit condition), the rewrite of the grandfathered `..` includes,
       `sample_plugin` is not an installed-artifacts consumer, and the architecture document's
       "fast-path invariants" item (M0 list) has no section in architecture.md (docs/performance-contract.md holds the performance side).
       **Later closed:** the `..` rewrite (entry 139) and the fast-path invariants section
       (`docs/architecture.md` section 10).

138. **Execution layering: no grandfathered link edges left (D-057).**
     - **What:** `bess_runtime` is retired. A new bottom library `bess_eal` holds DPDK bring-up,
       memory, options and thread placement; `bess_execution` (workers, tasks, scheduler,
       traffic classes, packet pool, the registries) sits below `bess_framework`. The plugin
       loader moved from `bessd.cc` to `framework/plugin_loader`, which removed `control -> host`.
       `tools/layer_dag.json` has no exceptions. `ModuleInitContext::ProcessDefault()` is private
       (friend `Module`); an installed-header check proves a plugin that calls it fails to compile.
     - **Correction:** D-047 assumed `bess_execution` could be split out of `bess_framework` by
       moving files. It could not (module.cc builds tasks, task.cc dispatches modules); the cut was
       four definition relocations plus extracting the EAL. The residual-symbol check is empty, so
       no new virtual call was added.
     - **Evidence:** the hot functions (`Task::operator()`, `Worker::ReportQuiescent`, the scheduler,
       `Module::ProcessBatch`) compile to identical `-O3` assembly before and after; the agent's tree
       109/109; after merging with the M1/M2 tooling, see the merge commit. No benchmark was run here:
       archive and object order changed for 17 files, and the layout effect is measured in the
       paired M0 baseline.
     - **Behaviour change:** `InitDpdk` no longer marks the calling thread as a non-worker; the default
       packet pools do it instead, so callers that only start the EAL lazily keep their thread state.

139. **Closure tranche: legacy `..` includes, M1 code size, M10 evidence (D-058 addendum, D-047, D-053).**
     - **`..` includes:** all 359 grandfathered pairs in 124 files are respelled root-relative
       in the existing quoted style; one `<metadata.h>` where a sibling header would shadow the quoted
       form. The baseline file and its checker machinery are deleted; `..` is refused everywhere in
       `core/`. Proof that every include resolves to the same header: `ninja -t deps` lists the same headers for all 369
       fast-tree objects as the base tree. Fast suite 112/112. Review found that re-sorting the includes
       switched `l2_forward.cc` from glog to absl `LOG`/`CHECK` (include order decided the macros); fixed,
       and all 369 objects now compile to the base tree's instruction sequences.
     - **M1 code size (closes D-047's open item):** `3c3eb61f` vs `5e571feb`, GCC 16 `-O3`, same DPDK,
       cold builds. `bessd` 6,601,676 B both sides, `.text` 4,075,483 B both; `packet_bench` `.text`
       4,213,787 B both (-64 B `.rodata`, -32 B `.data.rel.ro`). Defined global symbol sets identical;
       the `.text` of all 135 paired objects byte-identical; the linked `.text` bytes differ (placement).
       Build time was not compared.
     - **M10:** the `Refresh` assembly was inspected (no list operations for a later deadline; the
       owner-side store does not call the wheel). TSan does not apply: the wheel is single-threaded by
       contract with no cross-thread API. Isolated (`omarchy-benchmark`) refresh timings are recorded as
       provisional because IRQ and softirq activity remained on the isolated CPU.
     - **Accepted by the user:** the 240 MB fast tree (D-048) and a reference consumer in place of a
       production one (D-053, D-054).
     - **Found, not fixed (pre-existing):** 25 TUs (`main.cc`, `worker.cc`, `port.cc`, `packet_pool.cc`,
       `drivers/pmd.cc`, ...) log through absl, not glog, because protobuf's absl logging is included
       after glog there; `bessd` never initialises absl logging, so those lines miss glog's files and `--v`.
       *(Fixed in entry 142, D-059.)*
     - **Open:** the e035e892 CI run's Clang lanes stalled 4 h in the build and were cancelled (GCC lanes
       passed; a local Clang 22 build of the same lane takes 403 s). Re-run CI and diagnose if it recurs.
       *(Recurred on a13f4da1; root-caused and fixed in entry 141.)*
     - **Not done:** the M0 paired baseline, the M6 Router check, M10 10M and `rte_timer` 1M points,
       the SharedFlowTable 10M row, the M11 streaming slowdown.

140. **SharedFlowTable: fallible creation and generation-gated publication (D-056).**
     - **What:** an outside review of M9 found two defects in `SharedFlowTable`, both confirmed against the code:
       (1) directory inserts were `CHECK`ed on the claim "the directory is sized for every key"; sizing proves the
       aggregate, not that a given key fits an `rte_hash` bucket pair, so keys crowding one pair aborted the daemon
       with the table nearly empty; (2) `EmplaceAliased` published the live generation, then the alias, then the
       primary, and no key-taking reader path checked the slot generation, so a lock-free reader could find the alias
       without the primary. Now a key the directory cannot place is `kPlacementFailed` (additive enum values), a
       refusal that builds no State, fires `OnFull`, and takes back what it inserted; a create inserts every key,
       builds the State, then release-stores the live generation; every reader path validates the directory handle
       against the slot generation; erase moves the generation first. The readers' fields and the writer's counters
       and lock now sit on separate cache lines. A zero-cost test hook in `Erase` makes the erase window testable.
     - **Found while fixing:** the review's sketch had an ABA (a reader's directory value for an abandoned attempt
       could match the next flow in the slot), so an abandoned create advances the generation like an erase.
     - **Measured, isolated but contaminated (`omarchy-benchmark`, performance governor, vs `627fa286`):** writer ops/s +16%,
       create/erase p50 -16% to -22%; readers under writer churn -3% to -16% (paired and per-side medians, 1 and
       4 readers); one-thread hot hit +5% (about 1 ns), uniform batches up to +6-16%. Provisional: the wrapper
       reported device-interrupt contamination on the benchmark CPUs. Without the cache-line change the readers
       lost 15-19% (busy machine); with it, this is the price of the two guarantees.
     - **Process:** reviewed by an independent reviewer (three findings: layout regression, missing deterministic
       erase-window test, undocumented cost; all fixed); the original author agent was stopped and the parent finished
       the work.
     - **Not done:** churn rows at 1M flows and other key/State sizes; `ConcurrentExactTable`'s own false sharing; TSan
       on the final header (it ran before the layout change and hook, neither of which changes ordering); the 10M-flow
       shared row; GCC 14 / Clang 19 locally (CI).
     - **Evidence:** 25 shared-table tests (was 14), including crafted-collision refusals, rollback, the create and
       erase windows, a crowded-directory differential test and a bounded concurrent visibility test; erase-order and
       validation mutants fail deterministically on one CPU; tests 3/3 pinned to one and two CPUs; full suite 109/109
       in the worktree; the hook compiles to identical production code.

141. **CI Clang lanes: duplicated DPDK link flags hung GNU ld; a plugin test depended on readdir order.**
     - **Hang:** both Clang lanes stalled for hours at build step 623/624 on e035e892 and a13f4da1. The
       unfinished edge was `Linking target core/runtime_startup_test` (CI log edges against an identical local
       configure). Reproduced in the CI image (`tools/ci_container.sh clang all`): `/usr/bin/ld` (binutils 2.42)
       at 100% CPU in libbfd `strcmp`. The link had 769 `-l` flags in one `--start-group`: DPDK's 58 libraries
       13 times, plus BESS's own. `dpdk_dep` is a `declare_dependency` with raw `link_args` (from `pkg-config --libs`), which Meson
       does not deduplicate, and each of the 13 static libraries that listed it passed them on to every link.
     - **Fix:** static libraries take `dpdk_dep.partial_dependency(compile_args: true, includes: true)`;
       executables and plugins still link the full `dpdk_dep` once (runtime_deps, or listed directly). Links now
       carry 61 `-l` flags (one `rte_eal`). The captured link with the duplicates removed finishes in 1.0 s; the
       same unmodified command through `g++-14` was still running at 150 s, so the cause is GNU ld's handling of
       this argument list, not the Clang driver (why only Clang-built objects trigger it was not investigated).
     - **Plugin test:** `sample_plugin_load` failed 3/3 in one build tree and passed in another. Both
       `incompatible_probe` and `sequential_update` compiled `sample_supdate_msg.pb.cc`; the loader opens plugins in
       `readdir()` order, `dlopen()` runs the probe's descriptor registration before the daemon refuses it, and
       `dlclose()` does not undo it, so when the probe came first `sequential_update`'s registration aborted bessd
       ("File already exists in database: supdate_msg.proto"). The probe does not use that proto; it no longer
       compiles it. Both plugins now also wait for core's protoc outputs (`proto_ready_marker`), which `module.h`
       reaches; before, nothing ordered their compiles after them in a clean build.
     - **Evidence (link fix, before the plugin change):** CI image, clang-19 lane: build completes; tests pass except
       three that cannot start DPDK's EAL in the container (`Failed to get current mempolicy: Operation not
       permitted`, ENOMEM); static release lane (gcc-14, static DPDK) passes, including its no-dynamic-DPDK check;
       fast tree 112/112. DPDK NEEDED entries of all 103 fast-tree executables unchanged (reviewer).
     - **Evidence (plugin change):** the tree that failed 3/3 passed 3/3; with both changes, a fresh `build/fast`
       (configured from nothing, ccache warm) builds, passes 112/112 and `sample_plugin_load` 3/3; both plugin compile
       edges list `core_proto_ready.h` as an order-only input. Reviewed: Opus 5.5 high.

142. **One logging backend: glog through `utils/logging.h` (D-059).**
     - **What:** in 25 translation units (`main.cc`, `worker.cc`, `port.cc`, `packet_pool.cc`, `drivers/pmd.cc`, ...)
       protobuf's absl logging was included after glog, so `LOG`/`CHECK`/`VLOG` went to absl, which `bessd` never
       initialises: those lines missed glog's log files and `--v`. `core/utils/logging.h` includes absl's `log.h`
       first (guarded by `__has_include`: Ubuntu 24.04's Abseil has no `absl/log`, and no collision) and glog
       second; all 71 direct glog includes now use it, and `check_includes.py` refuses a direct
       `<glog/logging.h>` anywhere else under `core/`, tests included.
     - **Evidence:** absl logging expanded in BESS code (use-site check over every TU): 20 TUs before, 0 after;
       the `LOG` in effect at the end of each TU: absl in 26 before, 1 after (`message.cc`, which does not log);
       an Ubuntu 24.04 container compiles the header and gets glog's `LOG`. Fast suite 112/112; include self-test 40 cases;
       staged install passes.
     - **Cost:** about 0.4-0.6 s more compile time for each TU that did not already reach absl through protobuf (about
       200 TUs); the cold-build effect was not measured.
     - **Found by:** the independent reviewer (Opus 5.5) during the D-058 addendum review.

143. **M0 paired baseline; the Router regression bisected to M7 and fixed (D-060).**
     - **M0 baseline** (`tools/run_m0_baseline.py`, result `docs/baselines/m0-baseline.json`): f4fdab03 (A,
       pre-modernization) against e035e892 (B), release `-O3 -Dcpu=x86-64-v3`, same DPDK, 6 ABBA pairs per case,
       `omarchy-benchmark --isolate` (CPU 2; 2,4 for the threaded group). The wrapper's diagnostics show timer,
       function-call, TLB-shootdown, rescheduling and thermal interrupts and timer/scheduler/RCU softirqs on the
       benchmark CPUs; no device interrupts on CPU 2, but the threaded group had vmd0 (214) and iwlwifi (52)
       interrupts on CPU 4. 92 rows (82 no clear difference); called only when the median paired ratio is outside +/-3% and 3/4 of the pairs agree:
       - B better: `BM_DirectTypedLookup/1` -18.1%, `BM_K34_Cuckoo_Runtime/1` -3.6%, `BM_K34_Cuckoo_Table/3`
         -5.3%, `BM_Masked_Legacy` -5.9%, `BM_NewEndToEnd` (ExactMatch) -6.2%;
       - B worse: `BM_LookupRouter/1024` +15.5% (below), `BM_NextHopUpdate/1024` +10.0%, `BM_TypedTableLookup/1`
         +22.9% and `/32` +3.3%, `BM_ThreadsWorkerLocalUpdate` (2 threads) +7.5%;
       - every other row (packet, checksum, meter, stats, FIB, RCU, object table, transactions, rings, slot
         table) no clear difference.
       `BM_DirectTypedLookup/1` and `BM_TypedTableLookup/1` (sub-nanosecond loops) swapped values between A and B,
       which looks like code placement rather than a code change [INFERENCE]; not investigated further.
     - **Router bisect** (16 ABBA pairs per step, CPU 2 isolated, no device interrupts): nothing in f4fdab03 ->
       c0320737 (including the Meson library split); M6 (00f9461a) no difference at 1K/16K routes and +3.6% at
       64K; **M7 (d7e961e7) +14.1% at 1K, +3.9% at 16K**. M7 made `NextHop::egress` a 32-bit `InterfaceId`, and
       `NextHop` grew from 16 to 20 bytes. D-046's "2-11%" for M6 was not reproduced (annotated).
     - **Fix (D-060, the user's choice among narrowing, accepting, or repacking):** `InterfaceId` is 16 bits and
       `NextHop` is asserted to be 16 bytes. Develop against develop+fix: `BM_LookupRouter/1024` -10.3% (16/16),
       16K -4.0% (15/16), 64K and `BM_NextHopUpdate` no difference. The performance contract's id-width rule is
       restated (narrow when stored in a hot structure; 32 bits for handle slots and ids in metadata or marks).
     - *(Annotation: the three open rows were rechecked and bisected in entry 147.)*
     - **Open:** M0's `BM_NextHopUpdate/1024` +10% did not reproduce in any bisect pair; `BM_ThreadsWorkerLocalUpdate`
       +7.5% (run on CPUs 2,4 in the window with CPU 4's device interrupts) and `BM_TypedTableLookup/32` +3.3% are
       not bisected; a possible ~2% residual at 1K routes after the fix
       [INFERENCE from multiplying ratios of separate sessions].
     - **Tooling:** `tools/ab_bench.py` reads results from `--benchmark_out` (EAL output on stdout had corrupted
       earlier runs); the M0 runner derives its lock and DPDK paths from the main checkout, and accepts a source
       that differs from f4fdab03 only by D-059's logging include (recorded per file), so it reruns against
       develop as well as against e035e892, the B of the committed result. The committed result is schema `/1` (written
       before those two checks); the runner now writes `/2`.

144. **M10 closure measurements, isolated (D-053 addendum).**
     - `rte_timer` at 1M timers (the run whose JSON had been corrupted): schedule 1,135 ns, cancel 1,066 ns
       (107x and 135x the wheel), 211 ns per expiry, and one unbudgeted poll ran a whole 1M drain (228 ms); a
       second, `rte_timer`-only run agreed within 19%.
     - 10M timers on the final header: wheel 32 B per timer, 243 ns per expiry, 52 us worst budgeted poll; scan
       8 B and 1.4 ns per expiry.
     - The full 1K/64K/1M table rerun with the performance governor; raw output in `docs/baselines/m10-expiry.json`.
       One wheel 1M worst-poll sample (342 us) stands out and is not explained.
     - `omarchy-benchmark --isolate --cpu 2`; no device interrupts on CPU 2.

145. **SharedFlowTable at 10M flows (D-052 addendum).**
     - `flow_bench`: 10M `BM_SharedLookup` rows under `FLOW_BENCH_LARGE=1`, which also switches the EAL to a sized
       no-hugepage heap (the 1.8 GB table does not fit this host's one 1 GB hugepage).
     - Isolated, one run, 4 KB pages for every size: 10M hot 15.9 / 7.6 ns (scalar / batch 32), uniform 132.5 /
       36.8 ns, miss 45.4 / 14.8 ns; 64 B of slab per flow. Raw output `docs/baselines/flow-shared-10m.json`.

146. **M7 and M8 open costs measured (D-049 and D-050 addenda); M11 streaming H1 refuted.**
     - **M7:** `modules/router_gate_map.h` holds the Router module's interface <-> gate mapping (moved, unchanged);
       `modules_router_bench` times it: 5.2 / 5.4 ns per 32-packet burst at 1K / 64K next hops (about 0.17 ns per
       packet), 16/16 ABBA pairs, isolated.
     - **M8:** the scope load is `SlotTable::Lookup`, already in the M0 baseline: about 0.76 ns per load
       (cache-resident), no difference from f4fdab03.
     - **M11 one-way streaming (D-054 open item), first steps, isolated on CPUs 2,4:** the channel against the bare
       pointer ring is +19% one-way at burst 32 and +23% / +26% round trip at bursts 8 / 32 (0/32 pairs
       favourable), so the round trip is not at parity as D-054 recorded; hypothesis H1 (ring placement mod 128)
       is refuted: moving the bare ring or the channel's ring by 64 bytes changed nothing (16 pairs each). CPU 4
       had device interrupts in both windows (step 0: vmd0 168, iwlwifi 54; H1: ASUE1213 4,114, vmd0 834,
       thunderbolt 141, iwlwifi 103); every compared row shared its window.

147. **M0's remaining rows: rechecked at 16 pairs and bisected (R6).** f4fdab03 against develop (71f6ac8b's code),
     `omarchy-benchmark --isolate` (CPU 2; 2,4 for the threaded row; CPU 4 had ASUE1213 3,332, vmd0 118 and iwlwifi
     44 interrupts in that window):
     - `BM_TypedTableLookup/1` and `/32`: no difference (M0 had +22.9% / +3.3%). Closed as not reproduced.
       `BM_DirectTypedLookup/1` is reproducibly about 20% faster on develop (-18.1% in M0, -21.9% here, 16/16); its
       code is unchanged since f4fdab03, so placement is the likely reason [INFERENCE: not investigated].
     - `BM_NextHopUpdate`: +4.1% at 1K and +8.4% at 64K next hops (0/16 pairs). The stepwise
       data disagrees: f4fdab03 -> M7 was flat at every step, and an automated bisect comparing each midpoint
       directly against M7 (8 pairs, 3% bar) put develop's code (cef7813d, the same `core/` as 71f6ac8b) at +0.5% /
       +1.3% of M7, with no midpoint above +2.7%. So the direct f4fdab03-vs-develop gap is not reproduced stepwise:
       a difference between build trees or sessions, unexplained. (The bisect tool's "first bad 71f6ac8b" was never
       measured and is not a result.) It is a control-side write, about 66 ns per update; not pursued further.
     - `BM_ThreadsWorkerLocalUpdate` (2 threads): +6.7% (0/16). Bisect: first bad 22acce04 (M8, +11.9%), which changes
       no stats code. The benchmark function's instructions are identical, its address is the same mod 64, and the
       benchmark's statics are the same mod 4,096 in the good and bad binaries. An experiment that put each worker's
       `WorkerSlots` slot in its own 128-byte line pair (against adjacent-line prefetch pairing) changed nothing
       (1.207 vs 1.212 ns), so it was not adopted. Unexplained after the one-hour box; 0.06 ns per update (1.10 -> 1.16 ns).

148. **Performance revisit R1 and R4: master against HEAD; release builds get NDEBUG (D-061).**
     - **R1 microbenchmarks** (D-035's five suites, 222 cases, all common to both): master 1d8f708f's prebuilt
       x86-64-v3 binaries against HEAD a9eac4b6, release, `omarchy-benchmark --isolate --cpu 2`, 8 ABBA pairs. HEAD
       better / worse / no clear difference: copy 24 / 0 / 100; traffic classes 18 / 2 / 26 (round robin and
       weighted-fair counts 3-20% faster); URL filter 1 / 0 / 0; checksum 5 / 4 / 20 (the worse rows are DPDK's
       `rte_ipv4_cksum` no-options path +245%, incremental updates +6-9% and `BmTcpChecksumBess/787` +3.1%, inside the checksum-clobber fix and
       the DPDK port that were filtered out as unavoidable); CuckooMap 3 / 11 / 8 (below).
     - **CuckooMap:** small maps (4-4K entries) 12-65% slower and 4M 36% slower, 16K-256K about 50% faster. The
       benchmark is unchanged. Of the ten commits that touched `cuckoo_map.h` since master, the five that changed its
       code, each built in one tree and compared with the pre-`0e1d00fd` header (master's) built there, so each
       result is cumulative from that base (8 pairs): `0e1d00fd`, `173e93e8`, `aef8f5b6`,
       `0e4999fc` within about 2% (one 4K row +3-12%); D-034's `44930b9e` 4-63% faster. Master's prebuilt binary
       against its own header rebuilt today: the rebuild 12-145% slower, so the gap is the build. The cause:
       the worktree release trees kept Meson's default `b_ndebug=false` (the main `build/perf-release` had
       `b_ndebug=true`), which adds `_GLIBCXX_ASSERTIONS`; master built with
       `-DNDEBUG`. HEAD with `NDEBUG`, same code: every lookup row 8-26% faster than HEAD as built; against master,
       64-1K entries within 4%, 16K-1M 28-64% faster, 4M +6%, 4 and 16 entries +16%, 4K +40% (not investigated).
       Release builds now define `NDEBUG` (D-061).
     - **R1 pipelines: not obtained.** The four-way pipeline harness, cut to master-v3 against HEAD-v3, measured
       0 Mpps for both builds on every config under `omarchy-benchmark` (4 rounds, 45 configs); outside the
       wrapper `bessd` did not become ready. Not diagnosed within the box; the end-to-end comparison is open.
     - **R4, K3.7.1 candidate-id cleanup** (`5b6decba` against `e1628681`, 16 pairs, isolated; both built with
       `-Wno-error=(maybe-)uninitialized` for today's protobuf): `BM_Masked_Substrate` 3-12% slower on most rows
       (0/16 pairs favourable), one row +18%, one row 4% faster, the 64-mask rows 14-18% faster. The original record called its smoke
       pair (402 -> 467 ns) not a verdict; this paired run confirms the direction. The cost is still in HEAD (M0
       measured no change since f4fdab03, which follows it). Recorded; not pursued.
149. **M11 streaming hypotheses H2-H4 and the R5 re-measure.** Isolated on CPUs 2,4 (`omarchy-benchmark`; CPU 4 had
     vmd0, iwlwifi and thunderbolt interrupts in each window, shared by every compared row), 16 ABBA pairs.
     - **H2, the closed loop's phase:** `handoff_bench`'s `OneWay` now reports the consumer's items per non-empty
       dequeue, its empty polls per item and the producer's enqueue calls per burst. At burst 32 both rings run full
       32-item batches with almost no producer retries (1.00-1.02 calls per burst); the channel's consumer polls empty
       one-tenth as often (0.008 against 0.08 per item), so the channel's consumer is the slower side. That is the
       per-call cost showing up, not a phase that the same work would avoid: with both consuming full batches, the
       difference is in the cost of each dequeue (paired, this build: one-way +7% / +12% at bursts 8 / 32, round trip
       +21% / +23%). Refuted as an explanation.
     - **H3, layout:** 256 bytes between the channel object and its ring changed nothing (all four rows). Refuted.
     - **H4 and the per-call work:** a throwaway variant without the closed check, the ownership nulling and the
       per-call counters: one-way burst 32 -13.8% (15/16 pairs), round trip burst 8 -5.2%; the same variant with the
       pad, -4.9% one-way and at parity with the bare ring one-way (-3.5%, +1.0%). So part of the one-way gap,
       somewhere between 5% and 14% in these noisy runs, is the channel's per-call work [INFERENCE]; how it splits
       between the contract (closed check, ownership nulling) and the counters (observability) was not measured.
       The round trip remains 18-24% slower than the bare ring even in that variant: unexplained, and the
       investigation stops here (D-054 annotated).
     - **R5:** release `NDEBUG` build, one isolated pass. `WorkerFlowTable` lookups against D-052's table: 1K one hot
       flow 4.2 ns against 4.3 (a match); uniform hits 10-18% faster (64K 7.4 against 8.7; 1M 29.2 against 35.5
       scalar, 17.5 against 19.4 at batch 32), plausibly D-061's `NDEBUG` (`UncheckedOwner`, no libstdc++
       assertions) [INFERENCE]. Expiry was
       re-measured in entry 144. The channel is slower in the R5 single
       runs too (one-way +17% / +68%, round trip +21% / +9% at bursts 8 / 32); single runs, not comparable in size
       with the paired results.
150. **M12 Decision cache (D-062).** `flow/decision_cache.h`: `DecisionCache<Key, DecisionId>` over a worker-owned
     `WorkerFlowTable`, with a shared 64-bit `DecisionGeneration` per policy scope. Invalidation is one increment;
     installs carry the generation they were compiled against and are refused if policy moved on. Seven tests
     (two unrelated decision types, O(1) invalidation of 65,536 entries, the compile/install race, full and erase,
     batch against scalar, two workers, the module-free miss path); three mutants caught. Benchmark: at batch 32
     within 0.3 ns of the raw flow table at 64K and 1M; scalar +0.3-1.2 ns at 64K. Hit-path instructions documented
     in D-062. Exit criteria: agnostic cache, O(1) invalidation, codegen documented, miss path without modules.

151. **M13 bounded packet edit plan: experimental, opt-in (D-063).** `packet_edit_plan.h`: a plan of at most 12
     fixed-size steps (prefix replacement, writes, copies, precomputed checksum deltas, length fields, an outer IPv4
     checksum from a precomputed partial sum), built and merged once, applied without allocation or virtual
     dispatch. Seven tests on real mbufs (byte-identical to hand-written code on all five roadmap cases, valid
     checksums, refusals change nothing, a `Copy` under a precomputed header checksum refused); three mutants
     caught. Isolated benchmark: the opcode, `std::variant` and function-pointer representations are within about
     1 ns of each other; the plan is 1-7 ns slower than hand-written code in every case. Decision gate: keep it
     experimental and opt-in; typed rewrites do not go through it. UDP checksums and per-packet old values are not
     expressible (no branches).
152. **M14 L2 forwarding database (D-064).** `l2/fdb.h`: exact (bridge domain, MAC) -> `InterfaceId` lookup,
     learning (refresh, move, refuse multicast and the invalid interface, a learn limit), static entries, aging on
     the M10 `ExpiryWheel`, flood groups and a VLAN -> domain map; no `Module` or gate dependency (include rule for
     `core/l2/`). `l2/mac_table.h`: the backend, a two-choice cuckoo table of 64-byte buckets with four contiguous
     keys. Bridge is now a thin adapter over it (protobuf unchanged; static entries bounded at `size` + 1,024);
     L2Forward stays on the mode-C `l2_table` (user review requested). Isolated, 1K / 64K / 1M uniform hits:
     FDB 4.1 / 5.3 / 8.9 ns scalar, `l2_table` 3.2 / 4.0 / 5.9, the pre-M14 `unordered_map` 8.7 / 16.0 / 23.1,
     the flow substrate 3.3 / 5.5 / 20.8. Learning 1.7-2.7x faster than the `unordered_map`. Four lookup costs were
     found and fixed while building it (store-forwarding key build, mispredicting probe, scalar probe, linear CRC
     pair); the 1M rows remain 1.5-3.2x behind `l2_table` (TLB reach, twice the footprint; not closed). Eleven of
     thirteen mutants caught; the displacement-cycle guard is unreachable at 50% load, and a wheel Schedule
     refusal needs 2^31 armings of one node. Reviewed: two rounds.
153. **M15 L3 batteries (D-065).** Next-hop groups in the Router: a route names a next hop or a group of up to 64,
     the reader picks a member by the flow hash it passes (multiply-shift), membership changes publish one group
     object and neighbor changes stay next-hop updates; groups are pinned by routes and pin their members; not
     transactional (enrolled routers refuse them). `neighbor_table.h`: neighbor state by (interface, IPv4) with
     its bound next hops; `Update` + `Publish` turn a resolution into next-hop updates, never route changes.
     `l3_packet.h`: TTL/hop-limit decrement (RFC 1624), MTU check reporting DF, ICMPv4 errors under RFC 1122's
     refusals (including loopback and 0/8 sources), ARP parse/request/reply. Reader cost, isolated ABBA (16
     pairs) against this tree with develop's router: route lookups no clear difference; the default-domain hot
     resolve +6.9% (0.057 ns) [INFERENCE: code placement, after three layout variants]; domain batches +3% /
     -6% / -12%, where the two gains are the baseline's placement, not the change. 14/14 mutants caught. IPv6
     FIB, resolver module and transactional groups not built.
154. **M16 member selection (D-066).** `dataplane/member_select.h`: range (multiply-shift), weighted (alias table,
     exact integer thresholds, one hash, branch-free), Maglev, rendezvous, an explicit round-robin cursor, and
     `AnySelector` (one dispatch per batch). HashLB and the Router's next-hop groups now call `RangeSelect`
     (the Router's inline multiply-shift was the same); for HashLB it computes exactly what its
     floating-point mapping did (tested; 0.69 → 0.46 ns). Isolated: range 0.37-0.39 ns, weighted 0.51-0.54,
     Maglev 0.42-0.45 (128 KiB a group; 0.40-0.43 with a ~101 entries-per-member table), rendezvous 1.8-113 ns
     for 2-128 members; churn on removing one member: range 11-25%, Maglev 0.1-2.6%, rendezvous 0%. Weighted
     selection is not consistent (6-27%). 8 of 9 mutants caught (+1 after strengthening a test).
155. **M17 connection tracking (D-067).** `conntrack/packet_parse.h`: a checked parser (VLAN tags, IPv4 options,
     IPv6 extension headers, fragments, first fragments parsed through) into a 50-byte descriptor.
     `conntrack/conntrack.h`: a canonical bidirectional key with zones, Linux's TCP state table (no window
     tracking; pickup off by default; a SYN after TIME_WAIT/CLOSE reopens), UDP and ICMP echo state, ICMP errors
     as related, timeouts as policy, `UserData` for consumers; over `WorkerFlowTable` and `ExpiryWheel`. Isolated
     (wrapper verdict "contamination": thermal and timer interrupts, no device IRQs): parse 1.7-4.2 ns; track
     13-15 ns at 1K connections, 21-30 at 64K, 95-149 at 1M; a handshake-and-close 18-21 ns a packet; expiry 31 ns
     a connection. Building the key with word stores took a packet from 36 to 20 ns (an unisolated pair). 26
     mutants caught (5 after strengthening tests). Reviewed: four findings fixed.

156. **M18 NAT extraction (D-068).** `nat/nat.h`: endpoints, paired address selection, a bitmap port pool (one per
     distinct address), one binding per mapping on `WorkerFlowTable` (the external endpoint an alias), generic
     expiry with an owner-kept deadline, the typed rewrite, `Translate` and `TranslateBatch`; the NAT module is an
     adapter (same arguments) parsing with the checked M17 parser (chained packets: headers in the first segment).
     Behaviour changes (D-068): idle mappings expire; no external port 0 and range ends honoured; VLAN-tagged
     frames translated, malformed ones dropped; endpoints that are another mapping's other side refused; the table
     bounded and allocated at Init. Isolated (wrapper verdict "contamination": thermal and timer interrupts, no
     device IRQs), module path (batches of 32, per-batch expiry, the module's table size) against the legacy batch
     path: about +5 ns a packet at 4K mappings, +4 at 64K, -13 at 1M; port allocation flat at 5-12 ns against
     7-291 ns with 29.5% failures at 99% taken. 18 mutants caught, 1 equivalent. Needs review (user): the
     small-table per-packet cost and the Init allocation.

157. **M19 tunnel mechanics (D-069).** `tunnel/tunnel.h`: header writers (IPv4, UDP, VXLAN, Geneve, GRE with
     key/sequence/checksum, a minimal GTP-U G-PDU), the flow-entropy UDP source port, overhead and MTU helpers, and
     checked decapsulation for VXLAN, Geneve, GRE and GTP-U (outer headers through the M17/M18 parser, chained
     packets, outer fragments refused, out-parameters). The VXLAN modules are adapters (same metadata); their
     entropy port now hashes the inner ports (the legacy code hashed IP identification, fragment and TTL:
     per-packet ports, reordering), and packets that do not check are dropped. Isolated (wrapper verdict
     "contamination"): encap 3.8 → 4.3 ns, a checked decap 4.1-5.5 ns against 0.8 for the unchecked legacy decap.
     ASan clean on the tunnel, conntrack and NAT tests. 21 mutants caught, 1 equivalent. Reviewed: go, five
     optional findings taken.

158. **M20 hardware flow-rule lifecycle (D-070).** `offload/flow_rule_owner.h`: an owner of NIC rules the
     application compiles itself (no BESS flow IR): explicit asynchronous states, generation-tagged handles,
     bounded outstanding requests with backpressure, batch teardown, statistics, reset and reconciliation, and MARK
     values reused only after removal and a queue drain. `offload/fake_flow_backend.h` for software tests;
     `offload/rte_flow_backend.h` passes native `rte_flow` rules through. A refused or failed removal keeps the
     rule and its MARK. Only "the port has rte_flow operations" gates an install; MARK, COUNT, tunnel and
     transfer capabilities are hints, the PMD's `rte_flow_validate` answers for sample rules (run against the null
     PMD by a throwaway program). 11 tests, 23 mutants caught, 2 equivalent. The
     real-hardware matrix is not run (no NIC here) and stays a separate gate.

159. **M21 portability (D-071).** `core/arch/` is the one place for ISA code (amended by D-190: or the owner's `*_kernels.h`); `BESS_ARCH_GENERIC` builds the portable
     paths on x86. Portable copy, mask, VLAN, packet-pool rearm and CRC; x86 kernels kept where measured (checksum
     bulk sum, L2 probe, tag match, cuckoo AVX2, HTTP scan). Memory ordering moved from x86 TSO assumptions to C++
     atomics. DPDK machine flags filtered; `bess-dev.pc` carries bessd's ISA. `check_arch.py` with a shrink-only
     allowlist (204 findings in 39 files -> 7 in 4, the BPF JIT). Experimental ARM64 and generic CI lanes. Header
     checksums faster than before; raw 64-byte UDP/TCP sums 0.27-0.6 ns slower (follow-up).

160. **M22 hardening (D-072).** ASan+UBSan now runs with the DPDK EAL (130 tests instead of the EAL-free
     subset), TSan over 18 concurrency binaries (0 reports after the RCU fixes and annotation), ten fuzz harnesses with oracles,
     one fault-injection utility with failure-at-every-point tests for every stateful battery, reference models for
     the decision cache, conntrack (Linux's TCP table), NAT and FDB, and a curated clang-tidy gate with a shrink-only
     baseline. About thirty real bugs fixed along the way (D-072 lists them). New experimental CI lanes: clang-asan
     (with tidy) and clang-tsan.

161. **Course correction: consolidation before breadth (external review, 2026-10-04).** The review placed the branch
     at M21 in architecture and M17-M18 in maturity. Adopted: `develop` protected (required: Meson gcc, Meson clang,
     Protobuf compatibility; sanitizer and ARM lanes optional); the public `ModuleInitContext` names only installed
     types (`dataplane::ResourceRegistry`; codec bindings in-tree only) and `SharedFlowTable` is installed through a
     `SharedExactIndex` boundary (D-074); transactional next-hop groups (D-065 change); l2_table retired only at
     parity or with the reason recorded (D-073); a performance-clawback order (handoff, L2, conntrack batch, NAT
     small tables, tunnel validated path, checksum); then reference appliances against installed headers (M24) and
     the thin control SDK (M27). Kept against the review: NAT growth (user decision 3), gated so a growable table
     costs what a fixed one does outside migration.
162. **Queue drain and CI throughput (2026-10-04, user decision).** Five PRs times ten lanes (about 40 min each)
     saturated GitHub's 20 concurrent jobs. CI now runs 5 jobs on a pull request (gcc and clang gating, the two
     sanitizer lanes, protobuf; arm64, generic and ubuntu-26.04 on pushes and nightly), builds but does not run the
     benchmarks on pull requests (they were 1047 s of the gating lane's 1310 s test step), restores a per-lane ccache
     that pushes and the nightly run save, checks clang-tidy on a pull request's changed sources only, runs every lane
     nightly on `develop`, and cancels a run when a newer commit supersedes it (per pull request, per branch; tag runs
     always complete). One-off, by user decision, to drain the queue: #20 (D-074), #21 (CI, roadmap Appendices L and
     M) and #22 were merged with `--admin` before their pull-request checks finished, and table policy (D-073, #18),
     conntrack `TrackBatch` (D-067 change) and the first M23 slice (persona A sample, compile-time negative tests,
     hermetic verify-install that loads the installed-tree plugins) were merged locally and pushed to `develop`. Each
     had a Reviewer pass and local tests; `develop`'s own CI run on the tip (`25e02a3a`) and a local build and test of
     the tip are the validation (local: 131/132; the one failure was this machine's unconfigured Go shim, and the
     Go live test passes with a working Go). Normal flow (pull request, required checks) resumes.
163. **M25 phase 1: operational metrics (D-076).** A pull registry (`stats::MetricRegistry`) of sources that read
     their owner's plain stats when asked; built-in RCU and transaction sources (grace periods, retired and
     reclaimed objects, the reclamation backlog, online readers, transactions by outcome, generation, pending
     cascades); `control_v2.ListMetrics`; `tools/bess_prometheus.py` (replaced by bessd's `GET /metrics`, D-125);
     `init_context().metrics()` behind `BESS_CAP_METRICS`. No packet-path change. Events (`WatchEvents`) are phase 2.
164. **Direct pushes to develop, batches of ten (2026-10-04/05, user decision).** Work was pushed straight to `develop`
     (rebased, no PRs), the reviewer agent reviewing every slice with its findings fixed in follow-up commits, and a
     cleanup round after every ten pushes: the develop CI of the round's pushes, a full local regression of the tip
     (unit, live daemon tests, the Go SDK's live test), worktree pruning. Cleanup 1 (push 11-13) found what CI had
     not been able to show while each push cancelled the last run: the Go bindings not regenerated for ListMetrics,
     the install-tree check starting a staged bessd without DPDK's library path, and a clang-analyzer finding in
     PackedMacTable. Pushes 14-20: TP4 worker-to-control requests and the maintenance loop (D-077); NAT growth,
     owned and shared, and SharedNat (D-078, D-079); TP8 symmetric RSS, the ConnTrack module and SharedConntrack
     (D-080, D-081); M27.2 capability discovery (D-082); TP7 NAT usage counters (D-083); M25 phase 2 events (D-084);
     the packet-parse fast path that closed most of the tunnel clawback (D-085); and a GCC dangling-reference fix in
     GetCapabilities that CI's compiler flagged and the local one did not (push 18). Cleanup 2: 139/139 local with
     every live test; the NAT binding shrink (D-068) and the checksum residual (D-071) measured and rejected.
165. **Batch 3 and cleanup 3 (2026-10-05).** Pushes 22-30: the M24 reference appliances as installed-tree plugins
     with self tests checked in CI's install step -- R1 router, R2 NAT gateway, R3 policy vSwitch and R5 its
     hierarchical mode, R4 in-tree because application resources reach the wire only through internal codecs
     (D-086); the reviewer's six findings fixed (cold-count ageing, generation revocation of promoted rules, total
     length into the parse, R1's self test on a private app, R4 routed through the FIB, retirements drained). M26
     release artifacts: tarball script, `bess`/`bess-dev` .deb with derived dependencies, runtime image (D-087). M27:
     SDK desired state in Python and Go, live black-box tests for lost answers, lost requests and restarts, and
     `live_transaction_bench` migrated onto the SDK as its first controller (D-088); ports report receive steering.
     Every push in the batch cancelled the previous run (develop's concurrency), so no full CI run completed between
     `e78481f8` and `98687b61`; the cheap lanes (protobuf, Go SDK, lanes, TSan) passed on each. Cleanup 3: the tip
     at 140/140 locally with the events, SDK, metrics, NAT and ConnTrack live tests; three worktrees and 31 merged
     local branches removed; pushes held until one full run completes.
166. **Batch 4 and cleanup 4 (2026-10-05).** Pushes 31-40. M25 phase 3 (pressure transitions, throttled packet-path
     events, DPDK tracing, D-089); plugin unload refused while the plugin's code is reachable (D-090); the user's
     decisions (D-093): TSan and both arm64 lanes now required checks, Sigstore keyless signing in the release job,
     public codecs with R4 as an installed-tree plugin driven over the control API (D-094), installed static archives
     with a standalone router (D-095). Live performance became classified (`tools/live_perf.py`, D-092): framework
     tests and per-module costs against master, bisected -- NAT's batch emit (-2.4 ns), WildcardMatch's 2x located in
     mode C (needs review), L2Forward cleared, the framework floor traced with `--counters` to four per-packet
     alloc/free operations master did not do (D-097, decision pending); static linkage and `-fPIC` ruled out. Two
     release-job breaks found and fixed: a static DPDK dropped its constructor-registered drivers (D-096; the smoke test
     now starts bessd), and `meson install` built tests that GCC 14 at -O3 rejected (`build_tests=false`). Cleanup 4:
     the tip at 150/150 locally with every live test; 14 bisect worktrees and 3 merged branches removed.
167. **Batch 5 and cleanup 5 (2026-10-12).** Pushes 41-50. Framework floor: the D-097 alloc/free change, WildcardMatch
     packed priority (D-098) and EmitBatch whole-burst emit (D-099), measured against master. Type safety: `[[nodiscard]]`
     ControlResult (D-101), the scheduler `Resource` enum, `PacketBatch::packets()`, `CpuId`. Python out of the runtime
     (D-102-D-104): the C++ SDK, `GetSchema` (D-105), the C++ bessctl on the SDK alone (G1.7), one conformance suite run
     by the C++ and Go SDKs, a mandatory daemon epoch (D-106), daemon-side BUSY retry, the v2 Admin service (D-107), YAML
     manifests (D-108), task placement as desired state (D-109), every one of the 38 samples a manifest (D-110, D-111,
     D-114: L2Forward's entries a transaction resource), and module commands over control_v2 (D-115, which also fixed
     thread-unsafe commands running beside workers after a v2 resume). CI: a gcc-release lane and clang-asan as a
     required check. Build loop: a fast profile, generated protobuf headers declared where they are included so one
     ninja run follows a `.proto` edit (D-112), and mold in every profile (D-113; perf baselines must be mold on both
     sides). Cleanup 5: the tip at 149/149 locally with every live test; 8 scratch worktrees, 1 stale baseline tree and
     9 merged local branches removed, with the finished GNU ld A/B tree.
168. **November: memory budget, transaction streams, and operation results
     (2026-11-03..24).** Several landings answer the UPF tree's churn and
     memory campaigns (krsna1729/upf #93, #103, #104); the streaming work also
     closes G1.2c's production path.
     Memory: D-206 places framework memory (hugepages first, normal pages past
     them, glibc admitted exactly); D-207 admits, refuses or reports every
     byte, and Status reports the DPDK heaps' resident bytes; D-208 exact
     tables hold their deleted key slots and drop the rte_hash defer queue;
     D-209 bessd takes no transparent hugepages; D-198's accepted fix charges
     hugepage tables by the page size the heap maps (dd22783d, bess#153).
     Teardown reuses reference ledger nodes (f5d94731), L2 lookup and cold
     arrays moved to framework heaps (0da32d39), dormant ID state is
     materialized in admitted control-path pages (a0e8f32d), EventHub storage
     is admitted with memory-refused observations counted (714e91f2), and
     pure-glibc admission skips DPDK init (e38f36d1). Control path: public
     persistent `Control.TransactionChannel` streams (30985a7d), several
     transactions per frame (d4e83009), per-frame arena decode (97a2aba7),
     Go SDK stream allocation cuts (733ddb19) and bounded transaction
     ownership (380753c0), prepared values (Go 9795f9a5, C++ bcbade53),
     reused RPC workers and cached SDK resources (529e5374), one control lock
     per frame (1c4b9e17), resource resolution under one engine lock
     (7c1af5fb), operation ordering without a sort buffer (b06f003b), bounded
     adapter allocations (afec5d6f), no empty error strings in records
     (0546ae32), and a reservation that must wait for readers answers BUSY
     instead of calling Synchronize under the lock (767725a6, D-021 amendment
     6). Results: an applied operation may carry observed bytes, kept in the
     record for retry and GetTransaction (1147c393, D-210,
     krsna1729/upf#104); transaction frame identity markers compile out of
     normal builds (ee0970ad, #157). Tests: per-test memory budgets are
     declared and enforced in CI (d736de08); limits.md sizes a deployment from
     the cost formulas (5187de61).

## Review process established this session

For anything touching correctness-critical code (DPDK ABI/layout, build
system, concurrency), spawn a fresh `Agent` (not a fork — needs independent
eyes) with `model: "opus"`, pointed at the specific commit hash, asking it to
verify claims independently (re-derive offsets from real headers, trace call
sites, don't just trust the commit message). This caught two real bugs
(PCI-address format, `-no-pie`/shared-object breakage) that would have
shipped otherwise. **Keep doing this at every significant milestone commit** —
it's a standing instruction from the user, not a one-time thing.

**Module tests *are* locally runnable** (found while fixing `a0688fcf`, and
worth not forgetting, since earlier entries in this log claim otherwise): the
harness only needs a daemon it can reach. Start one with `--skip_root_check`
(`hub`/`bessd`), then run

```
bessctl/bessctl daemon reset -- run file bessctl/module_tests/<name>.py
```

against it -- `daemon reset` goes over gRPC, so no sudo is involved. That is
the real CI path (the sugar runner that rewrites `->`), which is how the
pre-fix/post-fix module-test evidence for `a0688fcf` was produced.

## Known issues / explicit follow-ups

- [x] **Daemon mode (`bessd` without `-f`) recursed in logging on glog >= 0.7** —
      fixed by `05413f53` (entry 54): the `fopencookie()` feedback path is gone,
      C stdio in daemon mode is deliberately discarded, and a regression test
      exercises logging after `Daemonize()`. Details in the subsection below.

### 8. Daemon-mode glog recursion — FIXED (`05413f53`, entry 54)

**Status: fixed.** `CloseStdStreams()` no longer installs `FILE*` callbacks that
call `LOG()`; C stdio in daemon mode goes to `/dev/null` by design and the C++
streams are bridged into glog one-way. Reproduced before the fix on glog 0.7.1
(absl-based) as a SIGSEGV from stack exhaustion, and covered by a regression
test that exercises `LOG(INFO)`, `fprintf`, `std::cout` and `std::cerr` after
`Daemonize()`.

A pre-existing daemon-mode bug was exposed during Meson verification on systems with glog >= 0.7.

Observed shape:

```text
bessd daemon mode
  ↓
CloseStdStreams()
  ↓
stdout/stderr replaced by cookie-backed FILE*
  ↓
cookie callback calls LOG(...)
  ↓
newer glog writes log output back to that FILE*
  ↓
callback calls LOG(...)
  ↓
recursive logging until stack overflow / segfault
```

The observed backtrace alternates through approximately:

```text
LogMessage::Flush
SendToLog
fwrite
BESS cookie callback
LOG
...
```

with BESS frames around `core/bessd.cc:303/305`.

Ubuntu CI currently uses an older glog where this does not reproduce because stderr logging behavior differs, so green CI does not prove daemon mode is safe on modern glog.

#### Required follow-up

Fix this independently before relying on daemonized operation on glog >= 0.7.

The fix should ensure the replacement stdio sink cannot recursively enter glog.

Do not mix this bug fix into G0 transaction semantics.

Add a regression test or process-level smoke that launches actual daemon mode under a modern glog implementation if practical.

---


- [x] **Per-queue PMD stats** (`pmd.cc`) — investigated further; this was
      over-scoped in the original DPDK-port writeup. What DPDK actually
      removed is `rte_eth_stats::q_ipackets/q_ibytes/q_errors/...`, a
      *hardware-reported, per-queue* breakdown. Traced every consumer of
      `Port::queue_stats[dir][qid]` (`port.cc`'s `GetPortStats()`,
      `port_inc.cc`, `port_out.cc`, `queue_inc.cc`, `queue_out.cc`): the
      `.packets`/`.bytes`/histograms that actually get reported are
      populated generically at the *module* level (driver-independent,
      counting what the module itself processed), not from the driver's
      per-queue hardware stats at all -- PMDPort never touched
      `queue_stats[PACKET_DIR_INC]` even before this port, and its
      `SendPackets()`'s `queue_stats[PACKET_DIR_OUT][qid].dropped` is
      software-tracked (tx-burst requested-vs-sent), not hardware-sourced,
      unaffected by the removal. And `protobuf/service.proto`'s
      `GetPortStats` RPC has always explicitly documented "per-queue
      stats are not supported" at the API level -- there is no external
      consumer that would even receive hardware per-queue data if it were
      reimplemented. Net effect of the upstream removal, for BESS
      specifically: **none** -- aggregate port stats (what
      `GetPortStats()` actually returns) already come from
      `rte_eth_stats`'s whole-port fields (`ipackets`/`opackets`/etc,
      still present), which `PMDPort::CollectStats()` already uses
      correctly. Building an `rte_eth_xstats_get()` name→id lookup/cache
      for data nothing consumes would be scope creep, not a fix -- closing
      this without further action. If a real need for hardware-level
      per-queue visibility surfaces later (e.g. a new debugging RPC), the
      `rte_eth_xstats_get()` approach sketched in the old note is still
      the right shape for it. (Old upstream PR #1007 is still relevant
      prior art if that need arises.)
- [x] `DPDK_VER` duplication — superseded by Meson and the single pin in
      `deps/dpdk.json`; `build.py` and `core/Makefile` were removed.
- [x] `core/kmod` (legacy out-of-tree VPort kernel module) — resolved by
      full removal rather than the originally-proposed "make it optional"
      (see the completed-work log entry for this, and Phase C below).
- [x] `.github/workflows/ci.yml` has now actually run against real GitHub
      Actions repeatedly this session (see commits 5, 12-ish onward) — the
      g++ job passes; the clang++ job needed 9 real portability fixes
      (commit 13) before it did too. Matrix/caching/runner behavior
      confirmed working, not just the underlying `build.py`/`make`
      invocations. **Correction (2026-09-19, entry 33 session): the
      "Smoke-test benchmarks" step is not a fast check on hosted runners.**
      Completed runs measure it at 14.6-18.5 min (before the allocator
      benchmark existed) and 19.1 min with it; the same loop takes 36 s
      locally, 28 s of that `cuckoo_map_bench` alone. So the whole job's
      ~26 min is dominated by the smoke step, and a *hang* there would have
      looked exactly like ordinary slowness — `2a541ba7` added a 30-minute
      per-binary `timeout` so a real hang names itself instead of eating the
      6-hour job limit. If CI wall time ever matters, `cuckoo_map_bench` is
      the first thing to look at, not the new benchmarks.
- [x] Commit author identity — resolved by moving to a machine whose
      `git config user.*` is correct (the `root@PARAM.localdomain` commits
      were the WSL sandbox's; entries 32/33 are authored properly). Old
      commits left as they are: amending pushed history still needs the
      user's go-ahead, and the value is cosmetic.
- [ ] `detach_all_worker_threads()` (added in `cfa82e3b`) abandons still
      actively-scheduling workers in the bare-`kill()`-without-pause-first
      shutdown case (not the normal `daemon stop` path, which pauses
      first) — matches pre-`49f1ec86` behavior exactly, so not a
      regression, but a stronger fix would call `destroy_all_workers()`
      before the detach loop in `core/main.cc`. Trade-off: that makes a
      wedged worker able to hang shutdown, which is presumably why the
      minimal fix was chosen instead. See commit 8 in the log above.

---

# Roadmap / Backlog

## Order of work

The roadmap letters are workstream labels, not an execution sequence. The
foundations below are complete; the remaining plan starts at D:

```text
COMPLETE
A / B / C-software / E
J live-update pilot (subsumed by K1)
G0 transactional control core
G1 public API/SDKs (G1.1–G1.9)
K1 RCU/QSBR -> K2 object/action tables -> K3 classifiers -> K4 packet primitives
  -> K5 metering -> K6 worker-local stats -> K7 routes/next hops

NEXT
D -> F

K8 fragmentation/reassembly: start when a consumer requires it.
H/I hardening: proceed incrementally alongside the sequence.
C-HW: separate hardware/lab program; it does not block software work.
```

K was added later as a home for reusable dataplane resources that did not fit
cleanly under A–I. J was a successful live-table pilot; K1 generalized its
lifetime mechanism. Phase D, F, H, and I are deferred or partial by plan, not
silently skipped. See the phase audit at the top of this document for their
current status.

### Naming map: older roadmap text -> current sections

| older heading | subject | current home |
|---|---|---|
| `Phase G — C++-only control plane` (including its older `G1` "compatible" / `G2` "breaking" variants) | control-plane redesign | §9 **G0** (transactional core) + §14 **G1** (desired-state API and SDKs); the compatible-vs-breaking wire decision now lives in §14.2 |
| `Phase D — ARM64 + portable SIMD` | ARM64 / SIMD / `rte_bpf` | §16 |
| `Phase F — Ops / release automation` | releases / observability | §17 |
| `Phase H — C++23/26 tooling adoption` | language / tooling | §18, plus the retained 2026-09-17 research detail |
| `Phase I — Compile-time invalid-state prevention` | type safety | §19 |
| new `Phase K` | generic dataplane substrate | §10; no older counterpart |
| older `Phase C` items | Linux I/O | software items are complete (worker/lcore decoupling: entry 33); hardware items are parked in §5 |

The benchmark/experiment backlog is retained verbatim at the end of this
document; source comments cite its item numbers.

## Completed phases

### Phase A — DPDK/build modernization (complete as of 2026-09-12)

- [x] DPDK 19.11.4 → 25.11.3 LTS port (commits 3–4 above)
- [x] Verify the rewritten CI workflow actually passes on GitHub Actions
      (both g++ and clang++ jobs green as of commit 13 / run 34700531733)
- [x] Reimplement per-queue PMD stats via xstats — investigated instead of
      implemented; turned out to be unneeded (see known issues above for
      why: no consumer, zero externally-visible impact from the upstream
      removal).
- [x] Audit remaining drivers (`vport.cc`, `pcap.cc`) for latent DPDK 25.11
      API drift beyond what compiled cleanly. `pcap.cc` has zero DPDK API
      surface (libpcap + BESS's own `Packet` only) — no drift risk.
      `vport.cc` touches exactly 4 DPDK EAL calls (`rte_zmalloc`,
      `rte_free`, `rte_malloc_virt2iova`, `rte_prefetch0`); cross-checked
      every call site's argument types/count against the real installed
      `deps/dpdk-25.11.3/install/include/{rte_malloc,rte_prefetch}.h`
      signatures — all match exactly, no drift. Could not live-test
      `vport.cc`'s actual runtime path (it requires `open("/dev/bess")`,
      which needs `core/kmod` loaded — already documented above as
      known-broken/not built in this sandbox, tracked as Phase C, not a
      new finding). Header-level verification is the strongest check
      available here.


### Phase B — Packet/mbuf architecture

End state: stop mirroring `rte_mbuf` byte-for-byte in a C++ packet object.
`PacketHandle` is the transport/ownership representation (`rte_mbuf *`);
`PacketRef` is the only C++ packet-processing wrapper and remains one pointer
wide. BESS's own metadata lives in DPDK's supported mbuf private-data area
instead of a hand-maintained shadow layout. This makes Phase-A-style ABI-drift
bugs structurally impossible rather than merely caught by `static_assert`.

**This is now explicitly staged, not a single commit sequence** — Stage 1
introduced the private-area accessor, Stage 2A introduced the safe
`PacketHandle`/`PacketRef` intermediate and migrated consumers, and Stage 2B
replaced the backing representation. The Stage 2A seam provided the safe,
bisectable state that the original proposal lacked.

Stage 2B completed the two backend boundaries:

- `PacketPool` now sizes and populates native pktmbuf objects with one
  centralized element layout rather than `sizeof(Packet)` elements.
- `PacketRef` now uses native mbuf fields/helpers while PMD RX/TX receives the
  native handle array directly; no per-packet or per-burst wrap/unwrap
  conversion exists at the PMD boundary.

Stage 2C is staged rather than one cutover. Its first substage makes the
payload data-room size a `PacketPool` property; the following sections record
the jumbo/multisegment policy, external-buffer plumbing, and clone semantics.
The default remains the existing 2048-byte BESS payload limit plus
`RTE_PKTMBUF_HEADROOM`.

The benchmark comparison and observed native-API costs are recorded in the
completed Stage 2B section below. Follow-up performance work must preserve
the native representation rather than reintroduce an overlay.

#### Stage 1 — explicit private-area accessor (done, commit 16)

Give `Packet`'s pool-bookkeeping/metadata/scratchpad area (today the
`reserve_` union) an explicit, named type (`bess::BessPacketPrivate`,
`core/packet.h`) reached via DPDK's own documented `rte_mbuf_to_priv()`
instead of a union member that merely happens to sit at the right offset by
construction — **zero layout/ABI change** (pinned by a new
`Packet::CheckPrivLayout()` static_assert alongside the existing
`CheckMbufLayout()`), since BESS's mempools already configure DPDK's
`mbuf_priv_size`/`mbuf_data_room_size` correctly
(`PacketPool::PostPopulate()`, `core/packet_pool.cc`) — this stage only
changes how that byte range is *reached*, not what's in it or where.
Surfaced and fixed one real latent hazard this replaces: `wildcard_match.cc`
computed a metadata field's address via `buf_addr + offset` pointer
arithmetic (`Packet::mt_offset_to_databuf_offset()`, now deleted — it was
the function's only caller), relying on `metadata_` and the packet's data
buffer being part of one contiguous allocation at a fixed relative offset —
the same class of "offset math assumed correct by construction" hazard as
the ABI-drift bugs Phase A found twice already. Fixed to address metadata
fields via `Packet::priv()`/`metadata<T>()` directly. Also deduped two
overlapping `rte_mbuf`-offset-check mechanisms found in the same pass
(`Packet::CheckMbufLayout()` vs. the `check_offset` macro inside
`Packet::CheckSanity()`, `core/packet.cc` — the latter was a strict subset
of the former and dead code besides, never called anywhere in the tree).
Added `core/packet_test.cc` (new file — no gtest coverage of `Packet`
existed before) covering the new `priv()` plumbing's round-trip and field
ordering, plus basic multi-segment (`next_`/`nb_segs_`) chaining, which had
no coverage anywhere either. Added `BM_PacketMetadataAccess` to
`packet_bench.cc` to catch a cost regression in the new accessor path
specifically (sub-nanosecond, no measurable change vs. the other
benchmarks in that file). Verified: `core/all_test` 185/185 (183 + 2 new),
`run_module_tests.py` clean including `test_wildcardmatch_with_metadata`
(the live functional check for the fixed code path), live `bessd -m 0`
smoke-started with no crash (exercises `PacketPool` creation for 262144
packets at real scale; this was the historical Stage 1 `priv()` path).
The `rte_mbuf`-mirroring union and `CheckMbufLayout()` were intentionally
left in that Stage 1 commit and were removed by the completed Stage 2B
cutover.

#### Stage 2A — `PacketHandle`/`PacketRef` seam and consumer migration (done)

Stage 2A landed the storage/processing boundary without changing packet
layout or allocator representation. `PacketHandle` names the stored packet
handle used by batches, rings, queues, ports, and ownership helpers;
`PacketRef` is the pointer-sized, trivially copyable, non-owning view used by
packet-processing code. `PacketBatch::packet()` supplies that view, while
`handles()` keeps native arrays at transport boundaries. Core drivers,
allocators, queues/rings, built-in modules, gate hooks, the sample plugin,
benchmarks, and packet utilities now use the seam. CI run
`35464737427` passed for both g++ and clang++.

The post-Stage-2A baseline below was captured on the development machine with
five repetitions and `--benchmark_min_time=0.5s`; PMD values are mean
throughput in Mpps at burst sizes 1/2/4/8/16/32.

| `packet_bench` benchmark | Mean |
| --- | ---: |
| `BM_PacketAllocFree` | 6.00 ns |
| `BM_PacketAllocFreeBulk` | 34.8 ns |
| `BM_PacketHeadData` | 0.258 ns |
| `BM_PacketAppendTrim` | 2.54 ns |
| `BM_PacketMetadataAccess` | 0.188 ns |
| `BM_BatchForward` | 2.12 ns |

| `pmd_bench` benchmark | 1 | 2 | 4 | 8 | 16 | 32 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BM_PmdNullTx` | 6.79 | 12.87 | 25.07 | 47.83 | 78.65 | 149.01 |
| `BM_PmdNullTxEndToEnd` | 58.40 | 89.88 | 156.55 | 253.75 | 289.30 | 385.26 |
| `BM_PmdRingRoundTrip` | 6.50 | 12.50 | 25.13 | 48.58 | 89.02 | 159.25 |
| `BM_PmdRingRoundTripEndToEnd` | 55.05 | 89.32 | 123.28 | 218.26 | 331.13 | 466.06 |

#### Stage 2B — native `rte_mbuf *` handle and `PacketRef` backend (done)

Stage 2B replaced the legacy overlay with native DPDK pktmbuf storage.
`PacketHandle` is `struct rte_mbuf *`; `PacketBatch` arrays therefore cross
the `rte_eth_{rx,tx}_burst` boundary directly with no wrap/unwrap conversion.
`PacketRef` provides native mbuf processing operations,
`BessPacketPrivate` contains only metadata and scratchpad, and every
PacketPool backend uses one centralized native element-size calculation. The
existing 2048-byte BESS payload limit remains deliberate; jumbo/data-room
changes, external-buffer pool plumbing, clone semantics, and offload work
remain later phases.

The PCAP receive path now drops the already-built chain when a later segment
allocation fails, before dereferencing that segment. The obsolete
overlay-specific chain cast is gone.

Correctness evidence: the native packet layout/ownership tests in
`core/packet_test.cc` pass, and the migrated TCP reconstruction test compiles
against `PacketRef`. The full daemon/module object graph compiles with g++ on
the local DPDK 25.11.3 install; the local static link remains unavailable
because this Arch environment does not ship the transitive static gRPC/Abseil
archives. CI is the authoritative full-link gate.

The packet benchmark comparison below uses median values from the same
five-repetition command as the Stage 2A baseline above. PMD values are mean
throughput in Mpps at burst sizes 1/2/4/8/16/32; every run reported zero drops.

| `packet_bench` benchmark | Stage 2A | Stage 2B | Delta |
| --- | ---: | ---: | ---: |
| `BM_PacketAllocFree` | 6.01 ns | 6.24 ns | +4% |
| `BM_PacketAllocFreeBulk` | 34.7 ns | 107 ns | +208% |
| `BM_PacketHeadData` | 0.257 ns | 0.286 ns | +11% |
| `BM_PacketAppendTrim` | 2.54 ns | 2.74 ns | +8% |
| `BM_PacketMetadataAccess` | 0.188 ns | 0.223 ns | +19% |
| `BM_BatchForward` | 2.12 ns | 2.41 ns | +14% |

| `pmd_bench` benchmark | 1 | 2 | 4 | 8 | 16 | 32 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BM_PmdNullTx` | 6.74 | 13.09 | 25.37 | 48.38 | 84.21 | 147.24 |
| `BM_PmdNullTxEndToEnd` | 54.76 | 83.17 | 134.92 | 178.79 | 211.21 | 259.14 |
| `BM_PmdRingRoundTrip` | 6.36 | 11.90 | 23.75 | 45.01 | 79.71 | 134.41 |
| `BM_PmdRingRoundTripEndToEnd` | 46.10 | 69.32 | 99.96 | 149.24 | 190.22 | 234.01 |

The native packet representation and the Candidate-C performance recovery are
complete. The measured allocation regressions came from replacing BESS's
specialized simple-packet bulk lifecycle—the old hand-optimized raw-mempool
allocation/reset/free paths, including layout-specific x86 SIMD fast paths—
with DPDK's fully general
`rte_pktmbuf_alloc_bulk()`/`rte_pktmbuf_free_bulk()` lifecycle, not from an
intrinsic cost of native `rte_mbuf` storage. Candidate C restores that
specialized lifecycle through native DPDK raw bulk APIs while retaining checked
generic fallback for non-simple ownership cases. No overlay restoration is
planned.

##### Stage 2B final Candidate-C acceptance signoff

The final standardized comparison used A = final Stage 2A (`0d4da18a`), B =
the original native Stage 2B (`493dc520`), and C = the final Candidate-C
implementation in this change.
Each endpoint received ten interleaved observations on pinned CPU 2 with its
SMT sibling offline, `--benchmark_min_time=1.0s`, the same compiler (`g++`,
`-march=native`), and DPDK 25.11.3. The raw captures are archived as
`raw-captures.tar.gz`; `acceptance-summary.json`, `metadata.json`, and
`sha256sums.txt` preserve the compact summary, protocol, and integrity record
under `scratch/phaseb-study/acceptance-final/` on the validation host.

Packet benchmark medians are ns/op:

| Endpoint | A | B | C | A→B | B→C | A→C |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BM_BatchForward` | 2.242 | 2.253 | 2.256 | +0.5% | +0.1% | +0.6% |
| `BM_PacketAllocFree` | 6.534 | 6.427 | 6.490 | -1.6% | +1.0% | -0.7% |
| `BM_PacketAllocFreeBulk` | 38.639 | 105.988 | 70.806 | +174.3% | -33.2% | +83.2% |
| `BM_PacketAppendTrim` | 2.676 | 2.718 | 2.693 | +1.6% | -0.9% | +0.6% |
| `BM_PacketHeadData` | 0.275 | 0.321 | 0.274 | +16.5% | -14.8% | -0.7% |
| `BM_PacketMetadataAccess` | 0.200 | 0.200 | 0.200 | -0.1% | +0.0% | -0.1% |

PMD benchmark medians are ns/burst. EndToEnd rows are synthetic local
allocator/lifecycle paths, not real-NIC throughput:

| Endpoint | Burst | A | B | C | A→B | B→C | A→C |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `BM_PmdNullTx` | 1 | 150.428 | 150.942 | 150.059 | +0.3% | -0.6% | -0.2% |
| `BM_PmdNullTx` | 2 | 153.723 | 155.171 | 154.091 | +0.9% | -0.7% | +0.2% |
| `BM_PmdNullTx` | 4 | 157.281 | 158.638 | 157.463 | +0.9% | -0.7% | +0.1% |
| `BM_PmdNullTx` | 8 | 165.842 | 167.800 | 166.942 | +1.2% | -0.5% | +0.7% |
| `BM_PmdNullTx` | 16 | 190.030 | 191.983 | 189.593 | +1.0% | -1.2% | -0.2% |
| `BM_PmdNullTx` | 32 | 213.639 | 217.075 | 210.785 | +1.6% | -2.9% | -1.3% |
| `BM_PmdNullTxEndToEnd` | 1 | 16.843 | 18.367 | 17.556 | +9.1% | -4.4% | +4.2% |
| `BM_PmdNullTxEndToEnd` | 2 | 22.004 | 24.073 | 23.320 | +9.4% | -3.1% | +6.0% |
| `BM_PmdNullTxEndToEnd` | 4 | 25.761 | 29.249 | 27.675 | +13.5% | -5.4% | +7.4% |
| `BM_PmdNullTxEndToEnd` | 8 | 32.281 | 41.995 | 39.980 | +30.1% | -4.8% | +23.8% |
| `BM_PmdNullTxEndToEnd` | 16 | 55.224 | 73.396 | 77.720 | +32.9% | +5.9% | +40.7% |
| `BM_PmdNullTxEndToEnd` | 32 | 84.665 | 117.453 | 138.863 | +38.7% | +18.2% | +64.0% |
| `BM_PmdRingRoundTrip` | 1 | 150.950 | 155.145 | 150.641 | +2.8% | -2.9% | -0.2% |
| `BM_PmdRingRoundTrip` | 2 | 154.348 | 159.741 | 154.640 | +3.5% | -3.2% | +0.2% |
| `BM_PmdRingRoundTrip` | 4 | 155.374 | 163.956 | 156.787 | +5.5% | -4.4% | +0.9% |
| `BM_PmdRingRoundTrip` | 8 | 162.526 | 178.671 | 163.346 | +9.9% | -8.6% | +0.5% |
| `BM_PmdRingRoundTrip` | 16 | 174.130 | 199.674 | 181.465 | +14.7% | -9.1% | +4.2% |
| `BM_PmdRingRoundTrip` | 32 | 195.215 | 230.095 | 204.927 | +17.9% | -10.9% | +5.0% |
| `BM_PmdRingRoundTripEndToEnd` | 1 | 17.740 | 22.457 | 19.058 | +26.6% | -15.1% | +7.4% |
| `BM_PmdRingRoundTripEndToEnd` | 2 | 21.438 | 29.402 | 23.529 | +37.1% | -20.0% | +9.8% |
| `BM_PmdRingRoundTripEndToEnd` | 4 | 30.373 | 38.171 | 34.177 | +25.7% | -10.5% | +12.5% |
| `BM_PmdRingRoundTripEndToEnd` | 8 | 34.736 | 50.293 | 41.743 | +44.8% | -17.0% | +20.2% |
| `BM_PmdRingRoundTripEndToEnd` | 16 | 47.130 | 83.937 | 73.189 | +78.1% | -12.8% | +55.3% |
| `BM_PmdRingRoundTripEndToEnd` | 32 | 74.644 | 140.722 | 127.380 | +88.5% | -9.5% | +70.7% |

Lifecycle decomposition at burst 32, using Candidate-C's checked/trusted
endpoints, was also run with all three pool modes:

| Pool mode | `A_CurrentChecked` | `B_CurrentTrusted` | `C_NormalChecked` | `D_NormalGeneric` |
| --- | ---: | ---: | ---: | ---: |
| `PlainPacketPool` | 68.970 | 47.977 | 73.362 | 99.323 |
| DPDK hugepages | 66.563 | 43.820 | 66.552 | 91.126 |
| BESS-managed hugepages | 131.761 | 145.568 | 164.310 | 179.515 |

The packet suite and PMD fixtures use `PlainPacketPool` for source-comparable
interleaved A/B/C measurements. The decomposition above supplies the
backend-specific pool comparison; DPDK and BESS hugepage modes were run with
1024 MiB hugepage backing where available.

The result separates cleanly. Native `rte_mbuf *` storage and the transport
boundary are complete. The generic native lifecycle caused the major
`BM_PacketAllocFreeBulk` regression; the checked raw native path recovered
substantial cost, from 105.988 ns to 70.806 ns, but remains 83.2% above A.
Native access and direct PMD transport remain effectively flat. `BM_PmdNullTx`
is within measurement spread across the burst sweep. `BM_PmdRingRoundTrip`
retains +4.2% and +5.0% A→C cost at bursts 16 and 32 because its timed region
also includes post-RX `PacketFreeBulk()`; the earlier split experiments with
free outside timing isolated TX/RX itself as effectively flat. The residual is
a measured fresh-state initialization, ownership-validation, and lifecycle
tradeoff, not “expected DPDK overhead.” Further recovery
would require weakening ownership validation, pruning DPDK fresh-state
semantics, or adding layout-sensitive/vectorized initialization; those choices
were rejected.

Correctness gates passed: g++ and clang++ `-Werror` builds with the repository's
documented local warning exceptions, `core/all_test` (196/196), the focused
packet ownership tests, Python/pybess discovery (129 tests), the complete
module-test runner, all ten benchmark smoke binaries, and
`./build.py --plugin sample_plugin`. Packet ownership coverage retains fresh
and reused packets, mixed pools, multisegment chains, shared references,
indirect clones, external buffers, zero-count calls, and oversized-count
handling. Candidate C is accepted as the final Stage 2B implementation.

The legacy SIMD reset also zeroed the mbuf hash/RSS union as an incidental
consequence of its packed stores. DPDK's raw-reset contract does not reset that
field; BESS has no fresh-packet consumer requiring a zero hash, so Stage 2B
follows DPDK's validity-state semantics rather than preserving that incidental
initialization.

At the Stage 2B boundary, residual Stage 2 scope was explicit: jumbo/
multisegment policy, AF_XDP/vhost external-buffer pool plumbing, clone
semantics, hardware offloads, `MBUF_FAST_FREE`, `PacketBatch::kMaxBurst`
changes, and real-NIC/cross-worker measurements remained future work.
Stage 2C below records the portions now implemented, including the internal
PMD capability and RX MTU/scatter foundation.

#### Stage 2C.1 — variable packet data-room sizing (first substage)

`PacketPool` now accepts a payload data-room size independently of pool
capacity. The value is retained as a pool property, exposed through
`data_room_size()`, and also used by `CreateDefaultPools()`. The centralized
native element-size helper computes:

```
sizeof(struct rte_mbuf) + sizeof(BessPacketPrivate) +
RTE_PKTMBUF_HEADROOM + payload_data_room
```

`PostPopulate()` passes the same room, including
`RTE_PKTMBUF_HEADROOM`, to DPDK's pool-private initializer. The default remains
`SNBUF_DATA`; it is a compatibility default, not a restriction on explicitly
configured pools. Plain and BESS pool population use the actual system page
shift, so small pools still populate their requested capacity.

The `SNBUF_DATA` audit is intentional:

| Use | Classification |
| --- | --- |
| `core/drivers/pmd.cc` MTU validation | Capacity-dependent; consumes usable RX bytes (`rte_pktmbuf_data_room_size(pool->pool()) - RTE_PKTMBUF_HEADROOM`) plus PMD-reported Ethernet frame overhead |
| `core/modules/source.cc` packet-size validation | Capacity-dependent; remains fixed until the jumbo policy substage |
| `core/modules/random_update.cc`, `core/modules/update.cc`, `sample_plugin/modules/sequential_update.cc` | Fixed application-level packet-field offset contract |
| `core/modules/set_metadata.cc` | Fixed application-level packet-field offset contract |

The offset-contract uses are not allocator sizing. They must not be replaced
with a larger pool room without separately changing the module's packet-field
contract. The PMD check now consumes the actual pool room and PMD capabilities.
The source checks are the remaining capacity consumers and are deliberately
left for the jumbo/multisegment decision.

The variable-room before/after gate was recaptured after the initial unpinned
attempt: both `8ab929fd` and the working tree were built with clang++ against
DPDK 25.11.3 and run with `taskset -c 2`, where CPU 2 is a P-core and its SMT
sibling CPU 3 was offline for the runs. Both packet and PMD suites used
`--benchmark_min_time=1.0s`; raw captures are under
`scratch/phaseb-study/stage2c-pinned-baseline/` and
`scratch/phaseb-study/stage2c-pinned-variable-room/`. This gate did not show a
repeatable regression requiring investigation; CPU scaling remained enabled,
so the numbers are protocol-consistent but not a fixed-frequency claim.

#### Stage 2C.2 — jumbo and multisegment policy

Stage 2C supports both jumbo representations:

- A pool configured with `data_room_size` (or the
  `--packet_data_room` default-pool flag) carries a jumbo frame in one native
  mbuf segment when its payload capacity is sufficient.
- `PacketPool::AllocCopy()` falls back to a native mbuf chain when the source
  exceeds one segment. PCAP receive uses this path, so captured packets do not
  need a fixed `SNBUF_DATA` limit.

PMD initialization derives an internal capability object from
`rte_eth_dev_info`. It enables `RTE_ETH_RX_OFFLOAD_SCATTER` only when the
configured MTU plus the effective RX frame overhead exceeds the usable
single-mbuf RX capacity (`rte_pktmbuf_data_room_size(pool->pool()) -
RTE_PKTMBUF_HEADROOM`) and the PMD advertises scatter; an unsupported
geometry, a device minimum/maximum MTU violation, or a PMD without scatter
support is rejected explicitly.
Native `PacketRef` operations remain segment-aware:
prepend operates on the first segment, `tailroom()` reports room in the
segment referenced by the `PacketRef`, and `append()`/`trim()` follow DPDK's
chain-tail behavior when called on a chain head. No overlay-specific jumbo
path was added.

PCAP TX gathers multisegment packets into dynamically sized scratch storage;
`PCAP_SNAPLEN` remains a capture snapshot-size constant, not a TX boundary.
Transmission is limited only by the `int` length accepted by
`PcapHandle::SendPacket()`, and failed or unrepresentable packets are returned
as drops rather than counted as successful sends.

The packet suite covers large single-segment operations, PCAP-sized chains,
partial-chain allocation cleanup, and deep copies of chained bytes. The
`net_ring` PMD benchmark covers chained RX/TX and a large external-backed
packet round trip.

#### Stage 2C.3 — external-buffer plumbing

`PacketPool::AllocExternal()` accepts a caller-managed buffer, IOVA, length,
and `rte_mbuf_ext_shared_info`, validates the DPDK external-buffer contract,
and attaches it with `rte_pktmbuf_attach_extbuf()`. The caller retains
ownership when validation or mbuf allocation fails; after attachment, DPDK's
external-buffer reference count and free callback own the lifetime.

Generic `PacketFree()` and `PacketFreeBulk()` continue to use native DPDK
mbuf release, so the same free paths handle ordinary, indirect, and external
mbufs without a BESS-specific ownership branch. The packet suite exercises
the production allocator and callback behavior, and the `net_ring` PMD
benchmark exercises an external-buffer receive/transmit round trip. AF_XDP
and vhost-specific adapters still require their device integrations; this
substage supplies the common native mbuf plumbing they can consume.

#### Stage 2C.4 — clone semantics

`PacketClone()` is explicitly shallow: it creates independent mbuf headers
that share every payload segment, including external-buffer storage and its
DPDK reference count. BESS private metadata is not copied. Destruction in
either order releases shared storage only after the last owner is freed.

`PacketCopy()` is explicitly deep: it copies all bytes across linear or
chained source segments into independent native mbufs and does not copy BESS
private metadata. Tests cover destruction ordering, chained clones, and
external-buffer callbacks waiting for the final clone.

The combined Stage 2C.2–2C.4 gate was recaptured with clang++ and DPDK
25.11.3 on `taskset -c 2`; CPU 3 was offline during each one-second run and
restored afterward. Packet and PMD benchmark captures are under
`scratch/phaseb-study/stage2c-pinned-jumbo-external-clone/`, with a repeat PMD
capture under
`scratch/phaseb-study/stage2c-pinned-jumbo-external-clone-repeat/`. The packet
ownership suite passed all 21 tests, and the PMD suite passed the existing
null/ring cases plus the multisegment and external-buffer round trips.

Against the pinned variable-room capture, packet benchmark CPU times improved
by 2.6%–18.2%. One PMD `BM_PmdNullTxEndToEnd/16` run exceeded the requested
2% investigation threshold (+2.1%, then +16.0%); a focused pinned rerun
measured 64.0 ns versus the 65.6 ns pinned reference, so the signal was not
repeatable. No regression investigation was triggered. CPU scaling remained
enabled, so these measurements are not a fixed-frequency claim.

#### DPDK-proposal review notes (2026-09-18)

An Opus review of an external DPDK-modernization proposal (see this doc's
"Roadmap / Backlog" intro and the new Phase J below for the full context)
found three things specifically relevant to Stage 2's scope, all verified
against the tree at `705782b3`:

- **The `paddr`/`vaddr` layer was dead code.** The review confirmed that
  `PacketPool::from_paddr()` and `Packet::paddr()`/`vaddr()` had VPort as
  their only consumers. Stage 2B deleted those writers and accessors with
  the overlay, along with the unused `sid`/`index` fields; no strong address
  type was needed.
- **The bulk-reset and PMD casts were genuine blockers.** Stage 2B now uses
  `rte_pktmbuf_alloc_bulk()`/native field stores and passes `PacketHandle`
  arrays directly to PMD RX/TX. The `_mm_store_si128` overlay fast path and
  `reinterpret_cast` conversion boundary are gone.
- **Verdict on "Stage 2 is more important than it first appeared"**
  (the external proposal's headline claim): agree with the conclusion,
  disagree with the reasoning. It framed Stage 2 as "the point BESS
  stops carrying the pre-2018 DPDK memory model forward" — but the
  `kmod`/`VPort` removal already deleted the one subsystem
  (`BessPacketPool`'s self-managed-hugepage/physical-contiguity path's
  only unique consumer) that framing depended on. `--legacy-mem`
  (`core/dpdk.cc:126`) remains, but whether it's droppable is a
  live-hardware question this sandbox cannot answer (no hugepages, no
  NIC) — it is blocked on a test rig, not on Stage 2. What Stage 2
  genuinely unlocks, and the honest argument for its priority: **external
  mbuf buffers** (the real enabler for AF_XDP/vhost zero-copy, see Phase
  C), **per-pool data-room sizing** (jumbo frames, already listed above),
  and **`MBUF_FAST_FREE` eligibility** (see Phase C). Keep Stage 2's
  priority high for those three, not for a memory-model-lineage argument
  the kmod removal already partly resolved.
- **Also verified, and correctly rejected by the proposal itself: don't
  replace BESS metadata with mbuf dynamic fields.** BESS's metadata
  system is a graph-liveness-aware offset allocator; dynfields are a flat
  registry with a shared, tiny (36-byte) budget across every DPDK
  subsystem on the process (already noted in Phase B's own header
  above). Use dynfields only for genuine DPDK-ecosystem contracts (flow
  marks, hardware timestamps) if a future feature needs interop with
  another DPDK subsystem that reads them — not for BESS's own logical
  attributes.

#### Benchmark suite (added 2026-09-12, commit 14)

Correcting an error in this doc's own earlier text (both here and in Phase
H below both used to claim "this repo does not have one yet"): **BESS
already had a `*_bench.cc` Google Benchmark suite** (`utils/checksum_bench.cc`,
`utils/copy_bench.cc`, `utils/cuckoo_map_bench.cc`,
`modules/url_filter_bench.cc`, `traffic_class_bench.cc`) and the
`core/Makefile` already has full `%_bench.cc` build-rule support
(`make benchmarks`) — none of this needed to be built from scratch. What
was missing: `build.py`'s `build_bess()` (what CI actually calls) only ran
`make -C core bessd modules all_test`, never `make ... benchmarks`, so
**this entire pre-existing suite had never been built or run against the
DPDK 25.11 port this whole session**, despite the port touching code
several of these benchmarks depend on (`checksum_bench.cc` in particular,
given commits 9-12's checksum.h correction chain). Verified all 5 by
actually running each one (not just compiling): all pass, no crashes, sane
throughput numbers. `cuckoo_map_bench` looked hung at first under a 30s
timeout with default `--benchmark_min_time` — false alarm, it just has 22
cases up to 4M entries and needs more wall time, not a bug; confirmed by
rerunning with `--benchmark_min_time=0.001s` (all 22 cases complete in
seconds).

Added `core/packet_bench.cc` — the one genuinely new file — covering what
the existing suite didn't: `PacketHandle`/`PacketRef`/`PacketPool`/
`PacketBatch` themselves (`BM_PacketAllocFree`, `BM_PacketAllocFreeBulk`,
`BM_PacketHeadData`, `BM_PacketAppendTrim`, `BM_BatchForward`), using
`PlainPacketPool` (the only pool backend that doesn't need real hugepages,
which this sandbox lacks — see packet_pool.h's own doc comment: "For
standalone benchmarks and unittests"). These are the primitives Phase B
refactored, so they remain the direct regression check.

Fixed the actual gap: added `benchmarks` to `build.py`'s `build_bess()`
target list, and added a "Smoke-test benchmarks" CI step (runs every
`*_bench` binary with a tiny `--benchmark_min_time` — a crash/hang check,
not perf tracking; CI runner variance makes real perf regression
detection unreliable there, that's a local/dedicated-hardware job) so this
gap can't reopen silently.

**What Phase B's benchmark prerequisite still doesn't cover**: PMD-level
forwarding throughput is now covered for the single-worker loopback shape
by `core/pmd_bench.cc` (entry 27 below: `net_null` TX + `net_ring`
round-trip, batch sweep 1-32) — still open: the cross-worker
`PortInc → Queue → PortOut` shape (belongs to the mempool experiment's
own harness, gated on this file plus the `DumpMempool()` fix) and real-NIC
numbers generally. Full Module/Gate/Task dispatch overhead is still
uncovered (no C++-level harness exists for constructing a `Module` +
calling `ProcessBatch()` outside the live daemon — all existing module
testing goes through `bessctl/module_tests/*.py` against a running
`bessd`, not a standalone gtest/benchmark binary).
`traffic_class_bench.cc` already covers scheduler throughput specifically
(`TCWeightedFair`/`TCRoundRobin` scheduling), which covers the
"scheduler throughput" leg of Phase B's requirement in full.


### Phase C — Linux I/O modernization

- [x] `core/kmod` (the legacy out-of-tree VPort kernel module -- `sn_host.c`,
      `sn_netdev.c`, `sn_ethtool.c`, `sndrv.c`, `sn_kernel.h`, its own
      `Makefile`/`install` script) and the `VPort` driver that was its only
      consumer (`core/drivers/vport.cc`/`.h`) were **removed entirely**
      (see the completed-work log), not merely made optional as originally
      proposed here -- upstream `#1056` already documented it as
      known-broken on modern kernels, and it was never built or tested by
      anything in this session's CI/build (`build.py`'s `build_kmod()`
      wasn't in the default `build_all()`/CI path either). Two things it
      owned that other, still-working code actually needed were kept, just
      relocated: `llring.h` (a general-purpose lock-free ring buffer used
      by `Queue`/`DRR` modules and `core/utils/lock_less_queue.h` --
      nothing to do with the kernel module itself) moved to
      `core/utils/llring.h`; `sn_common.h` (the vport/kmod IPC protocol
      structs) had no other consumer once `vport.cc` was gone, so it went
      too. `VPortArg` removed from `protobuf/ports/port_msg.proto`
      (dead once nothing registers a `"vport"` driver); 5 VPort-only
      sample `.bess` configs under `bessctl/conf/` removed (not part of
      any automated test, would have silently stopped working).
      `pybess/test_bess.py`'s `test_create_port` passed `'VPort'` as a
      string to a **mock** gRPC servicer defined in that same test file, so
      the servicer itself needed no change -- but this reasoning missed
      that `pybess/bess.py`'s `create_port()` does
      `getattr(port_msg, driver + 'Arg', EmptyArg)` **before the RPC is
      even sent**, so removing `VPortArg` broke the test client-side. A
      later review caught and fixed this (see completed-work log entries
      23-24) -- left as a cautionary note here since it's a good example
      of "verified the obvious half of a claim, missed the other half."
- [x] **Scope-corrected and substantially descoped (2026-09-18, DPDK-proposal
      review): `PMDPort` already accepts arbitrary DPDK vdevs.**
      `protobuf/ports/port_msg.proto` has `oneof port { port_id | pci |
      vdev }` and `core/drivers/pmd.cc`'s `find_dpdk_vdev()` (via
      `rte_dev_probe()` + `RTE_ETH_FOREACH_MATCHING_DEV`) already
      implements it. `deps/dpdk-25.11.3/install/lib/pkgconfig/libdpdk.pc`
      already links `librte_net_{vhost,tap,af_packet,memif,null,ring}.a`
      under `--whole-archive` -- **zero additional dependency cost** to
      use any of them. Concretely:
      - **vhost-user is already done.**
        `bessctl/conf/port/vhost/vhost.bess` already runs
        `PMDPort(vdev='eth_vhost_...')`. The "keep vhost-user for VMs, but
        first-class it via a modern PMD" framing below described work
        BESS already shipped years ago -- no new driver needed. Unverified
        residual: whether the `eth_vhost` devargs alias still resolves
        under DPDK 25.11 vs. the current `net_vhost` driver name; worth a
        smoke test when a rig exists, not a design question.
      - **TAP / AF_PACKET / memif / null / ring, and switchdev
        representors** (via `...,representor=vf[0-3]` devargs on an
        existing `pci`/`vdev` port) are likewise reachable with **no new
        BESS code** -- this item is a documentation/config-ergonomics
        task, not an engineering project.
      - **AF_XDP is the one real gap, and the baseline is a DPDK build gap
        rather than a BESS port gap.** At the start of this slice, `develop`
        was at `9016d973ec223430b148987ae5b1166a9d9d1452` with DPDK `25.11.3`
        installed. `PMDPortArg.vdev` already reached `rte_dev_probe()` in
        `core/drivers/pmd.cc`, followed by `RTE_ETH_FOREACH_MATCHING_DEV` and
        `rte_eth_dev_info_get()`; no new BESS port class was needed. The
        installed DPDK had no `librte_net_af_xdp.so`,
        `librte_net_af_xdp.a`, or AF_XDP PMD plugin. DPDK's Meson log recorded
        `libxdp` missing from pkg-config, `libbpf` found at 1.7.0,
        `linux/if_xdp.h` present, and `bpf/xsk.h` absent; the driver summary
        was `missing dependency, "libxdp >=1.2.2" and "libbpf"`. This is the
        exact reason the `net_af_xdp` driver was disabled, not an inference
        from the missing installed library.
        This slice adds `libbpf-dev`/`libxdp-dev` to the supported Ubuntu
        24.04 CI/container definitions and makes AF_XDP policy explicit:
        `AF_XDP=auto` is the local default and only reports a disabled
        capability when prerequisites are absent; `AF_XDP=required` is set by
        official CI and the Noble build container and fails if prerequisites
        or the DPDK PMD artifact are missing.
        With Arch `libxdp` 1.6.3 and `libbpf` 1.7.0 installed, the rebuilt
        DPDK produced `install/lib/librte_net_af_xdp.so`,
        `install/lib/librte_net_af_xdp.a`, and the
        `install/lib/dpdk/pmds-26.0/librte_net_af_xdp.so` plugin. Its
        `libdpdk.pc --static --libs` output contains
        `-l:librte_net_af_xdp.a -lxdp -lbpf`, while `ldd` on the shared PMD
        reports `libxdp.so.1` and `libbpf.so.1`.
        The follow-up permission experiment separated the kernel boundary
        from the interface type. This user has `CapEff=0` and
        `kernel.unprivileged_bpf_disabled=2`; the same temporary veth pair
        (`veth-afx0`/`veth-afx1`) failed for an unprivileged BESS daemon at
        `xdp_umem_configure()` with `Operation not permitted`, while a root
        daemon created the same `net_af_xdp` vdev on `veth-afx0` with
        `force_copy=1,mode=skb` and PMDPort creation succeeded. The temporary
        veth pair and both daemons were removed after the experiment. AF_XDP
        therefore needs a privileged daemon or an explicitly granted
        capability/device policy; veth is not a permission-free workaround.
        The existing unprivileged PMDPort path was also exercised through
        pybess with `vdev='net_af_xdp,iface=wlo1'`; the daemon logged the
        same `xdp_umem_configure()` `Operation not permitted` failure,
        surfaced as `rte_eth_rx_queue_setup() failed`. A privileged
        loopback probe attached generic XDP but did not complete port
        creation before the smoke timeout; the test daemon was stopped and
        interfaces were confirmed free of residual XDP programs. This host
        therefore proves PMD discovery, dependency linkage, the permission
        boundary, and the BESS error path, but not packet I/O.
        The static dependency question is distro packaging, not an AF_XDP
        source limitation. Arch ships shared `libxdp.so*` and `libbpf.so*`
        but no `/usr/lib/libxdp.a` or `/usr/lib/libbpf.a`; it also lacks
        several unrelated static system archives needed by a complete BESS
        static link. A disposable Ubuntu 24.04 container with
        `libxdp-dev` 1.4.2-1ubuntu4 and `libbpf-dev` 1:1.3.0-2build2
        shipped `/usr/lib/x86_64-linux-gnu/libxdp.a` and
        `libbpf.a`. Its `pkg-config --static --libs libxdp libbpf` output
        included the transitive `libelf`, `zstd`, `zlib`, and pthread
        flags, and a tiny `gcc -static` program referencing both libraries
        linked successfully (`ldd` reported `not a dynamic executable`).
        Thus the AF_XDP PMD dependencies can be static like the rest of
        DPDK when the distro's development packages provide archives; the
        current Arch host still cannot produce a fully static BESS binary
        without separately sourcing all missing system archives.
        Ownership is compatible with BESS's native packet contract: DPDK's
        zero-copy path overlays UMEM on the RX queue's configured mempool and
        returns ordinary direct `rte_mbuf` objects; copy mode allocates
        ordinary mbufs from that same pool and copies into them. The driver
        has no external-mbuf attachment path. Its TX path accepts same-pool
        direct mbufs in zero-copy mode, copies/frees other mbufs, and always
        follows DPDK's mbuf ownership rules. BESS `PacketRef` is non-owning,
        `PacketFree` delegates to `rte_pktmbuf_free`, and the bulk-free
        helper has a native direct-mbuf fast path with a safe fallback.
        No AF_XDP-specific BESS ownership shim is required. Permanent
        regression coverage is the required-mode DPDK build plus shared/static
        PMD artifact check; a privileged interface smoke is intentionally not
        in CI because XDP attach rights and NIC/kernel support are host-specific.
        A follow-up attempt to run traffic through two temporary veth pairs
        (`veth -> AF_XDP -> BESS -> AF_XDP -> veth`) was stopped before any
        packets were sent. Loading the kernel `pktgen` module succeeded at
        15:01:08, but the host rebooted at 15:04:18 while the two AF_XDP
        ports were being attached/configured. The previous-boot kernel
        journal ends with `afx-out-wire: entered promiscuous mode` at
        15:03:09; it contains no panic/oops trace, `/sys/fs/pstore` is empty,
        and `kdump` is inactive. This is temporal correlation only, not proof
        of root cause; no packet or performance result was collected. Do not
        repeat live AF_XDP/veth traffic on this host until kernel crash
        capture and an isolated test host are available.
        The userspace follow-up used DPDK `testpmd` instead of kernel
        `pktgen`: a `txonly` testpmd AF_XDP port on `tp-in-tx`, a BESS
        `QueueInc -> QueueOut` path between `net_af_xdp0` on `tp-in-bess`
        and `net_af_xdp1` on `tp-out-bess`, and an `rxonly` testpmd AF_XDP
        port on `tp-out-rx`. The testpmd processes and BESS daemon were
        root-owned userspace processes; the only kernel objects were the two
        temporary veth pairs and AF_XDP sockets. Testpmd's default
        155456-mbuf pool did not fit with no hugepages, so the experiment
        used `--total-num-mbufs=8192`.
        The path forwarded real 64-byte packets. Three consecutive five-second
        BESS samples measured 1.945/1.922/1.920 Mpps in and
        1.945/1.922/1.920 Mpps out, or 0.996/0.984/0.983 Gbps, with zero
        BESS-reported drops. The latest testpmd live samples showed
        2.335 Mpps / 1.195 Gbps transmitted and 1.854 Mpps / 0.949 Gbps
        received; testpmd was generating above the steady BESS forwarding
        rate, so those samples are not a synchronized loss measurement.
        The userspace run completed without another reboot; all processes and
        veths were stopped and removed afterward.
      - **No AF_XDP-specific BESS configuration sugar is planned.** AF_XDP
        uses the existing generic `PMDPort.vdev` devargs path; physical
        devices continue to use `pci=...`, while DPDK virtual devices use
        `vdev='net_af_xdp,...'`. PMD-specific options (`iface`, `force_copy`,
        `mode`, busy-poll, UMEM, and future PMD parameters) remain DPDK
        devargs. BESS adds fields only for portable cross-PMD semantics such
        as queue counts, generic MTU, VLAN behavior, loopback, and capability
        reporting.
      - VFIO for physical NICs was already the normal `PMDPort` path
        before this review (`pci=` args) -- nothing new needed there
        either. The net effect of this whole scope correction: this phase
        is mostly a config-ergonomics and one-build-flag-addition task,
        not the ground-up multi-driver effort it read as before.
- [x] **Replaced `PMDPort::Init()`'s hand-rolled descriptor clamping with
      `rte_eth_dev_adjust_nb_rx_tx_desc()`** (2026-09-18, see completed-work
      entry 26 for hash and full verification matrix).
      Original proposal text (DPDK-proposal review, 2026-09-18):
      `core/drivers/pmd.cc` clamps `queue_size[]` against
      `dev_info.rx_desc_lim.nb_min`/`nb_max` and `tx_desc_lim.nb_min`/
      `nb_max` by hand -- but **ignores `nb_align`** (`rte_ethdev.h`,
      "Number of descriptors should be aligned to"), which several PMDs
      enforce and which causes a later `rte_eth_{rx,tx}_queue_setup()`
      failure rather than a silent adjustment.
      `rte_eth_dev_adjust_nb_rx_tx_desc()` is DPDK's own answer and
      handles min/max/align in one call. Net effect: ~36 lines of
      hand-rolled clamping deleted, one latent misconfiguration class
      closed -- same "offset/limit math assumed correct by construction"
      bug family as the two Phase A ABI-drift bugs. Configuration path
      only, no performance implication. Small, low-risk, do this one
      without a design spike.
- [x] **Internal `PmdCapabilities` in `PMDPort`** (completed 2026-09-19,
      DPDK-proposal review). `PMDPort::Init()` now populates this semantic
      object once from `rte_eth_dev_info`; it is not exposed through protobuf.
      The fields are `rx_scatter`, effective `min_mtu`/`max_mtu`,
      `rx_frame_overhead`, `rx_offload_capa`, `tx_offload_capa`, and
      `dev_capa`.
      `PMDPort` validates the configured MTU as an Ethernet frame length
      (`mtu + rx_frame_overhead`) against the default pool's usable
      single-mbuf RX capacity (`rte_pktmbuf_data_room_size(pool->pool()) -
      RTE_PKTMBUF_HEADROOM`): it leaves scatter disabled when the frame fits,
      enables scatter only when needed and advertised, rejects unsupported
      geometry clearly, and rejects device minimum/maximum MTU violations.
      Deterministic coverage lives in `core/drivers/pmd_test.cc`.
      `RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE` remains a hardware/performance gate;
      do not enable it until the direct-packet/refcount/pool preconditions are
      benchmarked on a real NIC after the relevant Phase B work.
      `RTE_ETH_DEV_CAPA_RXQ_SHARE`/MT-lockfree-Tx likewise remains a
      hardware/performance gate; `PortOut` locking is unchanged until a PMD
      and real workload prove the contract.
      No raw capability flags or AF_XDP-specific configuration sugar belongs
      in the protobuf API.
      **Design constraint to record now so it isn't re-litigated later**:
      do **not** globally enable checksum/TSO offload. BESS's
      `IPChecksum`/`L4Checksum` modules conflate two semantics -- *verify
      an incoming packet and route failures* (cannot be replaced by a Tx
      offload) and *produce a correct outgoing checksum* (can be). If Tx
      checksum offload is ever adopted it must be explicit graph
      semantics (a distinct module or mode that zeroes the field and
      populates mbuf offload metadata), so a later module that rewrites the
      header after the offload metadata was prepared is a visible
      graph error rather than silent corruption. Same for TSO/GSO.
- [ ] **Real-NIC AF_XDP zero-copy validation and primary-path policy remain
      hardware-gated.** The PMD build/runtime path and generic `pci=`/`vdev=`
      wiring are complete; the BESS daemon does not add AF_XDP-specific
      protobuf fields. Validate zero-copy and any physical-NIC/container
      default policy only on a suitable NIC/kernel/privilege setup.
- [x] **Decouple `WorkerId` from DPDK's lcore ID; migrate off direct
      `RTE_PER_LCORE(_lcore_id)` writes -- done 2026-09-19, entry 33**
      (`3dc30b0e`): `Worker::Run()` now calls `rte_thread_register()` /
      `rte_thread_unregister()`, the startup log reports WorkerId, CPU and
      DPDK lcore id separately, and the before/after regression this item
      asked for (via `mempool_bench --lcore_mode=bess|register`) found the
      two indistinguishable at production cache settings with identical
      cache occupancy -- i.e. the cache is still in use. Original scoping
      text: **carefully, this is load-bearing, not vestigial** (DPDK-proposal
      review, 2026-09-18). `core/worker.cc`
      writes `RTE_PER_LCORE(_lcore_id) = arg->wid` directly into DPDK's TLS
      and asserts `wid == rte_lcore_id()` immediately after -- i.e. BESS
      today hardcodes `WorkerId == DPDK lcore ID`. **This is not
      vestigial**: `rte_mempool_default_cache(mp, rte_lcore_id())` keys
      the per-core mempool allocator cache on exactly this value, so
      without the write every worker would be `LCORE_ID_ANY` and every
      `Packet` alloc/free would silently bypass the per-core cache -- a
      real, currently-invisible performance dependency. Modern DPDK has a
      public, intended API for this: `rte_thread_register()` lets a
      non-EAL pthread acquire a valid lcore ID (and
      `rte_thread_unregister()` release it) instead of writing the TLS
      variable directly, which is exactly the kind of "reaching into a
      library's internals instead of using its public API" pattern that's
      already bitten this project once (the Phase A `rte_mbuf` ABI-drift
      bugs were the same class of hazard, just for a different DPDK
      internal). If this migrates, decouple the types explicitly
      (`WorkerId`, DPDK lcore ID, and physical CPU ID as three distinct
      things -- `WorkerId` is already a Phase H "adopt now" strong-ID-type
      candidate) and **benchmark mempool cache-hit rate before and after**
      -- don't assume `rte_thread_register()`'s ID allocation behaves
      identically to the current scheme under BESS's actual worker
      topology. Low urgency (nothing is broken today), but worth doing
      before any new DPDK library that also cares about lcore identity
      (QSBR included, see Phase J -- though note QSBR itself doesn't
      depend on this: `rte_rcu_qsbr_thread_register()` takes an arbitrary
      caller-chosen `thread_id`, not an lcore ID, so the two migrations
      are independent and don't need to be sequenced).


### Phase E — Meson cutover — COMPLETE

See the Phase E summary and CI evidence at the top of this document.

### Phase J — Live table updates without stopping the world (done 2026-09-19: entries 35-38)

**Current status:** J's live-update pilot is complete and subsumed by K1. The
`std::atomic<std::shared_ptr>` / `PublishedGeneration` implementation and
backend recommendation described below are historical pilot material, not the
current mechanism. `ExactMatch` uses K1's `bess::rcu::RcuPtr<Generation>`
backed by the runtime `RcuDomain`; `IPLookup` moved further in K7 (entry 80),
from rebuild-and-swap to an in-place `rte_lpm` under the same runtime QSBR.
No parallel J RCU subsystem remains.

Cross-cutting phase, not a natural fit under A–I: touches the control
plane (Phase G), the module command API, and the scheduler loop. Emerged
from an Opus review of an external DPDK-modernization proposal (see the
"Roadmap / Backlog" phases above for where its other findings landed, and
"Rejected" / "Benchmark backlog" below for the rest).

**The problem, as actually measured in this tree** (the external proposal
described this mechanism, and got it wrong in a way that *understated* the
real cost): BESS today cannot update a rule table on a running pipeline at
all. `ModuleBuilder::RunCommand()` (`core/module.cc`) **refuses** any
command not marked `Command::THREAD_SAFE` with `EBUSY` whenever
`Module::HasRunningWorker()` (`core/module.h`) is true; `bessctl`'s
`command_module` (`bessctl/commands.py`) works around that by calling
`pause_all()` before **every** module command -- thread-safe ones
included -- and `resume_all()` after. `pause_all` blocks every worker on
an `eventfd` read (`core/worker.cc`). There are **45 `THREAD_UNSAFE`
commands across 22 module files**, including `ACL::CommandAdd`,
`IPLookup::CommandAdd`/`Delete`, `ExactMatch::CommandAdd`/`Delete`/
`SetRuntimeConfig`, `BPF::CommandAdd`/`Delete`, and `Queue::CommandSetSize`.
Net effect: **adding one ACL rule or one route stops packet processing on
every worker in the process.**

**The mechanism**: replace pause-mutate-resume with build-publish-reclaim
-- construct a replacement table off the dataplane, atomically publish the
pointer (release store), let workers keep running, wait for a grace
period, then destroy the old table.

**Which `RcuDomain` backend to actually build first: C++-native, not
DPDK** (design note added 2026-09-18, answering a direct question).
Real options, in increasing order of "how much you're building yourself":
`std::shared_mutex` (not RCU at all, a reader-writer lock -- every read
pays a real lock even with zero writer activity, strictly worse than any
RCU-style approach for this access pattern, mentioned only as the naive
baseline); `std::atomic<std::shared_ptr<T>>` ("RCU via refcounting" --
`std::atomic_load`/`_store` on a `shared_ptr`, reclamation is automatic
because the refcount *is* the grace-period tracking, at the cost of a
real atomic op per access); a hand-rolled epoch-based scheme with
`std::atomic` (reimplementing QSBR's algorithm yourself: readers store a
relaxed/release epoch counter once per loop iteration, writers defer
freeing until all readers have advanced past the retirement epoch --
same performance ceiling as DPDK's QSBR, but every memory-ordering detail
is now this project's problem); `rte_rcu_qsbr` (the same algorithm as
the hand-rolled version, already written, already tested in a networking
context, and `librte_rcu.a` is **already linked into `bessd`** -- no new
dependency, reader cost is one `rte_rcu_qsbr_quiescent()` store per
`Scheduler::ScheduleLoop()` iteration); and C++26 `std::rcu`/hazard
pointers (not production-ready anywhere yet, per Phase H -- the eventual
target, not a near-term option).

**Historical recommendation (superseded by K1): prototype the first backend as
`std::atomic<std::shared_ptr<T>>`, not the hand-rolled epoch scheme and
not `rte_rcu_qsbr` yet.** Two reasons, both concrete rather than
theoretical: (1) this session already found a real, hard-to-reproduce
concurrency bug in this exact codebase's hand-rolled synchronization
(`worker.cc`/`all_tcs_`, commits 6-8) -- a live argument against adding a
*second* bespoke concurrency primitive when a well-tested one exists, and
`shared_ptr`'s refcounting needs no separate "prove the grace period
elapsed" logic to get right at all, unlike either epoch-based option; (2)
BESS processes packets in batches of `PacketBatch::kMaxBurst = 32`, not
one at a time -- if the RCU-protected read happens once per
`ProcessBatch()` call (grab a stable table reference for the whole
batch, not once per packet), the atomic refcount cost amortizes over 32
packets, meaningfully weakening the usual "shared_ptr is too slow for
RCU" argument for BESS's specific access pattern. Phase J's own
acceptance criterion is explicitly capability, not a `*_bench.cc` number
-- so the honest performance bar to clear here is low. Swap the backend
to `rte_rcu_qsbr` behind the same `RcuDomain` interface later only if
profiling actually shows the refcount cost matters, as a measurement,
not an assumption. **Caveat if that swap ever happens**: `rte_rcu_qsbr`'s
writer side would need the control-plane thread (handling gRPC commands,
not currently EAL-registered) to either call `rte_thread_register()`
once at startup or have a worker perform the actual reclaim on the
control plane's behalf via a deferred/queued mechanism -- a real design
detail to work out then, not automatic.

**Independent of the `WorkerId`/lcore-ID migration** (Phase C, above):
`rte_rcu_qsbr_thread_register()` takes a caller-chosen `thread_id`, not an
lcore ID -- BESS can pass `wid` directly, today, with no prerequisite.

**Scope discipline -- do exactly one pilot first.** `IPLookup` is the best
candidate: its table is already an opaque `rte_lpm*` behind a single
pointer, its three mutating commands are all `THREAD_UNSAFE`, the
rebuild-and-swap cost is bounded, and `rte_fib` (Phase D, above) has
native RCU support if the table migrates there anyway. `ExactMatch` is the
natural second. Only after two modules work should this generalize into a
`Module`-level contract. *(Status: complete as a pilot. `IPLookup` (entry 35)
and `ExactMatch` (entry 36, plus review-follow-up fixes `a0688fcf`) publish
generations instead of mutating live tables. The pilot's
`bess::utils::PublishedGeneration` (entry 37) was later superseded by K1:
current code uses `bess::rcu::RcuPtr` backed by the runtime `RcuDomain`. The
capability is reachable through the normal CLI, which pauses only for commands
the daemon reports as not thread-safe (entry 38). Deliberately out of scope:
RCU-swapping the `ModuleGraph`/traffic-class tree or removing the user-supplied
`ARG_TYPE` from `command module`.)* Explicitly **not** in scope for the first pass:
RCU-swapping the `ModuleGraph`, gate adjacency, or the traffic-class tree
-- those are Phase G/H territory (live reconfiguration), not this phase's
narrower table-update goal.

**Stated non-goal, so it isn't over-claimed later:** this would **not**
have prevented any bug in this session's log. The `worker.cc`/`all_tcs_`
defects (commits 6-8, see completed-work log above) are a writer-writer
race on an unsynchronized global map during concurrent teardown plus a
thread-lifetime bug; QSBR protects readers from writers and needs its own
writer serialization. Phase I's existing non-goal note on those bugs
applies here unchanged -- this is a capability improvement for
control-plane table updates, not a concurrency-bug-prevention mechanism.

**Judge this by the right metric.** This is a *capability* change (update
rules on a live pipeline), not a throughput change -- it will not move any
number in `core/*_bench.cc`. The acceptance test is a live one: drive a
`Source → IPLookup → Sink` pipeline at a steady rate while adding/removing
routes, and show zero packet loss and zero throughput dip across the
update, versus today's full stop.

---


## 9. Phase G0 — C++ transactional control-plane core — COMPLETE

**Status: done.** Landed as seven reviewed commits (entries 41-49):

| commit | what |
|---|---|
| 1 | `ControlPlane` extracted from the gRPC service; handlers are adapters; one error model; service lock gone |
| 2a/2b/2c | `RuntimeState` owns ports, modules, traffic classes and workers; no destructor mutates a registry |
| 3 | `PipelineSpec` (desired state), deterministic `PipelineSnapshot`, side-effect-free `ValidatePipeline()` |
| 4 | deterministic `Diff()` and the dependency-ordered planner (typed operations, three phases) |
| 5 | transaction engine (prepare/commit/retire/abort), generation, optimistic concurrency, reversibility gate |
| 6 | a complete pipeline applied from C++ end to end, including "a failed commit keeps the active pipeline" |
| 7 | failure injection over every operation of a real plan, leak/queue/orphan assertions, phase timings |

**Closure follow-up (`5fc0ee2a`, entry 50; `20d9fe2a`, entry 52)** — four
correctness gaps found in review of the finished code, all about semantics
rather than structure (the fourth: a refused reparent destroyed the class it
was moving — see the last bullet):

- **generation coherence**: legacy structural mutations advance the same
  generation as `ApplyPipeline()`, so a stale writer is detected no matter which
  path changed the runtime;
- **traffic-class fidelity**: the snapshot carries the full spec semantics
  (resource, limit, burst, priority, share) and the diff classifies parameter
  changes as `kUpdateParams` (applied in place, undoable) instead of calling
  them unchanged;
- **retire contract**: retirement preconditions are proven before the commit,
  and a retire failure is reported as a failure — an ordinary successful apply
  never claims a pipeline that does not exist;
- **reparent ownership**: `AttachExistingTcLocked()` never destroys the class it
  attaches, so a refused move reattaches it where it was; attachment
  constraints are validated up front, and `Diff()` no longer mistakes a
  scheduler's internal `!default_rr_*` wrapper for a desired parent.

What G0 deliberately did **not** do, and where it lands instead:

- **metadata layout validation** stays in `Prepare()`: a module's attributes only
  exist once the module instance exists (`Module::AddMetadataAttr` runs in its
  `Init`), so it needs the stageable metadata layout described above;
- **transactional replacement** (port reconfiguration, module rebuild,
  traffic-class policy change) is refused with `kUnsupportedTransaction` rather
  than attempted -- correct refusal beats false atomicity;
- **RCU/QSBR** was left to K1: at G0's landing, structural transactions kept
  `RuntimeState` unique and quiesced during mutation. K1 is now complete and
  migrated the J pilot tables to `RcuPtr`/`RcuDomain`; the whole `ModuleGraph`
  remains outside RCU.
- **the public desired-state API** is G1's job: `ApplyPipeline()` is C++-internal,
  and the RPC surface still exposes the legacy imperative calls (now thin
  adapters over one-operation transactions).

This was the next major architecture surgery when the plan was written; G0 is
now complete. See the current order of work above for the active sequence.

The goal is **not** "make every client C++".

The goal is:

> BESS-specific validation, planning, resource ordering, pause/RCU decisions,
> rollback, generation management, and commit semantics live in C++ inside
> `bessd`. Go/C++/other SDKs are thin typed bindings.

Current BESS exposes many imperative RPCs:

```text
CreatePort
CreateModule
ConnectModules
AddWorker
AddTc
...
```

and explicit pause/resume operations, so the client is an orchestration engine
and can reach partial states like:

```text
CreatePort A       ✓
CreatePort B       ✓
CreateModule X     ✓
CreateModule Y     ✗
---------------------
client must somehow repair partial state
```

The invariant G0 establishes:

> The daemon owns resource dependency ordering and transaction semantics. A
> client describes the requested state or transaction; it never performs BESS
> rollback itself.

Target shape:

```text
gRPC / future Go SDK / future C++ SDK
                 │
                 ▼
          protocol adapters
                 │
                 ▼
        C++ ControlPlane
                 │
      ┌──────────┼───────────┐
      │          │           │
   Validate     Diff        Plan
                             │
                             ▼
                    Transaction engine
                             │
                   Prepare → Commit
                             │
                         Rollback
                             │
                             ▼
                       RuntimeState
                             │
                             ▼
                         dataplane
```

Baseline for the work: `e8c8e17684115e71ff9727134b5eb6e346db175b`.

This is an architectural rewrite. Do not preserve the current RPC-handler-centric
control architecture merely for compatibility: at the end of G0, `core/bessctl.cc`
primarily translates protobuf requests/responses and no longer owns BESS
resource lifecycle semantics.

### 9.1 Extract a real ControlPlane subsystem

`core/bessctl.cc` should stop being both:

- gRPC adapter; and
- BESS control business logic.

Suggested tree (logical boundaries matter more than exact filenames; do not
over-fragment tiny files to match it):

```text
core/control/
    control_plane.{h,cc}
    runtime_state.{h,cc}
    pipeline_spec.{h,cc}
    pipeline_snapshot.{h,cc}
    pipeline_validator.{h,cc}
    pipeline_diff.{h,cc}
    pipeline_plan.{h,cc}
    transaction.{h,cc}
    control_error.h
```

Use C++23 where it improves the control plane — in particular
`std::expected`. The internal C++ layer must not require callers to inspect
protobuf `Error` messages:

```cpp
struct ControlError {
  int code;
  std::string message;
  std::string object;
  std::string field;
};

template <typename T>
using ControlResult = std::expected<T, ControlError>;
```

One internal error model, with codes such as:

```cpp
enum class ControlErrorCode {
  InvalidArgument,
  NotFound,
  AlreadyExists,
  Conflict,
  ResourceBusy,
  UnsupportedTransaction,
  ResourceFailure,
  Internal,
};
```

It may preserve an `errno` where useful; the RPC adapters translate it to the
existing protobuf error fields for now. Do not propagate random combinations of
`errno`, protobuf errors, `CommandResponse`, `LOG(ERROR)` and `nullptr` through
the new control layer.

Consequences for the RPC layer:

- handlers become thin adapters: protobuf request → C++ spec/request →
  `ControlPlane` call → protobuf response;
- handlers never call other handlers — composition moves into `ControlPlane`
  (this is what lets the service drop its `std::recursive_mutex` for a plain
  single-writer lock owned by the control plane);
- `ResetAll()` becomes one C++ operation (`ControlPlane::Reset()`, or
  `ApplyPipeline(empty_pipeline)` if the semantics match), not an internal
  fan-out over other RPCs;
- legacy imperative RPCs stay, but each becomes a **one-operation transaction**
  (validate → apply → generation bump), so old clients inherit the new internal
  correctness;
- `ApplyPipeline()` and `GetPipeline()` exist in C++ first and do not need to be
  public gRPC yet — tests call them directly.

```cpp
class ControlPlane {
 public:
  ControlResult<ValidatedPipeline> Validate(const PipelineSpec &desired) const;
  PipelineDiff Diff(const PipelineSnapshot &current, const ValidatedPipeline &desired);
  PipelinePlan Plan(...);

  ControlResult<ApplyResult> ApplyPipeline(const PipelineSpec &desired,
                                           const ApplyOptions &options);
  PipelineSnapshot GetPipeline() const;
};
```

For G0, one control-plane writer at a time is entirely acceptable; do not try to
make multiple concurrent writers lock-free.

Transaction logging carries a transaction ID for diagnostics (never per packet):

```text
tx=128 generation=42 desired_objects=17
tx=128 validated / prepared / pause_workers / commit
tx=128 generation=43
tx=128 retire complete
tx=129 prepare failed object=port:p0 ...
tx=129 aborted active_generation=43
```

Add introspection sufficient to inspect current generation, last successful
transaction, last failed transaction, and current resource counts. This can
start as C++/log/test-visible; the external telemetry API is not G0.

### 9.2 RuntimeState: explicit ownership of mutable instance state

Two fundamentally different kinds of global state must be separated.

**Keep process-global type registries** — these are registration metadata
describing available types, not per-pipeline mutable runtime state:

```text
ModuleBuilder::all_module_builders()
PortBuilder::all_port_builders()
GateHookBuilder::all_gate_hook_builders()
ResumeHook registrations
```

**Remove mutable instance registries from builder/global ownership.** Today
runtime state is spread across statics/globals:

```text
ModuleGraph::all_modules_
ModuleGraph::tasks_
PortBuilder::all_ports_
TrafficClassBuilder::all_tcs_
workers[]
worker_threads[]
num_workers
orphan_tcs
```

That shape makes staging, snapshotting, testing and transactions unnecessarily
difficult. Introduce an explicit runtime-state owner:

```text
RuntimeState
  ├── ModuleRegistry          (module instances, graph connectivity, task membership)
  ├── PortRegistry            (port instances)
  ├── TrafficClassRegistry    (TC instances / hierarchy)
  ├── WorkerManager           (workers, worker threads)
  └── generation
```

The important property is: **mutable instance state has an owner**. Do not create
a new collection of unrelated singleton managers that merely rename today's
globals.

Ownership rules:

- use RAII and `std::unique_ptr<T>` for control-plane ownership;
- do not introduce `shared_ptr` into the packet path;
- raw pointers remain reasonable as non-owning dataplane references whose
  lifetime is guaranteed by the active runtime generation;
- the owner removes an object from its registry; **a destructor must not mutate
  a global registry** (`TrafficClass` destruction currently mutates
  `TrafficClassBuilder::all_tcs_` via destructor callbacks — that pattern is
  hostile to transactions and has already contributed to concurrency problems,
  and it must go with the introduction of `TrafficClassRegistry`);
- `WorkerManager` owns worker lifecycle behind one explicit manager
  (`Add`/`Remove`/`Get`/`PauseAll`/`ResumeAll`/`AnyRunning`), internally free to
  keep fixed-size `std::array` storage; the public global `workers[]` must not
  remain the architectural API. Packet/runtime code that needs its current
  worker keeps using the existing worker/TLS mechanisms — this is about
  management ownership, not new packet-path lookups;
- modules resolve mutable runtime objects during **initialization** through a
  narrow context (`ModuleInitContext` with `ports()`, `traffic_classes()`, …, or
  `Module::runtime()`), not through `PortBuilder::all_ports()`-style globals.
  Never pass `RuntimeState` through packet-processing calls — this is
  control/initialization context, not packet-path context;
- `ModuleGraph` splits its responsibilities (runtime module registry, topology,
  task membership, gate-ID computation, task-graph propagation) as needed, but
  the requirement is only that **one active `RuntimeState` clearly owns module
  lifetime and graph state**;
- graph recomputation (`UpdateTaskGraph`, `SetUniqueGateIdx`, `ConfigureTasks`,
  `changes_made_`) operates on the candidate/active runtime object explicitly
  (`runtime.graph().Recompute()`), never through process-global dirty flags, and
  any recomputation failure happens **before** publication;
- `Module::RegisterTask()` must stop being a hidden global side effect: module
  task creation, TC creation, orphan registration and worker attachment get
  explicit ownership and rollback behavior (ideal direction: module owns the
  `Task`, the runtime/TC registry owns the scheduling node, the transaction
  attaches scheduling state);
- `Port::AcquireQueues()` / `Port::ReleaseQueues()` get explicit rollback
  correctness: a failed module init or transaction rollback must never leave
  `users[dir][qid]` pointing at a dead module.

### 9.3 PipelineSpec / desired-state IR

Introduce an internal desired-state representation for structural BESS
configuration. Protobuf is not the in-process domain model.

```cpp
struct PortSpec {
  std::string name;
  std::string driver;
  uint16_t num_rx_queues;
  uint16_t num_tx_queues;
  size_t rx_queue_size;
  size_t tx_queue_size;
  google::protobuf::Any driver_arg;
  Port::Conf conf;
};

struct ModuleSpec {
  std::string name;
  std::string mclass;
  google::protobuf::Any arg;
};

struct ConnectionSpec {
  std::string upstream;
  gate_idx_t ogate;
  std::string downstream;
  gate_idx_t igate;
  bool skip_default_hooks;
};

struct WorkerSpec {
  int wid;
  std::optional<int> core;  // unset: automatic (D-123)
  std::string scheduler;
};

struct PipelineSpec {
  std::vector<PortSpec> ports;
  std::vector<ModuleSpec> modules;
  std::vector<ConnectionSpec> connections;
  std::vector<WorkerSpec> workers;
  std::vector<TrafficClassSpec> traffic_classes;
};
```

The TC representation must capture hierarchy cleanly — prefer explicit parent
references or a tree over duplicating today's awkward mutation RPC model.

Naming rule: `PipelineSpec` requires **explicit stable names**. Legacy
`CreateModule(name="")` may still generate a name; desired state may not, because
diff, reapply, idempotency, diagnostics and generation comparisons all depend on
desired-state identity.

G0 does not invent APIs for K-subsystem resources that do not exist yet.

### 9.4 PipelineSnapshot

The active runtime must serialize into a deterministic structural snapshot
describing ports, modules, connections, workers, traffic classes and generation:

```cpp
PipelineSnapshot ControlPlane::Snapshot() const;
```

Rules:

- no transient statistics;
- no worker paused/running transitions as desired-state config unless
  deliberately justified;
- stable ordering; no pointer addresses; no unordered-map iteration order
  leaking into output; normalized defaults.

It is the basis for `GetPipeline`, diffing, tests and future SDK introspection.
A successful apply must normalize back to the requested desired state:

```text
Apply(A)
GetPipeline()
normalize(result) == normalize(A)
```

### 9.5 Validation must be side-effect free

```cpp
ControlResult<ValidatedPipeline> Validate(const PipelineSpec &desired) const;
```

Validation must not create a PMD, allocate a live module, attach a worker,
connect gates, acquire port queues, mutate metadata allocation, or modify
scheduler trees. At minimum it checks:

- **Names** — non-empty where required; unique ports, modules and traffic
  classes; valid worker IDs.
- **Types** — port driver exists; module class exists; scheduler name supported.
- **References** — module connection endpoints exist; TC parent exists; leaf
  module exists; worker reference exists; explicit port/module relationships
  resolve.
- **Gates** — ogate exists for the upstream class; igate exists for the
  downstream class; no conflicting output-gate connection; indices fit BESS
  limits.
- **Workers** — `wid < Worker::kMaxWorkers`; CPU exists; duplicate cores handled
  per BESS policy; scheduler value valid.
- **Traffic classes** — policy, required policy arguments, parent compatibility,
  hierarchy cycles, leaf task references, worker/root constraints.
- **Port shape** — generic queue counts/sizes validated before driver creation.

Driver-specific checks that genuinely require invoking a driver happen in
`Prepare()`; do not pretend those are pure validation.

**Metadata layout is part of validation.** Module metadata constraints are a
pipeline-wide dependency, and a transaction must not discover metadata
incompatibility after half the graph is committed: build a candidate metadata
layout from the desired graph, validate it, and never mutate
`bess::metadata::default_pipeline` during validation. Candidate metadata state
must be stageable for side-effect-free validation to be possible at all.

> **Status (G0 commit 3):** the structural validator landed and is pure, but
> metadata layout validation is *not* in it yet, and that is a real boundary
> rather than an omission: a module's attributes only exist once a module
> instance exists, because `Module::AddMetadataAttr()` runs inside the module's
> own `Init()`. Deciding metadata compatibility without instantiating anything
> therefore requires the candidate/staged metadata layout that section 9.2
> calls for — so metadata validation lands with `Prepare()` (commit 5), where
> candidate modules exist, and the same rule as driver-specific checks applies:
> never claim a check is pure when it is not.

### 9.6 Diff and planner

```cpp
PipelineDiff Diff(const PipelineSnapshot &current,
                  const ValidatedPipeline &desired);
```

Classify changes deterministically: ports (create/remove/replace/update/unchanged),
modules (create/remove/replace/unchanged), connections
(connect/disconnect/unchanged), workers (add/remove/replace-move/unchanged),
traffic classes (create/remove/update/reparent/unchanged). No pointer equality;
normalize config before diffing so default-equivalent states do not churn. A
re-apply of identical desired state produces an empty diff, does not stop
workers and does not increment the generation.

The planner turns a validated diff into an explicit dependency-ordered plan — not
`for (...) CreateWhatever()`:

```text
PrepareCreatePort(p0)
PrepareCreateModule(src)
Disconnect old connections
Connect src → out
Attach tasks / traffic classes
Retire removed modules
Retire removed ports
```

Ordering constraints to encode intentionally:

```text
port before PortInc/PortOut Init
module before connection
connection before graph propagation
module task before leaf TC attachment
worker before attaching scheduler root
module releases port queues before port destruction
TC/task references detached before module destruction
```

The plan is a real, inspectable data structure:

```cpp
using PlanOperation = std::variant<
    CreatePortOp, RemovePortOp, UpdatePortOp,
    CreateModuleOp, RemoveModuleOp,
    ConnectOp, DisconnectOp,
    AddWorkerOp, RemoveWorkerOp,
    CreateTcOp, RemoveTcOp, ReparentTcOp>;

struct PipelinePlan {
  uint64_t based_on_generation;
  std::vector<PlanOperation> prepare_ops;
  std::vector<PlanOperation> commit_ops;
  std::vector<PlanOperation> retire_ops;
};
```

Typed operations (or virtual operation objects) are required over
`std::vector<std::function<void()>>`: they can be inspected, tested, logged,
serialized later, and reasoned about during rollback.

### 9.7 Apply semantics and the transaction engine

```text
PipelineSpec
    │
    ▼
Normalize → Validate → Diff(current, desired) → Plan ordered operations
    │
    ▼
Prepare   (allocate/create resources, reversible setup)
    │
    ▼
Commit    (minimal quiesced window) → publish new generation/state
    │
    ▼
Retire old state
```

State machine:

```text
Created → Validated → Prepared → Committing → Committed → Retired
   failure at any stage  → Abort
   failure while committing → Rollback
```

```cpp
class Transaction {
 public:
  ControlResult<void> Prepare();
  ControlResult<uint64_t> Commit();
  void Abort() noexcept;
};
```

**Quiescence is the engine's decision, not the client's.** Structural graph
mutation currently requires pausing workers; that stays, but the contract is not
"client calls `PauseAll`". Prepare as much as possible while workers run, then:

```text
pause required workers / all workers
apply structural transition
recompute graph/scheduler metadata
publish
resume
```

Model the requirement explicitly (`enum class Quiescence { None, Workers }`) and
do not pause blindly for every future transaction — K1/K2/K3 will publish many
dataplane-state transactions without structural pause.

**Phase J must not regress:** a module/gate-hook command marked
`CommandInfo.thread_safe` may still run without a global pause. Structural
pipeline transactions are a different thing from thread-safe module table
updates.

**Preparation versus commit.** Expensive reversible setup (parse arguments,
allocate ordinary memory, build candidate metadata plan, construct pure graph
description, instantiate stageable resources) happens before the pause; the
commit window installs resources, connects the graph, switches scheduler
relationships, publishes the generation and resumes. Record
`validation_us` / `prepare_us` / `paused_commit_us` / `retire_us` at least in
debug/test instrumentation — this will matter later.

**Retirement is a contract, not a best effort.** A successful apply must leave
exactly the desired state, so retire preconditions are proven *before* the
commit — a plan that would remove a port still in use by a surviving module, or
a worker still running a surviving module's tasks, is refused with
`kUnsupportedTransaction` and the offending object named. If a retire step still
fails, the commit has already happened: the generation is bumped (the state did
change) and the caller gets `kResourceFailure` saying the pipeline was committed
but retirement failed. Returning ordinary success there would claim a pipeline
that does not exist.

**Atomicity is not a lie to be told.** For accepted transactions, the target is:
if the transaction returns failure, the previous logical runtime remains active.
External resources can defeat this, so the planner must classify reversibility:

```cpp
enum class Reversibility {
  Reversible,
  RequiresDestructiveCommit,
  UnsupportedTransactionally,
};
```

If an operation cannot currently be made safely reversible (e.g. replacing a
physical device that cannot be opened twice), **reject the transactional plan**
rather than attempting it and hoping rollback works. Correct refusal is better
than false atomicity; §9.9 records which operations stay non-transactional.

**K1 seam, not K1.** G0 leaves a clean seam for RCU but implemented no
half-baked RCU: structural transactions may pause workers, `RuntimeState`
stays unique and quiesced during mutation, and no attempt is made to RCU-swap
the whole `ModuleGraph`, `WorkerManager` or scheduler tree. At G0's landing,
`IPLookup` and `ExactMatch` still used the immutable `PublishedGeneration`
pilot; K1 later generalized that mechanism, and current code uses
`bess::rcu::RcuPtr` backed by `RcuDomain`.

### 9.8 Generations, optimistic concurrency, and the transaction contract

```cpp
using Generation = uint64_t;
```

Generation starts at a deterministic initial value and increments exactly once
per successful state-changing operation. It does not increment for reads,
validation, planning, failed transactions, worker pause/resume or a no-op
apply.

**Both control paths share the sequence.** While the legacy RPC surface is still
live, every public structural mutation (ports, modules, connections, workers,
traffic classes, and `Reset()` as one operation) bumps once on success, and the
`*Locked()` primitives never bump — so `ApplyPipeline()` still bumps exactly
once for a whole multi-operation transaction. Without this, a legacy
`CreateModule` would change the runtime while the generation stood still, and a
stale `ApplyPipeline(expected_generation=...)` would be accepted.

```text
generation 12 --Apply success--> 13
generation 12 --Apply failure--> 12
```

Requests carry an optional expected generation, internally now and publicly
later:

```cpp
struct ApplyOptions {
  std::optional<uint64_t> expected_generation;
};
```

`current = 42, expected = 41` returns a **conflict before any side effect** — a
distinct error, not hidden as generic `EINVAL`.

Transaction contract, publicly visible eventually:

```text
SUCCESS
    requested generation/state is active

VALIDATION_FAILED
    active state unchanged

PREPARE_FAILED
    active state unchanged
    staged resources released

COMMIT_FAILED
    previous active state retained/restored where contractually possible
```

Irreversible external-resource operations are modeled explicitly and kept few
and late in the plan.

### 9.9 Tests, failure injection and acceptance gates

Add substantial control-plane tests (`core/control/control_plane_test.cc` or
several focused tests) covering:

- empty → pipeline (worker, ports, modules, connections, TCs) and the final
  snapshot;
- pipeline → empty (all resources removed cleanly);
- pipeline A → pipeline B (module add/remove, connection change, worker change,
  TC change);
- no-op apply `A → A`: no mutation, no pause, no generation change;
- validation failure and prepare failure: zero runtime change;
- commit failure: rollback to the exact previous snapshot;
- stale expected generation: fail before mutation;
- concurrent callers: writer serialization, generation ordering, no mixed state.

Failure injection is mandatory — correctness cannot be established from
successful applies. Provide test-only hooks or fake resources (no
environment-variable behavior in production) and inject failure after port
creation, module creation, second module creation, connection, worker creation,
TC creation, task attachment, and at a commit midpoint. After each injection
assert: generation unchanged, snapshot equals the original, and **no** leaked
module, port, TC, worker thread, acquired queue or orphan task.

Test-only resource types (`TestPort`, `TestModule`) with configurable `Init`
success/failure and recorded `DeInit` allow transaction tests without DPDK PMDs;
real null/ring PMDs appear in integration smoke tests only after unit semantics
are proven.

Add at least one process/integration test proving the active pipeline survives a
failed transaction: `Source → Measure/Sink` running on a worker, apply a new or
invalid pipeline while traffic runs, and require the old graph to remain usable
(bounded traffic pause is acceptable; a partially replaced or disconnected graph
is not).

Run the new control tests under ASan/UBSan and specifically look for leaked
modules/tasks, double destruction, stale port-queue users, TC double deletes,
detached worker threads and use-after-free after rollback.

The work is not complete until every one of these holds:

```text
[ ] invalid PipelineSpec produces no side effects
[ ] prepare failure produces no active-state change
[ ] failure at every tested commit operation rolls back
[ ] generation changes once per successful transaction
[ ] generation does not change on failure
[ ] generation does not change on no-op Apply
[ ] stale expected generation returns conflict
[ ] concurrent writers cannot interleave state
[ ] old pipeline remains valid after failed replacement
[ ] successful Apply snapshot equals desired normalized state
[ ] Apply(desired) twice is idempotent
[ ] ResetAll is implemented through ControlPlane, not RPC-to-RPC calls
[ ] RPC service no longer needs recursive locking
[ ] mutable module/port/TC ownership is no longer hidden in builder globals
[ ] failed module creation releases tasks/TCs/port queues
[ ] failed port creation does not enter active registry
[ ] worker creation/destruction rollback leaves no joinable/leaked thread
[ ] structural commit pauses workers internally when required
[ ] packet hot path contains no new transaction overhead
```

### 9.10 Performance and pause-time discipline

A committed transaction must cost nothing per packet: no transaction locks,
protobuf, planner state, `std::expected`, registry maps, `shared_ptr` or
generation bookkeeping inside `ProcessBatch()`. The packet path keeps
dereferencing ordinary stable runtime pointers. Run at minimum `packet_bench`,
`pmd_bench`, `ring_bench` smoke and `traffic_class_bench` smoke; a repeatable
>2% hot-path regression requires investigation.

Structural transactions may pause workers, so make pause duration observable now
(no premature optimization): a harness measuring no-op apply, a small graph
update and a larger synthetic graph update, keeping validation/planning/prepare
before the pause and retirement after resume where safe.

### 9.11 Source organization and commit structure

Update Meson cleanly: add the new control sources explicitly (no globbing, no
compatibility make files, no `build.py` revival), and make all new tests
first-class Meson tests.

The work lands as several reviewed commits under one roadmap item:

```text
1. Extract ControlPlane         — move mutation/read business logic out of
                                  BESSControlImpl; RPCs delegate; no behavior change
2. Explicit RuntimeState        — runtime-owned module/port/worker/TC managers;
                                  remove instance registries from static builders;
                                  update module init lookup paths
3. PipelineSpec/Snapshot/Validate — deterministic desired state + pure validator
4. Diff / Planner               — deterministic plans, dependency ordering
5. Transaction/generation/rollback — prepare/commit/abort, conflict semantics
6. Internal ApplyPipeline       — complete multi-object transactions from C++
7. Failure injection / integration / performance / docs
```

Do not wait until the final commit to run the full suite: every intermediate
commit that materially changes ownership runs focused unit tests. Final gate:

```text
Meson GCC build
Meson Clang build
all native C++ tests
Python unittest discovery
module integration
sample plugin load
installed pybess smoke
packet benchmarks smoke
PMD null/ring smoke
traffic-class benchmark smoke
ASan/UBSan control-plane tests
git diff --check
source-tree hygiene
```

CI stays green on both compiler lanes.

### 9.12 G0 scope discipline

G0 establishes the internal transaction architecture. It does **not** include:

```text
glog daemon recursion fix            (separate fix; already complete)
K1 RCU/QSBR implementation
ActionId, new classifier, meters, routing abstraction
Go SDK, C++ bessctl, final v2 public protobuf API
Python removal, plugin ABI redesign
real NIC work, AF_XDP changes
MBUF_FAST_FREE, PortOut lock elimination, DPDK version upgrade, ARM/SIMD
```

The boundary below reflects G0's original scope: when G0 was implemented, K did
not yet exist. K1–K7 are now complete; keep public API
work in G1 until those resource semantics are established. Do not build a Go
SDK yet or add transaction logic to `pybess`/Python `bessctl`: the existing
Python tools should get correctness by routing through the C++ control plane,
not by growing a second rollback implementation.

Design the engine so future K5+ resources can register transactional operations
(a `PreparedResource`-style `Commit()`/`Abort()` seam is a useful direction, but
do not over-generalize before concrete resource requirements exist).

Ideal end state:

```text
current generation = N

desired state → Validate → Plan → Prepare → Commit

success:  generation = N + 1, complete new state active
failure:  generation = N, previous state remains active
```

That is the foundation required before adding the generic mutable dataplane
substrate and before exposing robust Go/C++ transactional SDKs. This is the point
where a large invasive refactor is justified: `ModuleGraph::all_modules_`,
`PortBuilder::all_ports_`, `TrafficClassBuilder::all_tcs_` and the worker globals
are exactly what make real transactions difficult today, so G0 attacks that
ownership model rather than building a transaction veneer over it.

`MODERNIZATION.md` must record, as the work lands: the G0 architecture,
RuntimeState ownership, transaction guarantees, generation semantics, the
unsupported/non-reversible resource policy, the G0↔K1 boundary and the G0↔G1
boundary — including which operations remain non-transactional and why. Never
claim full atomicity for an operation the resource lifecycle cannot support.


## 10. Phase K — generic high-performance dataplane substrate

This phase exists because modern BESS needs reusable mutable dataplane machinery, especially for applications such as OMEC UPF.

The split is strict:

### BESS owns generic mechanisms

Examples:

- RCU/QSBR publication;
- classifier engines;
- action/object tables;
- meter engines;
- worker-local counters;
- route/next-hop mechanics;
- packet parsing/mutation helpers;
- fragmentation/reassembly;
- semantic hardware-offload abstraction.

### Applications own protocol/domain semantics

For OMEC UPF, BESS must **not** own:

- PFCP;
- PDR semantics;
- FAR semantics;
- QER semantics/hierarchy;
- URR semantics;
- F-SEID;
- TEID interpretation;
- QFI;
- PSC;
- N3/N6/N9 meaning;
- session precedence/policy semantics;
- GTP control messages;
- buffering/NOCP policy.

OMEC should compile these semantics into generic BESS dataplane resources.

---

### K1 — generic RCU/QSBR lifetime and publication — COMPLETE

**Status:** complete. This section records the original design; production
publication/reclamation now uses `RcuDomain`/`RcuPtr`, including `RuntimeState`
and the live-table modules.

Phase J proved immutable generation swapping in selected modules, but it intentionally did not add general read-side reclamation.

Add a generic BESS RCU domain.

Conceptual surface:

```cpp
class RcuDomain {
 public:
  ReaderToken RegisterReader(...);
  void Quiescent(ReaderToken);
  void Synchronize();
  void Retire(...);
};

template <typename T>
class RcuPtr;

template <typename K, typename V>
class RcuTable;
```

Exact types may differ.

#### Requirements

- Packet path must not perform `shared_ptr` refcount operations.
- Reader-side overhead must be extremely small and batch-friendly.
- Worker registration/unregistration must be explicit.
- Worker quiescent-state reporting must integrate with BESS worker scheduling.
- Writers must have explicit serialization; RCU does not solve writer/writer races.
- Safe reclamation must survive workers pausing, stopping, or being removed.
- Unit tests must cover delayed readers and object retirement.
- Add microbenchmarks for read-side cost and update/reclaim cost.

DPDK QSBR is an obvious candidate implementation, but callers should depend on a BESS semantic interface rather than raw DPDK QSBR APIs everywhere.

---

### K2 — ActionId and immutable object/action tables — COMPLETE

**Status:** complete, including the K2.6 follow-ups. The requirements below are
the original design record, not pending work.

Introduce a generic stable dataplane object reference:

```text
ActionId
```

or more generally a strongly typed object ID where useful.

A classifier should be able to return an ID that directly resolves to immutable action state.

Conceptual flow:

```text
packet
  │
  ▼
classifier
  │
  ▼
ActionId
  │
  ▼
action store[ActionId]
  │
  ▼
immutable action state
```

This eliminates architectures where classification repeatedly materializes fields into metadata only for later modules to re-read and re-interpret them.

#### Generic action table requirements

- immutable published objects;
- stable IDs within a generation;
- RCU-safe replacement/deletion;
- batch-friendly lookup;
- no packet-path heap allocation;
- no packet-path atomic reference counting;
- explicit invalid/deleted behavior;
- transaction integration from G0.

For OMEC, `PdrAction`, `FarAction`, etc. remain OMEC-defined types layered on this generic mechanism.

---

### K3 — unified runtime-schema classifier framework — COMPLETE

**Status:** complete through K3.7.1. The requirements below are the original
design and acceptance record, not pending work.

This is one of the highest-value missing generic BESS facilities.

The generic classifier must support a schema known at **module initialization/configuration time**, not require compile-time key size.

The framework should compile the runtime schema into a fixed hot-path extractor/backend configuration.

Conceptually:

```text
runtime configuration
      │
      ▼
ClassifierSchema
      │
      ▼
compile at init/update
      │
      ├── fixed field extraction plan
      ├── fixed key layout/size
      ├── fixed backend
      └── fixed result representation
      │
      ▼
batch classify
      │
      ▼
ActionId
```

#### Critical design rule

Do **not** fix generic classifier key size at C++ compile time.

A UPF-specific or other domain-specific module may know its chosen schema and therefore its key size before activation, but the generic classifier framework must remain runtime configurable.

Internally it may specialize common sizes after initialization:

```text
8 bytes
16 bytes
24/32 bytes
48 bytes
64 bytes
generic fallback
```

That is an implementation optimization, not a public type restriction.

#### Backend strategy

One logical classifier API may compile to different software backends:

```text
exact match
    → current typed CuckooMap or another proven exact backend

few masks / tuple structure
    → tuple-space style hash

many masks / prefixes / arbitrary ranges
    → rte_acl

future hardware
    → rte_flow / MARK(ActionId)
```

Do not replace the existing toy `ACL` module underneath its historical semantics merely to say BESS uses `rte_acl`.

Build the new classifier framework with explicit semantics.

#### Arbitrary port ranges

Fast non-power-of-two port ranges are a first-class requirement.

Do not explode arbitrary ranges into large sets of prefix-like masks unless a measured backend proves that preferable.

`rte_acl` RANGE fields are a natural backend for:

```text
src port range
dst port range
```

combined with prefix/mask/exact fields.

Benchmark representative mixes, not only exact rules.

#### Result model

Classifier result should be an opaque generic ID such as `ActionId`, not only a graph gate.

A gate may be part of an action, but classification and graph topology should not be artificially coupled.

---

### K4 — packet parsing and mutation primitives — COMPLETE

**Status:** complete through K4.5 for software behavior; physical-NIC/offload
interoperability remains in C-HW. The requirements below are the original
design record, not pending work.

Stage 2 established correct packet storage/ownership. The next layer is ergonomic and safe packet manipulation.

Desired generic primitives include concepts like:

```text
PacketCursor
HeaderView<T>
EnsureContiguous(n)
EnsureLinear()
PushHeader<T>()
RemoveHeader()
ChecksumPlan
TxOffloadPlan
```

Goals:

- centralize mbuf-chain boundary handling;
- avoid repeated ad-hoc pointer arithmetic in modules;
- make head/tail/segment semantics explicit;
- make packet mutation failure explicit;
- preserve zero-copy/multisegment operation where possible;
- allow optimized contiguous fast paths;
- keep protocol semantics out of BESS generic code.

OMEC may use these primitives to implement GTP-U operations, but BESS should not interpret PFCP/GTP policy.

#### K4.1 — read-only packet cursor

K4.1 lands the first K4 primitive as a read-only `bess::packet::PacketCursor`
in `core/packet_cursor.h`. The cursor is a value view over a native packet
chain:

- `offset()` and `remaining()` are bounded by the head packet's logical
  `pkt_len`, not by the sum of unchecked segment storage;
- `Skip()` and `ReadBytes()` are transactional on failure;
- the current segment is cached, and empty segments are crossed lazily without a
  constructor-time chain scan;
- `PeekContiguous()` borrows a span from the current segment, while
  `ReadBytes()` and `Read<T>()` copy bytes across segment boundaries;
- copying the cursor is the mark/restore operation for optional parsing;
- no cursor operation linearizes, mutates, prepends, trims, appends, clones, or
  computes checksums.

The adversarial tests cover contiguous, externally owned, cloned, two-segment,
multi-segment, empty-segment, malformed-length, null-packet, and failed-read
cases. The benchmark matrix compares direct contiguous reads with cursor reads
over widths `1/2/4/8/16/32`, offsets `0/14/34/64`, batches `1/8/32`, and
contiguous/two-segment/four-segment chain shapes.
The GCC benchmark wrapper completed three repetitions. For batch 1 at offset
zero, representative direct/cursor means were `1.31/6.02 ns` for width 4 and
`1.28/4.34 ns` for width 32; the chain counter reported `0`, `1`, and `2`
segment transitions per read for the linear, boundary, and two-boundary
shapes. These are environment-specific measurements, not a predeclared
performance verdict.

#### K4.1.1 — length correctness, typed-read fast path, and attribution

K4.1.1 makes `PacketRef::head_len()` return `uint16_t` and
`PacketRef::total_len()` return `uint32_t`, both `noexcept`, preserving the
native mbuf field widths. The DRR byte budget follows the same unsigned
representation, and the pcapng padding callsite names its `uint32_t` template
argument explicitly. A tiny malformed-chain regression sets `pkt_len` to
`0x80000001` without allocating a large packet and verifies that the cursor
reports the full value.

Contiguous `Read<T>()` now advances through a private known-good path after
`PeekContiguous()` succeeds, avoiding the public transactional cursor copy.
`ReadBytes()` explicitly guarantees cursor rollback only: if a malformed
physical chain ends after a prefix, bytes already copied into the destination
may remain there.

The benchmark now isolates cursor construction, pre-positioned cursor copy plus
typed read, and one cursor parsing four sequential fields. In a latest
three-repetition GCC run, representative batch-1 means were `0.71 ns` for
construction, `7.37 ns` for a pre-positioned width-4 read, `15.1 ns` for four
sequential fields, and `1.37/6.81 ns` for direct/cursor one-shot width-4 reads.
These are environment-specific smoke measurements, not a performance verdict.

#### K4.2 — checked in-place mutation and payload ownership

K4.2 adds `core/packet_mutation.h` as the checked generic boundary:

```text
MutationError
MutableBytes = std::span<std::byte>
PayloadWriteabilityOf(PacketRef)
PrependInPlace(PacketRef, size_t)
AppendInPlace(PacketRef, size_t)
RemovePrefixInPlace(PacketRef, size_t)
TrimSuffixInPlace(PacketRef, size_t)
```

The four operations are strictly in-place. They never allocate, create or
destroy a segment, linearize, copy-on-write, or replace the packet head.
Prepend and append return a writable span over exactly the newly exposed bytes;
remove-prefix and trim-suffix return `std::expected<void, MutationError>`.
Every operation rejects lengths that do not fit the native `uint16_t` DPDK
operation width. Prepend and append also reject `uint32_t pkt_len` overflow.
Zero-length operations succeed without mutation for a non-null packet.

`MutationError` makes the failure contract explicit:

```text
kNullPacket
kLengthOutOfRange
kInsufficientHeadroom
kInsufficientTailroom
kCrossesSegment
kSharedStorage
```

The descriptor-chain ownership contract is separate from payload
writeability: the caller must exclusively own the mbuf descriptor chain being
mutated. Payload storage may still be shared; operations that expose writable
payload bytes additionally enforce `PayloadWriteabilityOf`. The helper cannot
detect an aliased `rte_mbuf *` descriptor, and its refcount must not be
repurposed for that purpose.
`PayloadWriteabilityOf` reports writable payload only when the referenced
storage is exclusive: a direct mbuf requires direct refcnt `1`, an indirect
mbuf requires its backing direct mbuf refcnt `1`, and external storage requires
external shinfo refcnt `1`. Prepend and append require that result before
returning mutable bytes. Header-only remove-prefix and trim-suffix do not
require payload exclusivity, but they reject requests that cross a segment.
The native `PacketRef` methods remain raw DPDK escape hatches with caller-owned
preconditions; callers needing the generic checked contract use
`packet_mutation.h`.

The eight registered mutation tests cover unique direct spans, shared direct
and indirect clones, backing-release writeability, unique and shared external
buffers, the external shared-to-unique `shinfo` lifecycle, null/zero/max/
overflow lengths, exact headroom/tailroom, segment boundaries, topology/head
identity, failure snapshots, and sibling isolation of returned-span writes.
GCC and Clang full Meson suites both pass 74/74.
The benchmark matrix compares raw and checked prepend/append/adj/trim paths
over the requested widths, linear/two-segment edge shapes, and batches
`1/8/32`; a separate matrix isolates `PayloadWriteabilityOf` for direct,
indirect, and external storage. A filtered GCC run reported representative
batch-1 linear raw/checked means of `132/132 ns` for prepend width 14,
`134/139 ns` for append width 32, `146/146 ns` for remove-prefix width 14,
and `129/129 ns` for trim-suffix width 20. The writeability helper reported
`0.52 ns` direct-unique, `0.67 ns` indirect-shared, `0.56 ns` external-unique,
and `0.56 ns` external-shared means in that run. These are
environment-specific smoke measurements, not a performance verdict.

#### K4.2.1 — descriptor ownership and external lifecycle

K4.2.1 pins the ownership boundary before topology-changing work begins:
`PacketRef` mutation requires caller-exclusive ownership of the descriptor
chain, while payload sharing remains legal for header-only removal and
trimming. `PayloadWriteabilityOf` deliberately answers only the backing-byte
question. The external-buffer regression proves that a clone takes the shinfo
refcount from `1` to `2`, writable append is rejected while shared, and
freeing the clone returns the original external packet to writable state at
refcount `1`.

#### K4.3a — transactional packet writability and full-packet COW

`EnsureWritable(PacketHandle &packet) noexcept` is semantic packet COW for
mutations requiring writable payload storage; a successful deep copy may
change segmentation. It returns `std::expected<void, ReshapeError>`. The shared
`ReshapeError` set is:

```text
kNullPacket
kLengthOutOfRange
kAllocationFailed
kInsufficientContiguousCapacity
kMalformedChain
```

K4.3a uses `kNullPacket`, `kMalformedChain`, and `kAllocationFailed`;
K4.3b consumes `kLengthOutOfRange` and
`kInsufficientContiguousCapacity`. The caller exclusively owns the descriptor
chain.
`ValidateChain` walks exactly `nb_segs`, rejects missing or extra segments, a
logical-length mismatch, missing pools, and physical payload bounds.
`ChainPayloadWritable` then checks every non-empty segment's payload storage
through `PayloadWriteabilityOf`.

If every segment is writable, `EnsureWritable` returns the same handle and
topology without allocation. If any payload segment is shared—direct,
indirect, or external—it deep-copies the complete packet with native
`PacketCopy` from the source packet's existing mempool. The copy may resegment
to fit destination mbuf capacity. It copies the complete `BessPacketPrivate`
head region, replaces the caller's handle, and only then frees the old chain.
Allocation failure leaves the original handle, descriptor chain, payload, and
metadata unchanged. `BessPacketPrivate` is logical packet-head state;
continuation-segment private areas carry no packet-level semantic state and are
not copied as independent metadata. Native DPDK packet-header metadata remains
covered by `PacketCopy`, including port, packet type, hash, VLAN fields, TX
offload, dynamic fields, and semantic offload flags.

The regression target covers null and unique no-op paths, direct/indirect and
external COW, backing-release lifecycle recovery, payload equivalence and
sibling isolation, full private-state and DPDK metadata preservation,
malformed chains, and allocation-failure transactionality. GCC and Clang full
Meson suites pass 75/75. The benchmark isolates unique direct no-op, unique
multisegment no-op, and shared deep-COW paths across packet sizes and reports
bytes copied, segments per operation, head replacement, and allocation
attribution. These are environment-specific smoke measurements, not a
performance verdict.

#### K4.3b — transactional topology reshape and contiguous mutable ranges

K4.3b adds `EnsureLinear(PacketHandle&) noexcept`, returning
`std::expected<void, ReshapeError>`. It validates the complete descriptor
chain, returns an exact no-op for `nb_segs == 1` even when the payload backing
is shared, and otherwise guarantees one segment. The native path is used only
when the head payload backing is writable—including a zero-length head—and
its tailroom can hold `pkt_len - head->data_len`; later segments may remain
read-only because native linearization only reads and frees them. All other
multisegment paths use a transactional one-mbuf replacement from the source
pool. The replacement preflights source-pool capacity, copies the complete
logical payload, DPDK head metadata, and `BessPacketPrivate`, clears indirect
and external representation flags, and swaps the caller's handle only after
the replacement is complete. Capacity and allocation failures leave the
original chain untouched.

`EnsureContiguous(PacketHandle&, size_t offset, size_t bytes) noexcept`
returns `std::expected<MutableBytes, ReshapeError>`. It validates ranges with
subtraction-style bounds checks. A zero-length range at any offset through
`pkt_len` returns an empty span without COW or topology changes. A non-empty
range wholly inside one writable segment borrows that segment directly. The
slow path uses the internal topology-preserving COW helper only for a
single-segment packet, because the returned offset is relative to that segment.
A multisegment packet goes directly through `EnsureLinear`, avoiding a
preliminary whole-packet COW and preserving the original packet on linear
capacity/allocation failure. Partial or segment-local COW remains outside
K4.3b.

The reshape target now covers the null and malformed contracts, shared
already-linear no-op, native two-segment linearization, writable-head/shared-
tail reads, zero-length shared heads, replacement capacity and allocation
failures, oversized shared single-segment COW capacity failure, metadata/
private-state preservation, same-segment writable and COW ranges, cross-
segment two- and four-segment ranges, byte boundaries, and replacement 2/4-
segment, same-segment writable/shared, cross 2/4-segment, and writable-head/
shared-tail native paths with `allocations`, `bytes_copied`, `segments_freed`,
and `head_replacements` counters.

In DPDK 25.11.3, `rte_pktmbuf_linearize` is an exact no-op for an already
contiguous packet. Its multisegment implementation checks required tailroom
before mutating the first mbuf, then copies and frees segments without a
fallible return path. BESS still preflights chain topology, physical bounds,
head writeability, and one-mbuf capacity; replacement-copy semantics are the
safe fallback when native preconditions do not hold.

#### K4.3b.1 — transactional contiguous slow path

For a non-empty multisegment range, `EnsureContiguous` now calls
`EnsureLinear` directly. A capacity or replacement-allocation error therefore
leaves the caller's handle, descriptor topology, payload references, metadata,
bytes, and pool availability unchanged. Native linearization can also consume
a writable head and read-only shared tail without allocating or first copying
the complete packet. Single-segment shared ranges use the topology-preserving
internal helper; failure preserves the original packet unchanged.

One performance limitation remains deliberate: a requested range wholly
inside a shared segment of a multisegment jumbo packet may be writable through
segment-local COW even when the complete packet cannot fit in one mbuf.
`EnsureContiguous` currently requires whole-packet linearization in that case
and returns `kInsufficientContiguousCapacity`. Add partial COW only if
benchmarks justify the added topology machinery.

#### K4.3c — allocation-free cross-segment prefix/suffix removal

K4.3c is CLOSED. `RemovePrefix(PacketHandle&, size_t) noexcept` and
`TrimSuffix(PacketHandle&, size_t) noexcept` return
`std::expected<void, ReshapeError>`. Both preflight the complete chain before
mutation. Null packets return `kNullPacket`, malformed chains return
`kMalformedChain`, and lengths above `pkt_len` return `kLengthOutOfRange`;
these errors leave the packet unchanged. A zero-byte request is an exact
no-op. The caller must exclusively own the descriptor chain, but payload
backing may remain shared. Successful paths adjust descriptor topology/lengths
and, for promotion, copy logical head metadata; they allocate no descriptors
and copy no payload bytes.

Prefix removal promotes the first surviving descriptor when the old head is
removed. Promotion copies logical DPDK head metadata and `BessPacketPrivate`
while preserving the survivor's buffer address/IOVA, pool, reference count,
external shared-info, and `INDIRECT`/`EXTERNAL` representation. Suffix trim
shortens the last kept segment and detaches the discarded suffix before
freeing it. For full removal, both APIs retain the original head as a valid
zero-length single-segment packet.

The reshape tests cover null and invalid inputs, exact zero-byte no-ops,
one-byte and within-segment edits, segment boundaries, two- and four-segment
cuts, full removal, metadata and direct/indirect/external representation,
external callback lifetime, shared-backing sibling isolation/refcounts, and
successful operation with no pool entries available.

The six attribution benchmarks were run through `omarchy-benchmark` with
diagnostics. All paths reported zero allocations and zero copied bytes:

| Path | Allocations | Bytes copied | Segments freed | Head replacements | Bytes removed |
|------|-------------|--------------|----------------|-------------------|---------------|
| Prefix within head | 0 | 0 | 0 | 0 | 16 |
| Prefix across two segments | 0 | 0 | 1 | 1 | 80 |
| Prefix across four segments | 0 | 0 | 3 | 1 | 200 |
| Suffix within tail | 0 | 0 | 0 | 0 | 16 |
| Suffix across two segments | 0 | 0 | 1 | 0 | 80 |
| Suffix across four segments | 0 | 0 | 3 | 0 | 200 |

CPU2 diagnostics observed IRQ and softirq activity, so timing is smoke data
only and not a performance verdict. K4 topology/ownership mechanics are
complete. K4.4 is split below into software checksum semantics (K4.4a) and
semantic TX-offload planning (K4.4b). K4.5 measures runtime-generic and
compile-time-specialized packet-batch bodies; it remains performance-gated.
No production loop migration or prefetch policy is adopted without measured
benefit.

#### K4.4a — packet-aware software checksum semantics (implemented)

K4.4a is implemented in `core/packet_checksum.h` and
`core/packet_checksum.cc`. Its semantic API is backend-neutral and independent
of Ethernet encapsulation, tunnels, NAT, or modules:

```cpp
enum class IpVersion : uint8_t { kIpv4, kIpv6 };
enum class NetworkChecksum : uint8_t { kNone, kIpv4Header };
enum class TransportChecksum : uint8_t { kNone, kUdp, kTcp };

struct ChecksumPlan {
  size_t network_offset;
  size_t transport_offset;
  IpVersion ip_version;
  NetworkChecksum network;
  TransportChecksum transport;
};

struct ChecksumValues {
  std::optional<utils::be16_t> network;
  std::optional<utils::be16_t> transport;
};

std::expected<ChecksumValues, ChecksumError> ComputeChecksums(
    PacketRef packet, const ChecksumPlan &plan) noexcept;
std::expected<void, ChecksumError> ApplySoftwareChecksums(
    PacketHandle &packet, const ChecksumPlan &plan) noexcept;
```

K4.4a.1 is complete: generic `EnsureWritable` retains semantic COW and may
resegment; `ApplySoftwareChecksums` and `EnsureContiguous` use internal
topology-preserving COW where existing segment offsets must remain valid.

`ComputeChecksums` validates the descriptor chain and reads headers through
`PacketCursor`; range summation walks segment backing directly and preserves
one's-complement odd-byte pairing across segment boundaries. It never
linearizes or mutates the packet. IPv4 header checksums include options; UDP
and TCP are supported over IPv4 and the IPv6 base header. Checksums are bounded
by the IP-declared length, not by trailing mbuf bytes, and UDP length must
match the IP transport extent. IPv4 transport checksums reject fragmented
datagrams. IPv6 extension/fragment headers and jumbograms are explicitly
rejected. A computed UDP checksum of zero is encoded as `0xffff`.

`ApplySoftwareChecksums` computes every requested value and stages all writes
before mutation. It preflights each checksum-field range and checks only the
backing that contains those bytes. `detail::EnsureWritablePreservingTopology`
is called only when a target byte is shared, so unrelated shared tail backing
does not force a copy. It retains segment boundaries and per-segment lengths.
Generic public `EnsureWritable` keeps its semantic deep-copy contract and may
change segmentation topology. If a source segment cannot fit in one direct
destination mbuf, checksum apply returns `kInsufficientWritableCapacity`
before changing the packet.
The writer handles fields split across segments without flattening. No
fallible operation follows the first byte write; errors leave packet bytes,
topology, and metadata unchanged.

Coverage includes fixed IPv4/IPv6 UDP vectors and computed-zero UDP encoding;
IPv4 options and TCP; IPv6 TCP; every two-segment split position for
IPv4/IPv6 UDP; two-/four-segment split headers and checksum fields; BESS and
DPDK contiguous/mbuf differential oracles; declared-length trailing data;
malformed lengths; IPv4/IPv6 fragment, extension, and jumbo rejection; cloned
and external backing; unrelated shared tails; and COW allocation-, capacity-,
and packet-state failure cases.

`core/packet_checksum_bench.cc` measures raw BESS and DPDK contiguous checksum
arithmetic, DPDK `rte_ipv4_udptcp_cksum_mbuf` over chains, equivalent-validation
BESS/DPDK references, and the full `ComputeChecksums` and
`ApplySoftwareChecksums` APIs. Cases distinguish IPv4 UDP/TCP, network-only,
transport-only, and both checksums; packet sizes are 64, 1500, and 4096 bytes.
Packet shapes cover contiguous, split header, split checksum, four-segment
header/checksum splits, shared tail, and shared-header COW. Read-only API cases
include hot-single-packet and 128-packet rotation.

Across 437 distinct benchmark cases, five isolated repetitions (20 ms minimum
each) had a `ComputeChecksums` median coefficient of variation of 0.73% at
1500 bytes and 0.74% at 4096 bytes for UDP-both contiguous packets. Medians:

| Packet bytes | Raw BESS | Validated BESS reference | `ComputeChecksums` | `ApplySoftwareChecksums` |
| ---: | ---: | ---: | ---: | ---: |
| 1500 | 38.3 ns | 112.2 ns | 78.8 ns | 85.9 ns |
| 4096 | 110.2 ns | 182.8 ns | 146.9 ns | 153.7 ns |

The optimized accumulator uses `utils::CalculateSum` for aligned even-length
spans while carrying odd bytes across segment boundaries. The full API is
slower than raw arithmetic, as expected, but faster than the equivalently
validated BESS reference in these cases; no further engine change is warranted.
Pinned DPDK 25.11.3's `rte_raw_cksum_mbuf()` calls
`__rte_raw_cksum()` for each mbuf chunk. When the cumulative `done` length is
odd, it casts the 32-bit unreduced chunk sum to `uint16_t` before
`rte_bswap16()`, discarding upper carries before final reduction. The IPv4
`rte_ipv4_udptcp_cksum_mbuf()` helper delegates its L4 range to this routine.
For UDP, the observed two-segment split starts L4 at byte 34 and leaves a
seven-byte first L4 chunk before the long second chunk. The TCP case likewise
has an odd first chunk. The four-segment shape inserts a one-byte chunk before
the remaining long segment, restoring even parity before that long chunk.
This matches the observed discrepancy; it does not assert an upstream fix or
root-cause report. Such rows are marked `dpdk_checksum_mismatch=1` and are
retained for diagnosis only, not valid checksum-correctness or performance
references. See [DPDK 25.11.3
`rte_cksum.h`](https://doc.dpdk.org/api-25.11/rte__cksum_8h_source.html) and
[`rte_ip4.h`](https://doc.dpdk.org/api-25.11/rte__ip4_8h_source.html).

`packet_checksum_test` and `packet_reshape_test` pass in both GCC (`build-meson`)
and Clang (`build-meson-clang`) builds.

#### K4.4b — semantic TX checksum finalization (software implementation complete; NIC gate pending)

The TX profile is semantic and fixed at output-module initialization. It has
up to two checksum domains (`outer` and `inner`) plus an explicit tunnel
encoding. `TxChecksumCapabilities` describes ordinary and outer checksum
operations; `TxTunnelEncodingCapabilities` independently describes generic IP,
generic UDP, and GTP encodings. Per-domain IPv4-header, UDP, and TCP operations
bind independently to software or hardware. Tunnel TSO is never treated as a
checksum capability.

`PortOutArg` and `QueueOutArg` accept an optional `TxChecksumProfile`. The
protobuf fields and existing enum values are unchanged; `GTP` is appended as
encoding value `3`. `Port` exposes `GetTxOffloadCapabilities()`. `PortOut`
binds against capabilities common to all TX queues; `QueueOut` binds against
its exact `qid`. The finalizer does not infer offsets, protocol intent, or
GTP-U structure from packet bytes. Callers supply explicit offsets, including
when GTP extension headers precede the inner packet. There is no sidecar,
graph-wide checksum plan, protocol-specific PFCP/UPF state, or nesting beyond
two domains. `L4Checksum` remains the explicit compute/verify module.

##### Capability states and DPDK configuration

`PmdCapabilities` retains device-advertised `tx_offload_capa` and
`tx_queue_offload_capa`. Effective support is the intersection of advertised
bits with the bits actually configured at device or queue scope. BESS sets
`txmode.offloads` only for advertised device-scope checksum, multi-segment,
and generic-tunnel prerequisites. `rte_eth_tx_queue_setup(..., NULL)` uses
`dev_info.default_txconf`; after setup, BESS reads `rte_eth_tx_queue_info_get`
and uses `qinfo.conf.offloads`. If queue introspection fails, BESS treats
queue-scoped offloads as unavailable and falls back to software rather than
inferring them from `default_txconf`. Device flags are removed from the queue
mask before calculating effective queue support.

DPDK 25.11.3 requires `RTE_ETH_TX_OFFLOAD_IP_TNL_TSO` when an application sets
`RTE_MBUF_F_TX_TUNNEL_IP`, and `RTE_ETH_TX_OFFLOAD_UDP_TNL_TSO` for
`RTE_MBUF_F_TX_TUNNEL_UDP`, including checksum-only inner requests. Those
configuration bits are segmentation features, not evidence that IPv4, UDP,
or TCP checksum hardware exists. BESS enables each generic prerequisite only
when that exact flag is advertised, does not enable unrelated tunnel-specific
TSO bits, and binds the checksum operation only when its independent checksum
capability is also effective. Specific tunnel TSO support does not imply
generic tunnel support.

The relevant pinned DPDK contracts (DPDK 25.11.3, the pin at the time; the
current pin is in `deps/dpdk.json`) are in
`deps/dpdk-25.11.3/lib/mbuf/rte_mbuf_core.h` (lines 198-274),
`deps/dpdk-25.11.3/lib/ethdev/rte_ethdev.c` (lines 2680-2716), and
`deps/dpdk-25.11.3/lib/ethdev/rte_ethdev.h` (lines 6751-6777).

##### Mbuf flags and header-length mapping

DPDK's `RTE_MBUF_F_TX_IPV4`/`TX_IPV6`, `TX_IP_CKSUM`, and `TX_L4_MASK`
describe the main (inner, when tunneled) network and transport headers.
`TX_IPV4`/`TX_IPV6` identifies that IP header; `TX_IP_CKSUM` requests its
IPv4-header checksum; `TX_L4_MASK` selects TCP or UDP checksum work. BESS sets
the selected transport flag only for a hardware-bound transport component. An
unencapsulated hardware request also carries the main IP version flag. For
tunnels, main flags describe the inner domain only; outer requests use the
outer-prefixed flags.

`TX_OUTER_IPV4`/`TX_OUTER_IPV6`, `TX_OUTER_IP_CKSUM`, and
`TX_OUTER_UDP_CKSUM` apply only to the encapsulating headers. Outer IP checksum
offload is IPv4-only; outer transport offload is UDP-only. The outer UDP flag
requires an explicit outer-IP version flag and both outer lengths. Its checksum
capability is independent of inner TCP/UDP support.

For an unencapsulated packet, `l2_len` is the network-header offset, `l3_len`
is the IP-header length, and `l4_len` is the transport-header length only when
transport checksum work is hardware-bound (otherwise zero). For a tunnel,
`outer_l2_len` is the outer network-header offset and `outer_l3_len` is the
outer IP-header length; the main `l2_len` spans from the end of that outer IP
header through the tunnel/inner link header to the inner IP header, `l3_len`
is the inner IP-header length, and `l4_len` follows the same hardware-only
rule. DPDK has no separate outer L4-length field. The actual
`RTE_MBUF_F_TX_TUNNEL_*` encoding is set when inner checksum offload or outer
UDP checksum offload needs it; outer IPv4-header checksum alone does not imply
an inner/tunnel request. BESS derives these fields from caller-supplied offsets,
not packet parsing. See pinned `deps/dpdk-25.11.3/lib/mbuf/rte_mbuf_core.h`
(lines 297-373) and [`BuildMetadata`](core/packet_tx_checksum.cc#L388-L528).

##### Source-verified PMD boundaries

Ordinary and outer checksum semantics are mapped from effective DPDK flags.
Tunnel encodings are more conservative:

| DPDK 25.11.3 source evidence | BESS binding consequence |
| --- | --- |
| `drivers/net/intel/i40e/i40e_rxtx.c:275-312` maps GTP/VXLAN/Geneve tunnel descriptors; `i40e_ethdev.c:3870-3888` advertises ordinary checksums and specific TSO flags, and adds outer UDP checksum only for `I40E_MAC_X722`. | `net_i40e` is eligible for GTP encoding. Outer UDP hardware still requires the advertised/configured bit; it is not inferred for non-X722 hardware. i40e does not advertise the generic IP/UDP TSO prerequisites. |
| `drivers/net/intel/ice/ice_rxtx.c:2914-2953` maps GTP/VXLAN-GPE/Geneve; `ice_ethdev.c:4579-4598` advertises ordinary and outer checksums plus specific, not generic, tunnel TSO bits. | `net_ice` is eligible for GTP encoding. Generic IP/UDP inner hardware remains unavailable unless the corresponding generic capability is separately advertised and configured. |
| `drivers/net/intel/iavf/iavf_rxtx.c:2452-2467` maps GTP/VXLAN-GPE/Geneve; `iavf_ethdev.c:1179-1196` conditionally advertises outer UDP checksum for supported MAC types. | `net_iavf` is eligible for GTP encoding. The driver-advertised capability remains the gate for outer UDP; the X710/XL710 family exclusion is preserved. |
| `drivers/net/mlx5/mlx5_txq.c:103-140` advertises generic IP/UDP TSO prerequisites only with the software-parser TSO capability; `mlx5_tx.h:450-484` handles the generic IP and UDP tunnel types. | Generic encoding is allowed only when its effective generic prerequisite exists. GTP is not inferred from other specific tunnel support and is not in BESS's GTP driver allowlist. |
| `drivers/net/cnxk/cnxk_ethdev.h:64-72` lists checksum and specific tunnel TSO flags; `cnxk_ethdev_ops.c:26-30` reports zero queue-scoped offloads; `cn10k_tx.h:1046-1080` consumes outer and inner lengths. | Standard/outer checksum support follows the effective advertised flags. Specific tunnel flags do not create generic IP/UDP or GTP capability. |
| `drivers/net/hns3/hns3_rxtx.c:3999-4018` adds `outer_l2_len + outer_l3_len` to the inner L4 start for tunneled packets. | Header offsets are supplied explicitly; unsupported encoding/checksum combinations use software rather than inferred tunnel parsing. |
| `drivers/net/sfc/sfc_ef100_tx.c:204-205` invokes `rte_net_intel_cksum_flags_prepare()` during its prepare path; the device/queue capability reporting is queue-scoped. | The BESS finalizer does not invoke that helper blindly. Its mutations are accounted for below; advertised queue capabilities remain subject to the exact queue configuration. |

The GTP encoding allowlist is the source-verified `net_ice`, `net_i40e`, and
`net_iavf` mapping. It does not grant checksum capability: the requested inner
or outer operation must independently bind from effective checksum flags.
Unknown tunnel driver names and unsupported requested components bind to
software; standard checksum operations still follow their effective advertised
bits. In particular, outer-only UDP hardware still needs the correct tunnel-type
flag (GTP for a GTP profile); when that encoding is unavailable, outer UDP is
computed in software.

`TxTunnelEncoding::kGtp` maps to DPDK's specific
`RTE_MBUF_F_TX_TUNNEL_GTP` flag; it is not encoded as generic
`RTE_MBUF_F_TX_TUNNEL_UDP` or `RTE_MBUF_F_TX_TUNNEL_IP`. The latter two map
only to their matching generic BESS encodings and have separate ethdev
configuration prerequisites described above. DPDK's specific GTP flag does not
grant checksum capability or imply that the PMD updates GTP-specific payload
fields. The protobuf value `3` is appended without changing existing enum
numbers. See `deps/dpdk-25.11.3/lib/mbuf/rte_mbuf_core.h` (lines 230-272).

##### Finalization, ordering, and ownership

Immediately before `SendPackets`, the finalizer validates the configured
layout, computes software-bound components, writes DPDK pseudoheader seeds or
zero fields for hardware-bound components, then commits mbuf flags and header
lengths. Hardware layouts require checksum fields and headers to fit the head
segment; chained payload is supported only when multi-segment TX is effective.
A valid layout that the selected hardware cannot represent falls back to
software. Invalid checksum semantics, protocol mismatches, truncation, and
malformed chains fail closed.

For a software outer UDP checksum plus hardware inner checksum, BESS first
completes the inner checksum in software, computes outer UDP over those final
inner bytes, then replaces the inner field with its hardware pseudoheader
seed. Hardware outer UDP is explicitly seeded using the outer IP
pseudoheader. No `rte_eth_tx_prepare()` call is added: BESS's PMD send path
calls `rte_eth_tx_burst()` directly. DPDK's
`rte_net_intel_cksum_flags_prepare()` seeds outer UDP only when
`RTE_MBUF_F_TX_OUTER_UDP_CKSUM` is set; if an inner checksum is requested
without that outer flag, it zeros an outer UDP field. The helper also prepares
inner checksum fields. The finalizer owns these writes and avoids that
software-outer-checksum hazard.

Single-packet finalization errors leave packet ownership with the caller; the
packet may already contain software checksum writes, so callers must discard
it rather than assume transactionality. Batch finalization frees rejected
packets and compacts successes; an error can follow partial software writes
before that free. Output modules count preparation failures separately as
`tx_prepare_errors`; driver send drops remain in the existing drop counter.
The no-profile path does not call capability binding or checksum finalization,
and leaves packet bytes and metadata unchanged. No live PMD reconfiguration
path was introduced.

##### Regression and benchmark evidence

The focused current-source Meson targets pass 4/4 under GCC (`build-meson`)
and 4/4 under Clang (`build-meson-clang`): `packet_tx_checksum_test`,
`modules_queue_out_test`, `drivers_pmd_test`, and `port_test`. Coverage includes
IPv4/IPv6 UDP/TCP, independent checksum backends, outer-only UDP, GTP's
distinct tunnel type and explicit extension offsets, mixed software/hardware
ordering, hns3-style offsets, the Intel helper mutation hazard, malformed and
unsupported layouts, shared-payload COW, and no-profile output.

The expanded `packet_tx_checksum_bench` matrix used 11 direct-finalizer
variants over UDP/TCP, 64/1500/4096-byte packets, batch sizes 1/8/32, and
contiguous/chained shapes where headers fit (384 direct cases), plus 36
fixed-queue `QueueOut` cases. All 420 cases produced three repetitions. The
direct variants are: no-op baseline, empty-profile helper, K4.4a software
primitive, software-bound finalizer, one-domain hardware, two-domain
tunnel-hardware, mixed software/hardware tunnel, plan validation, IPv4
pseudoheader seed, clone-only COW control, and one-domain hardware finalization
on a shared clone. The `QueueOut` case calls `QueueOut::ProcessBatch` against
an in-process port that accepts the full batch; it measures BESS egress
dispatch/finalization, not NIC throughput or `PortOut` worker mapping.

Run command:

```text
omarchy-benchmark --isolate --cpu 0 --diagnose -- \
  env LD_LIBRARY_PATH=deps/dpdk-25.11.3/install/lib \
  build-meson/core/packet_tx_checksum_bench \
  --benchmark_min_time=0.02s --benchmark_repetitions=3 \
  --benchmark_format=json \
  --benchmark_out=build-meson/tx-checksum-matrix-isolated.json
```

The Omarchy wrapper isolated CPU 0 in a cgroup v2 partition and temporarily
offlined its SMT sibling CPU 1; CPUs 2-19 were housekeeping CPUs. It selected
the performance governor, preserved turbo, and temporarily lowered
`kernel.perf_event_paranoid` from 2 to 0 for diagnostics. The wrapper exited
successfully and restored the online CPU set to `0-19`; the cgroup isolated
CPU set is empty after the run. Google Benchmark reported 19 online CPUs
during measurement and frequency scaling disabled. The run began at
`2026-09-24T12:36:33+05:30` with host load average `39.40/30.13/16.25`.
Diagnostics observed no IRQ or softirq deltas on CPU 0, 929 context switches,
and one CPU migration. Treat these as CPU-isolated measurements with a loaded
host, not as a claim that every source of system noise was absent. The
no-profile `QueueOut` measurement does not bind a profile: binding happens
only at module initialization when a profile is present, outside the timed
`ProcessBatch` loop.

Fixed-queue `QueueOut` CPU medians (ns per batch):

| Packet case | Prior K4.4b no-profile baseline | Current no profile | Software profile | Added profile cost (ns/packet) |
| --- | ---: | ---: | ---: | ---: |
| 64B UDP, batch 1 | 3.6 | 3.79 | 121.19 | 117.40 |
| 1500B TCP, batch 32 | 11.2 | 11.69 | 4689.14 | 146.17 |
| 4096B UDP, batch 32 | 12.0 | 11.50 | 7258.70 | 226.48 |

The prior no-profile figures and current Omarchy-isolated run are regression
references, not a controlled A/B on identical isolation. The direct finalizer
medians below are CPU ns/packet for 64B UDP, batch 1, contiguous; the two
tunnel rows use an outer UDP envelope:

| Direct operation | CPU ns/packet |
| --- | ---: |
| Empty-profile helper | 8.39 |
| K4.4a software primitive | 73.83 |
| Software-bound finalizer | 114.58 |
| One-domain hardware metadata | 53.75 |
| Two-domain tunnel hardware | 102.96 |
| Mixed software-outer/hardware-inner tunnel | 187.41 |
| Plan validation only | 14.71 |
| IPv4 pseudoheader seed only | 5.50 |
| Clone-only COW control | 19.36 |
| One-domain hardware finalizer on shared clone | 82.93 |

The one-domain hardware variant measured 53.75/52.73/53.20 ns per packet for
64/1500/4096-byte contiguous UDP packets at batch 1. For 1500B UDP at batch 8,
contiguous/chained-payload medians were 51.73/54.17 ns per packet. These
measurements isolate CPU preparation and are not wire-rate claims.

The complete isolated JSON output is retained locally at
`build-meson/tx-checksum-matrix-isolated.json`. The odd-boundary checksum
discrepancy with DPDK's chained-buffer helper remains separately documented
under K4.4a; those mismatching rows are diagnostic only.

The final GCC and Clang builds used `meson compile -j4`; each full suite passed
80/80 using `meson test --no-rebuild --print-errorlogs -j4`. The focused
`packet_tx_checksum_test`, `modules_queue_out_test`, `drivers_pmd_test`, and
`port_test` targets passed under both compilers as part of those runs.

##### Separate real-NIC interoperability gate (pending)

No suitable DPDK Ethernet device is available in this environment. This is an
independent hardware gate, not a blocker for K4 software closure or K4.5. When
hardware is available, run ordinary IPv4/IPv6 UDP/TCP with software,
advertised hardware, and mixed network/transport backends; tunneled
outer-IPv4/UDP and outer-IPv6/UDP with inner IPv4/IPv6 UDP/TCP; outer-only,
inner-only, combined, and mixed software/hardware domains; and chained TX only
when the PMD advertises multi-segment support. Include GTP-U-shaped packets
with explicit offsets and extension headers; do not infer parsing behavior.

Compare captured bytes with the K4.4a oracle. Record device, PMD, firmware,
DPDK version, advertised/configured/effective offload bits, selected backend
per domain, and pass/fail/unsupported combinations. Never infer inner checksum
support from a tunnel-TSO bit.

#### K4.5 — packet-batch performance study (benchmark-only)

K4.5 is split into three benchmark-only studies. `Module::ProcessBatch`
remains the virtual module entry point; `PacketBatch` remains a fixed 32-handle
container. No production executor, module API, loop migration, classifier
redesign, or global prefetch policy is inferred from these measurements.

##### K4.5a — extraction/body microbenchmark

The original `core/packet_bench.cc` experiment compares four module-like batch
bodies: runtime-generic scalar, runtime-generic ILP4, compile-time-specialized
scalar, and compile-time-specialized ILP4. Each reads two 32-bit fields and
emits the same 64-bit result. Runtime plans use offsets `(14, 62)` or `(30, 94)`;
specialized authors bake those offsets into templates. This is the historical
72-case-per-compiler extraction/body matrix documented below.
The matrix covers batch sizes `1/8/32`, contiguous packets, two-segment packets
with a field split at byte 64, and four-segment packets. A pre-timing check
compares every variant with the runtime-generic scalar result. ILP4 interleaves
independent field reads from four packets. The experiment uses arbitrary byte
offsets and no Ethernet, IP, GTP-U, PFCP, or UPF semantics.

Run the GCC and Clang matrices serially with the Omarchy isolated benchmark
CPU:

```text
omarchy-benchmark --isolate --cpu 0 --diagnose -- \
  env LD_LIBRARY_PATH=deps/dpdk-25.11.3/install/lib \
  build-meson/core/packet_bench --benchmark_filter=BM_PacketBatch \
  --benchmark_min_time=0.02s --benchmark_repetitions=5 \
  --benchmark_format=json \
  --benchmark_out=build-meson/packet-batch-k45-gcc-isolated.json

omarchy-benchmark --isolate --cpu 0 --diagnose -- \
  env LD_LIBRARY_PATH=deps/dpdk-25.11.3/install/lib \
  build-meson-clang/core/packet_bench --benchmark_filter=BM_PacketBatch \
  --benchmark_min_time=0.02s --benchmark_repetitions=5 \
  --benchmark_format=json \
  --benchmark_out=build-meson-clang/packet-batch-k45-clang-isolated.json
```

Each compiler tested 72 distinct parameter configurations (four bodies, three
batch sizes, three packet shapes, and two field plans), each with five timed
repetitions (360 iteration rows). Each JSON file contains 648 rows total: the
360 timed iterations plus mean, median, standard-deviation, and coefficient-of-
variation aggregates for all 72 configurations. The median across the 72
per-configuration median rows was 52.816 ns/batch for GCC and 76.028 ns/batch
for Clang; the per-configuration median ranges were 1.724–552.772 ns/batch and
0.926–593.246 ns/batch, respectively. These ranges span different batch sizes,
packet shapes, and field plans, so they are not a single comparable workload.
The table below selects batch 32 and plan `(14, 62)`, normalized from CPU
nanoseconds per batch to nanoseconds per packet:

GCC:

| Packet shape | Runtime scalar | Runtime ILP4 | Specialized scalar | Specialized ILP4 |
| --- | ---: | ---: | ---: | ---: |
| Contiguous | 5.069 | 6.326 | 0.831 | 1.877 |
| Two segments, field crosses byte 64 | 11.313 | 12.588 | 8.474 | 10.674 |
| Four segments | 15.281 | 16.846 | 15.150 | 16.889 |

Clang:

| Packet shape | Runtime scalar | Runtime ILP4 | Specialized scalar | Specialized ILP4 |
| --- | ---: | ---: | ---: | ---: |
| Contiguous | 8.540 | 8.975 | 1.017 | 1.036 |
| Two segments, field crosses byte 64 | 15.210 | 15.114 | 10.085 | 10.528 |
| Four segments | 17.447 | 18.042 | 17.326 | 18.331 |

Both five-repetition runs used `omarchy-benchmark --isolate --cpu 0
--diagnose` on the i9-13900H. The wrapper created a cgroup v2 isolated
partition for P-core 0, offlined SMT sibling 1, and left CPUs 2-19 as
housekeeping; it selected the performance governor and preserved enabled
turbo. Google Benchmark reported frequency scaling disabled. GCC ran at
`2026-09-24T12:56:33+05:30` with load average `1.28/2.19/5.66`; Clang ran at
`2026-09-24T12:57:37+05:30` with load average `0.89/1.88/5.31`. Diagnostics
observed no IRQ or softirq deltas on CPU 0. Perf counters recorded 272 context
switches and one CPU migration for GCC, and 180 context switches and one
migration for Clang. After both successful wrapper exits, CPUs `0-19` were
online, the cgroup isolated CPU set was empty, and
`kernel.perf_event_paranoid` was restored to `2`.

Compile-time direct access helped contiguous packets (6.1x GCC, 8.4x Clang)
and split-field two-segment packets (1.3x GCC, 1.5x Clang), but showed no
meaningful four-segment benefit (about 1.01x under either compiler). ILP4 was
slower than scalar in every GCC shape and every specialized Clang shape.
Clang generic ILP4 was slower for contiguous and four-segment packets and
about 0.6% lower for only the split-field case; that isolated difference is
not evidence of a consistent ILP win. The measured body excludes scheduler
and virtual dispatch, a live module graph, and NIC traffic. No production API,
loop migration, or ILP policy is adopted. JSON outputs are retained locally
at `build-meson/packet-batch-k45-gcc-isolated.json` and
`build-meson-clang/packet-batch-k45-clang-isolated.json`.

##### K4.5b — populated-table lookup pipeline

The follow-up keeps the fixed-batch hot-loop floor but populates a synthetic
linear-probing table to a deterministic 50% load factor. It measures hot-hit,
uniform-hit, miss, and 50/50 mixed lookup distributions across table sizes
256, 4,096, and 65,536 entries, batch sizes 1/8/16/32, packet shapes, and
runtime-generic versus typed extraction. Table population and correctness
checks are outside the timed region.

##### K4.5c — rotating working-set experiment

The working-set variant prepares 32 deterministic batches outside timing and
rotates through corpora of 256 and 1,024 packets. Each compiler produced 384
records: 192 runtime-generic and 192 typed cases, with one reported result row
per case and no across-run repetitions. Across the full matrix, GCC's median row
was 298.923 ns/batch (range 37.597–1,963.602); Clang's was 216.983 ns/batch
(range 34.225–1,723.021). These are descriptive summaries of the matrix, not
repeated-trial estimates. CPU-time medians grouped by corpus and body were:

| Compiler/body | 256-packet corpus | 1,024-packet corpus |
| --- | ---: | ---: |
| GCC runtime-generic | 239.5 ns/batch | 1,038.0 ns/batch |
| GCC typed/specialized | 170.8 ns/batch | 703.1 ns/batch |
| Clang runtime-generic | 152.3 ns/batch | 715.4 ns/batch |
| Clang typed/specialized | 108.1 ns/batch | 500.0 ns/batch |

Across lookup modes, GCC runtime medians were 498.5/559.7/587.2/567.8 ns per
batch for hot/uniform/miss/mixed; GCC typed medians were
217.8/259.4/247.7/249.9 ns. Clang runtime medians were
279.0/325.2/413.0/373.2 ns; Clang typed medians were
164.0/190.1/191.3/199.8 ns. These are synthetic fixture measurements, not
NIC throughput or a claim about a production classifier's cache behavior.

The corrected prefetch body now requires eight packets before reading
`i+4..i+7` and explicitly exercises remainder batches 7/15/31. The CPU-pinned
GCC smoke matrix covered 672 prefetch cases; across the matrix `cpu_time` had a
median of 341.472 ns/batch and ranged from 20.891 to 1,100.833 ns/batch. The
batch-specific medians for batch sizes 1/7/8/15/16/31/32 were
26.052/177.913/200.495/371.515/404.260/785.243/825.039 ns/batch. The corrected
prefetch subset was not rerun under exclusive Omarchy isolation because
another global benchmark reservation was held; this is correctness evidence
only, not a performance conclusion.

The working-set JSON outputs are retained locally at
`build-meson/packet-batch-k45-working-set-gcc-isolated.json` and
`build-meson-clang/packet-batch-k45-working-set-clang-isolated.json`. The
original extraction/body JSON outputs remain historical K4.5a evidence.

---

#### K4.6 — K4.5 revisited: batch pipelining where it pays (2026-09-25, entry 81)

K4.5 concluded "no universal ILP policy, no generic prefetch policy, no new
executor". A second look, prompted by VPP's emphasis on these techniques and
by K5's 3x prefetch win beyond L3, found the conclusions right but the
evidence blind to the case that matters:

- K4.5's largest table was 65,536 small entries (~1 MiB, L2-resident), and
  its prefetch variant prefetched only packet heads -- already hot in a
  fixture of reused packets. It never prefetched *table* state and never ran
  a working set beyond the caches, so it could not observe the regime where
  batch pipelining helps: dependent cache misses.
- **What stands:** ILP4 interleaving is not a win. The same held for
  `rte_lpm_lookupx4` (K7: never the best body). And prefetch is not a
  generic policy: for `rte_lpm`, one independent tbl24 load per lookup, the
  out-of-order core already overlaps a batch's misses and prefetch varied
  -15%..+15%.
- **What K4.5 missed:** structures where each lookup is a chain of dependent
  misses gain a lot from stage-major execution (hash/resolve and prefetch the
  whole batch, then probe). Measured on the production ExactMatch cuckoo
  state (`classifier_cuckoo_scale_bench`, 4M-lookup random-hit stream, 32 per
  batch, `omarchy-benchmark --cpu 2 --isolate`, medians of 3, ns per batch):

  | key/value bytes | entries | one-at-a-time | staged (shipped) | change |
  |---|---:|---:|---:|---:|
  | 8 / 2 | 256 | 336 | 331 | -1% |
  | 8 / 2 | 4,096 | 413 | 348 | -16% |
  | 8 / 2 | 16,384 | 469 | 347 | -26% |
  | 8 / 2 | 1M | 1391 | 951 | -32% |
  | 8 / 2 | 4M | 1727 | 1142 | -34% |
  | 32 / 2 | 1M | 2424 | 1261 | -48% |
  | 64 / 2 | 1M | 2798 | 1527 | -45% |
  | 64 / 2 | 4M | 3171 | 1802 | -43% |
  | 8 / 16 | 1M | 1517 | 1024 | -32% |
  | 8 / 64 | 1M | 1773 | 1237 | -30% |

  Bigger keys and entries mean more lines per lookup and a bigger win. A
  two-stage variant (then also prefetch each candidate entry) helped only
  large keys at DRAM sizes and cost ~40% on cached tables, so it is not
  shipped. K5's meters (id -> state pointer -> state) are the same shape
  (~3x beyond L3).

What changed:

1. `core/dataplane/batch_stages.h`: `RunStages(n, stage...)` runs each stage
   lambda over the whole batch before the next (a fold over inlined loops;
   no allocation, erasure or indirect call), and `Prefetch<Intent,
   Locality>()` is a typed prefetch hint. Opt-in: nothing requires them, and
   the header says when they pay and when they do not.
2. `CuckooMap::PrefetchBucketPrehashed()` / `PrefetchEntryPrehashed()` hooks.
3. ExactMatch's runtime cuckoo batch lookup
   (`RuntimeCuckooLookupBatchPrehashedImpl`) is now staged via `RunStages`.
   Caveat recorded honestly: the module microbenchmark that repeats the same
   32 hot keys on a 256-rule table got ~8% slower (97.7 -> 106 ns per batch;
   end to end 155 -> 166 ns) -- with everything in L1 there is nothing to
   hide. With a realistic key stream a 256-entry table is at parity, and
   every larger table gains, so it ships unconditionally.
4. `MeterSet::CheckBatch*` expresses its K5 two-pass shape with `RunStages`
   and a write-intent `Prefetch`; ratios to the raw floor are unchanged
   (1.21/1.07/1.10/1.74/1.62 vs 1.16/1.04/1.09/1.86/1.61 in K5).
5. (Landed with K7.) `BESS_DPDK_HUGEPAGE_MB=<MB>` lets EAL-lazy tests and benchmarks run on
   hugepages (IOVA-as-VA for unprivileged use); `bessd` is unaffected. The
   host has one 1 GiB page mounted at `/dev/hugepages`. Leave it unset in the
   parallel Meson suite: each binary would claim the same page.

Candidates not yet measured: WildcardMatch's masked tuple-space probe (one
hash lookup per tuple -- the same dependent shape, multiplied), and the
legacy `utils/ExactMatchTable`/`CuckooMap` users (NAT, L2Forward).

---

#### K4.6b — the rule across structures, a table-aware selector, and an L2Forward fix (2026-09-25, entry 82)

The K4.6 question "does stage-major batching pay?" was extended to every
table-backed module on the packet path (`modules_table_scale_bench`,
`omarchy-benchmark --cpu 2 --isolate`, medians of 3, 4M-key random-hit
streams, ns per 32-key batch; plain -> staged):

| structure | 4K entries | 64K | 1M | 4M |
|---|---:|---:|---:|---:|
| L2Forward MAC table (inline 4-way buckets) | 371 -> 355 | 452 -> 380 | 921 -> 538 | 1138 -> 671 |
| NAT flow table (`CuckooMap<Endpoint, NatEntry>`) | 400 -> 339 | 506 -> 405 | 1587 -> 1055 | 1785 -> 1255 |
| WildcardMatch, 1 tuple | 685 -> 631 | 952 -> 819 | 3202 -> 2351 | |
| WildcardMatch, 4 tuples | 2098 -> 2078 | 2609 -> 2420 | 9182 -> 5553 | |
| WildcardMatch, 8 tuples | 3545 -> 3590 | 4383 -> 4247 | 16657 -> 12001 | |

(WildcardMatch rows rebuild their fixture per row, and the 8-tuple/64K and
4-tuple/1M rows varied up to ±25% between runs; the plain/staged ordering held.)

**The discriminator is not "dependent lines".** L2Forward touches one line
per lookup, like `rte_lpm`, yet gains 33% beyond L3. The difference is control
flow: L2Forward's probe branches on the loaded bucket (hit? which slot?
primary or alternate?), and a mispredicted data-dependent branch squashes the
speculative loads of the following keys, so the core stops overlapping them.
`rte_lpm`'s loop has no such branch, and staging never helped it. The rule
that fits every measured point (cuckoo, NAT, L2Forward, WildcardMatch tuples,
meters, LPM):

```text
staged  iff  table_bytes > L1d  and  (dependent_lines >= 2 or branches_on_loaded_data)
```

L1d-resident tables never gained (cuckoo 256 entries -1%; 512-1K-entry
WildcardMatch tuples +3..+5%).

**Selector (`dataplane/batch_tuning.{h,cc}`):**

- `CacheGeometry::ForCpu(cpu)` reads L1d/L2/L3 directly from sysfs, falling
  back to `sysconf` and then defaults; no inference test is needed on Linux.
  Hybrid CPUs differ per core type (this host: P-core L1d 48 KiB / L2
  1.25 MiB; `sysconf` reports 32 KiB / 2 MiB), so `Smallest()` -- the
  element-wise minimum over online CPUs -- is the default when the CPUs that
  will run a table are not yet known.
- `ResolveLookupBody(kAuto, LookupShape{table_bytes, dependent_lines,
  branches_on_loaded_data})` applies the rule; `BESS_LOOKUP_BODY=plain|staged`
  forces a body for experiments (read once).
- `dataplane::RunBatch(body, n, stages...)`: authors write their stages once;
  `kStaged` runs them stage-major, `kPlain` element-major (the ordinary loop).
  One branch per batch, both bodies inlined.
- Where it is decided: the cuckoo backend at generation build (ExactMatch,
  and each WildcardMatch tuple on its own footprint; recorded in
  `BackendInfo::lookup_body`, which now also reports real `storage_bytes`);
  the L2 table at `l2_init` (fixed size); NAT's flow table per batch from its
  live size (a few compares -- it grows on the data path).
- Module code stays plain (entry 85): the staging lives in the tables.
  L2Forward's `ProcessBatch` is "gather MACs, `l2_find_batch`, emit" --
  the same shape as `IPLookup`. NAT keeps its original per-packet body after
  a parse loop and one `map_.PrefetchBatch(keys)`. That call only warms
  buckets, so it stays correct even when a mid-batch insert reallocates the
  table; a precomputed batch of entry pointers would not.
- Validation: an `auto` row per structure picked the faster body on every
  L2Forward and NAT row and matched the best WildcardMatch body within
  run-to-run noise.

**L2Forward bugs found by the move to a testable header
(`modules/l2_table.h`, `modules_l2_table_test`):**

1. Since upstream `919ce4bc` (2017, "Fix potential misalignment"), `l2_entry`
   was `alignas(32)`: each 8-byte slot took 32 bytes, but the 4-way lookup
   reads a bucket as four consecutive `uint64_t`, so slots 1-3 of every bucket
   were unreachable. In a 1024x4 table filled to capacity, 2,849 of 3,794
   added MACs (75%) could not be found and 356 could be added a second time.
   Default L2Forward tables are 4-way. Fixed: 8-byte slots, table allocated
   64-byte aligned (keeps the AVX load aligned), which also shrinks the table
   4x.
2. `l2_find_slot` returned slot 0 after moving an entry out of slot `i`,
   overwriting whatever occupied slot 0 (2-way table: 84 of 1,720 entries
   lost). Fixed to return `i`.

**C++ note.** `RunStages`/`RunBatch` need only C++20 (concepts and a fold over
lambdas). A deducing-`this` (C++23) mixin would be a nicer way for table
types to get both bodies; CI's GCC job was on Ubuntu 24.04's default GCC 13,
which lacks it, so CI moved to `gcc-14`/`g++-14` (entry 83). Other C++23
candidates: `[[assume]]` in place of `promise()`, `std::views::chunk` for the
>32-key chunking, `std::mdspan` for the `(keys, stride)` batch pairs.

Cache geometry needs no privileges: `/sys/devices/system/cpu/*/cache` is
world-readable. Without sysfs (a restricted container), `sysconf` is used, and
without that, conservative defaults (L1d 32 KiB, L2 1 MiB, L3 8 MiB) -- a
too-small L1d only makes staging start slightly earlier, which the sweep shows
costs at most a few percent near the boundary.

### K5 — generic software metering — COMPLETE

**Status: complete (2026-09-25, entry 78).** Software metering is a BESS
resource layer on DPDK `rte_meter`; the hardware backend (`rte_mtr`/`rte_flow`)
stays C-HW gated. Source: `core/meter/meter.{h,cc}`,
`core/meter/meter_set.{h,cc}`, tests `meter_test.cc`/`meter_set_test.cc`,
benchmark `meter_bench.cc`.

Ownership split, as implemented:

- **DPDK `rte_meter` owns the algorithms**: srTCM (RFC 2697), trTCM
  (RFC 2698), trTCM (RFC 4115); token-bucket refill arithmetic, bucket limits,
  colour decisions, colour-blind and colour-aware modes. Nothing is
  reimplemented; a differential test pins colour-for-colour equality.
- **BESS owns the resource**: typed specs, validation, profile interning,
  stable ids, state placement and lifetime, concurrency policy, generation
  publication, and the batch surface.
- **Applications own meaning**: which bytes are counted, what each colour does,
  and any meter hierarchy (QER/session/APN/slice for OMEC).

#### Types

```text
MeterColor        enum class, values identical to rte_color (cast either way)
MeterAlgorithm    kSrTcm | kTrTcm | kTrTcmRfc4115
MeterProfileSpec  std::variant<SrTcmSpec, TrTcmSpec, TrTcmRfc4115Spec>
MeterError        one enumerator per validation rule + id/memory/clock errors
MeterProfile      immutable compiled rte_meter_*_profile (+ spec, tsc_hz)
MeterState        one cache line: rte buckets, profile*, last_time, lock, sharing
MeterSharing      kWorkerExclusive | kShared
MeterId           StrongId<MeterIdTag, uint32_t>, one-based, 0 invalid
MeterSet          published generation: MeterId -> MeterState *
MeterSetBuilder   long-lived control-side desired state -> Build()
```

The roadmap's conceptual `MeterHandle` became the resolved `MeterState *`
itself: a state carries its profile pointer, so a meter cannot be checked
against the wrong parameters and the lookup result is one pointer.

#### Decisions and the evidence behind them

1. **Validation is BESS's, with reasons.** Every `rte_meter` parameter rule is
   checked first with a distinct `MeterError`; the one stricter rule refuses an
   RFC 4115 profile with both rates zero (it can only colour red).
2. **Profiles need the TSC frequency.** `rte_meter_*_profile_config` reads
   `rte_get_tsc_hz()`, which is zero before EAL init and would compile a zero
   refill period (division by zero on the first check). `MeterProfile::Create`
   brings up the EAL on demand (same pattern as `RteHashPositionBackend`) and
   refuses `hz == 0` with `kClockUnavailable`. Consequence: meter tests are
   EAL-backed and, like the other EAL tests, cannot run under ASan.
3. **Monotonic clock clamp.** `rte_meter` computes `now - last_update` in
   unsigned arithmetic, so an older `now` (a stale batch timestamp, or two
   workers' timestamps reaching a shared meter out of order) wraps and refills
   the buckets completely. `MeterState` clamps `now` to the latest time it has
   seen, which can only be stricter. `StaleTimestampDoesNotRefill` shows raw
   `rte_meter` refilling (GREEN) where the BESS state stays RED, and fails if
   the clamp is removed. A fresh state's `last_time_` is a fenced TSC read
   after `rte_*_config`, bounding the config stamp from above.
4. **Concurrency is an explicit per-meter choice.** `rte_meter` state is a
   non-atomic read-modify-write. `kWorkerExclusive` does no synchronization
   (one worker runs it; running it from two is a caller bug); `kShared` takes
   the meter's own `rte_spinlock`. `SharedMeterLosesNoUpdatesUnderContention`
   (4 threads x 5000 checks, 1 B/s rates) requires exactly 100 green and 100
   yellow 100-byte packets; with the lock removed, three runs admitted 156,
   111 and 137 greens.
5. **State is shared across generations, not copied.** Publishing a set for an
   unrelated change must not refill every bucket. A surviving meter keeps its
   `MeterState`; each generation owns references to every state and profile it
   maps; a state is released only when no generation references it, i.e.
   after RCU reclamation destroys the last one. `Reconfigure` with an identical
   spec keeps state; a different spec or `Reset` starts fresh full buckets
   (`rte_meter` has no rebind, and copying live token counts would read a
   state a worker may be mutating). Erase + re-add is a new meter.
6. **Slab placement.** The first design allocated each state with its own
   `rte_malloc` behind a 24-byte `ObjectTable` slot: at 262,144 meters a
   32-packet batch cost 2.5 us vs 0.5 us for a raw `rte_meter` array. States
   now come from per-socket slabs of 1024 cache-line slots (64 KiB chunks,
   address-ordered hand-out, locked free list, never moved), and the lookup
   is a dense `vector<MeterState *>`. A slot returns to its slab from the
   state's deleter -- only after the last generation referencing it is
   destroyed -- so RCU, not the builder, decides reuse
   (`SlabSlotReusedOnlyAfterLastGeneration`).
7. **Batch prefetch.** `CheckBatch` resolves all ids and write-prefetches every
   state line before running the checks, so a batch's misses overlap. This is
   a batch-local optimization inside the substrate, not the generic prefetch
   policy K4.5 declined.

#### Benchmark evidence

`meter_bench`, GCC release build, TrTCM 1 Gb/s CIR / 2 Gb/s PIR / 64 KiB bursts,
random 64-1500 B lengths, synthetic time step. Medians of 3 repetitions,
`--benchmark_min_time=0.2s`. Single/batch rows:
`omarchy-benchmark --cpu 2 --isolate`; thread rows:
`omarchy-benchmark --cpu 0,2,8,10 --isolate` (each benchmark thread pins itself
to one CPU of the launch mask, since the EAL pins the main thread and an
isolated partition does no load balancing). `--no-huge` EAL memory (4 KiB
pages), so the DRAM rows are TLB-pessimistic.

| row | ns | M checks/s |
|---|---:|---:|
| raw `rte_meter_trtcm_color_blind_check`, one meter | 4.71 | 212.7 |
| `MeterState::Check`, exclusive | 5.42 | 184.9 |
| `MeterState::Check`, shared (uncontended lock) | 8.56 | 117.0 |

32-packet batches, ns per batch (state footprint in parentheses):

| meters | raw array | raw + prefetch | `MeterSet` exclusive | `MeterSet` shared |
|---:|---:|---:|---:|---:|
| 1 | 148 | 153 | 178 | 335 |
| 1,024 (64 KiB) | 136 | 147 | 153 | 290 |
| 16,384 (1 MiB) | 142 | 151 | 164 | 298 |
| 262,144 (16 MiB) | 324 | 200 | 371 | 502 |
| 1,048,576 (64 MiB) | 907 | 420 | 678 | 790 |

The raw array stores 32-byte contexts with one shared profile; `MeterSet`
stores 64-byte states (clamp time, profile pointer, lock) plus an 8-byte
pointer per id. Up to L2-resident sets the wrapper costs 3-15%; beyond L3 it
is 1.6-1.9x the prefetching raw floor (twice the footprint, one extra
dependent load) and faster than the non-prefetching raw loop. Before slab
placement and prefetch the 262,144 row was 1147 ns exclusive (per-state
`rte_malloc`, dense pointer table) and 2482 ns in the first ObjectTable-based
version (unisolated run).

Threads (real time per check, total throughput):

| threads | one shared meter | one exclusive meter per thread |
|---:|---:|---:|
| 1 | 18.6 ns, 53.8 M/s | 8.85 ns, 113.0 M/s |
| 2 | 74.2 ns, 27.0 M/s | 8.77 ns, 228.0 M/s |
| 4 | 429 ns, 9.3 M/s | 8.86 ns, 451.4 M/s |

(These rows read the TSC per check, hence 8.9 ns rather than 5.4 ns.)
Exclusive meters scale linearly; a contended shared meter collapses. Shared
meters are for genuinely aggregate policers at modest rates; per-flow and
per-session meters belong on the worker their traffic is pinned to.

#### Not in K5 (deliberately)

- No BESS module or protobuf/gRPC surface: exposing meters is G1's
  dataplane-transaction work, and the first real consumer defines the module.
- No hierarchical meter composition: application policy (OMEC QER/APN/slice).
- No `rte_mtr`/`rte_flow` hardware backend: C-HW.
- No debug-build worker-ownership assertion for exclusive meters; revisit with
  Phase I `WorkerId` typing.
- No G0 transaction wiring: `MeterSetBuilder` + `Build()` + `RcuPtr::Publish`
  is the prepare/commit primitive G1 will drive.

OMEC owns:

- what a QER means;
- application/session/slice hierarchy;
- what green/yellow/red means to UPF policy;
- PFCP encoding.

---

### K6 — worker-local statistics and snapshots — COMPLETE

**Status: complete (2026-09-25, entry 79).** Source: `core/stats/`
(`worker_local.h`, `worker_slots.h`, `counter_set.{h,cc}`,
`worker_histogram.{h,cc}`, `current_worker.h`), `core/dataplane/worker_id.h`;
tests `stats_test.cc`; benchmark `stats_bench.cc`. There is no DPDK facility
for this (DPDK's own stats are per-port/per-queue xstats), so K6 is BESS code
by necessity, not duplication.

Rule, as implemented:

```text
worker writes its own slot (no lock, no atomic RMW, no shared line)
controller reads all slots, sums, stamps, and keeps any reset baseline
```

#### Primitives

```text
WorkerId          StrongId<WorkerIdTag, uint16_t>; index-like, 0 valid;
                  kMaxWorkers (== Worker::kMaxWorkers, static_asserted)
WorkerLocal<T>    one T per worker, each cache-line aligned, heap-allocated
WorkerSlots       per worker: one sequence word + N 64-bit cells, padded to
                  cache lines; single-writer atomic cells; seqlock grouping
CounterSet        named monotonic counters; ForWorker(w).Add / Updating(w)
CounterSnapshot   source, generation, epoch, tsc, totals, optional per-worker
Delta()           counter deltas + elapsed TSC; refused across a reset
WorkerHistogram   Log2 (65 buckets, any uint64) or Linear(width, n)+overflow;
                  Record / RecordBatch; count/sum/buckets always consistent
HistogramSnapshot same stamps; PercentileUpperBound(p)
```

The roadmap's `EpochCounter` and `SnapshotGeneration` are properties of every
snapshot (`epoch`, `generation`) rather than separate types.

#### Decisions and evidence

1. **Single-writer atomic cells.** A cell update is relaxed load + add +
   relaxed store; on x86 that is the same `mov/add/mov` as a plain `+=`
   (verified in the benchmark disassembly), with no `lock` prefix. The atomics
   exist so the controller's concurrent read is defined behaviour -- the
   pre-K6 `Track` read plain `uint64_t`s being written by workers, a data race.
2. **Grouping by a one-writer seqlock.** An `Update` bumps the slot's sequence
   word odd before and even after (release fence / release store); the reader
   retries until it sees the same even value around its reads (acquire load,
   acquire fence). A snapshot never shows half an update: a batch's packets
   without its bytes, or a histogram count without its bucket.
   `SnapshotsNeverSplitAnUpdate` (4 writers x 2M updates, concurrent snapshots
   and resets) and `SnapshotsAreInternallyConsistent` (4 writers x 1M records)
   assert zero split reads; with the sequence bumps removed both fail in 3/3
   runs (split observed within 227-7094 snapshots).
3. **Reset is a controller baseline, never a write to worker cells.** A
   controller store would race the worker's load-add-store and could be lost or
   erase increments. `Reset()` snapshots raw per-worker values as the baseline
   and bumps the epoch; snapshots subtract it. Worker cells are monotonic for
   the set's life. `Delta()` refuses snapshots from different sources, out of
   order, or across an epoch change.
4. **Consistency statement.** Each worker's contribution is an instant image
   of that worker; workers are read one after another, so a snapshot is not a
   global instant. Totals are exact sums of per-worker instants.
5. **Concurrent-access verification.** The stats tests need no EAL, so they
   run in the ASan lane and were also built standalone with
   `-fsanitize=thread`: 12/12 pass with no reports. TSan does not model
   standalone fences (`-Wtsan`), so TSan proves every cross-thread access is
   atomic; the mutation runs above are the evidence for the fence ordering.
6. **First consumer: `Track`.** The gate hook's per-worker plain structs became
   a `CounterSet` {batches, packets, bytes}; a batch's three counts are one
   `Update`; `bessctl` reads one `Totals` snapshot instead of three racing
   sums; `reset` changed from `THREAD_UNSAFE` (pause all workers) to
   `THREAD_SAFE`.

#### Benchmark evidence

`stats_bench`, GCC release, medians of 3, `--benchmark_min_time=0.2s`.
Single-thread rows: `omarchy-benchmark --cpu 2 --isolate`; thread rows:
`omarchy-benchmark --cpu 0,2,8,10 --isolate` (threads self-pin).

| row (one batch's accounting = 3 counters) | ns | M/s |
|---|---:|---:|
| worker cells, ungrouped | 0.52 | 1939 |
| worker cells in one `Update` (seqlock pair) | 1.25 | 801 |
| shared line, 3 x `lock xadd` (`fetch_add`) | 10.7 | 94 |
| histogram `Record`, log2 | 1.93 | 519 |
| histogram `Record`, linear 64 x 256 | 2.49 | 403 |
| histogram `RecordBatch` of 32 (per value) | 0.97 | 1036 |

| threads | worker-local `Update` total | shared `fetch_add` total |
|---:|---:|---:|
| 1 | 850 M/s | 88.7 M/s |
| 2 | 1677 M/s | 51.9 M/s |
| 4 | 3374 M/s | 41.7 M/s |

Worker-local accounting scales linearly; a shared atomic counter set gets
slower in total as workers are added (81x apart at four workers). A packed
per-thread layout (correct ownership, one shared line) did not show a
penalty in this tight loop -- store-to-load forwarding hides the line
ping-pong there -- so that row is recorded as a lower bound, not as evidence;
worker slots are padded regardless.

Control side: a 3-counter snapshot of all 64 worker slots costs 384 ns
(4 KiB of slots); 32 counters 2.46 us (20 KiB); a log2 histogram 3.9 us
(36 KiB).

#### Not in K6 (deliberately)

- Gauges (set/max semantics) -- add with the first consumer that needs one.
- A registry/exporter: Phase F's Prometheus exporter consumes `CounterSet` /
  `WorkerHistogram` snapshots and owns naming/labels.
- Migrating other ad hoc per-worker arrays (`Module::deadends_`, port queue
  stats, `Measure`'s histogram): do it as those areas are touched.
- Per-slot NUMA placement (slots of all workers are one allocation).
- For OMEC, subscriber/PDR/URR identities remain application-level semantics.

---

### K7 — route and next-hop abstraction — COMPLETE

**Status: complete (2026-09-25, entry 80).** Source: `core/route/`
(`route_table.{h,cc}`, `router.{h,cc}`), `RcuDomain::dpdk_qsbr()`; tests
`route_test.cc`; benchmark `route_bench.cc`; `IPLookup` migrated.

```text
IPv4 dst --LpmRouteTable (rte_lpm)--> 24-bit value
RouteTable<Value>                      typed face (IPLookup: a gate)
Router:  dst --LPM--> NextHopId --ObjectTable--> NextHop
NextHop  egress gate, NeighborState {resolved, incomplete, unreachable},
         dst/src MAC; RewriteL2(pkt, hop) via K4 writeability checks
```

Ownership: DPDK `rte_lpm` owns the longest-prefix-match algorithm and its
concurrent-reader design; BESS owns prefix validation, the authoritative rule
set (rte_lpm cannot be read back), typed values, the default route, QSBR
wiring, the route/next-hop split and its publication ordering. Applications
own neighbor resolution (ARP/ND), what an unresolved neighbor means, and
policy routing.

#### Decisions and evidence

1. **In place, not rebuild-and-swap.** `rte_lpm`'s build is quadratic (its
   per-depth rule array is searched linearly on every add), so rebuilding per
   change -- what `IPLookup` did since Phase J -- costs a whole table per
   route. DPDK 25.11's `rte_lpm` is designed for one writer changing it in
   place under lock-free readers: every entry is written with
   `rte_atomic_store_explicit`, a new tbl8 group is populated before the
   tbl24 entry pointing to it is published behind a release fence, and freed
   tbl8 groups go through a QSBR defer queue. BESS attaches the runtime's
   `RcuDomain` QSBR (`RTE_LPM_QSBR_MODE_DQ`; new `RcuDomain::dpdk_qsbr()`), so
   reclamation waits on the same worker quiescence as K1 and never blocks the
   writer. This is a deliberate, documented exception to "published objects
   are immutable": the concurrency design is DPDK's own. Consequence stated
   in the API: each route change is atomic to readers; a sequence of changes
   is not one transaction. `Clear()` (wholesale) still builds a fresh
   instance and publishes it via `RcuPtr`.
2. **Correctness gate (entry 34's).** 32,768 routes (mostly /24, /8-/23, and
   /25-/32 nested under earlier /24s) inserted in arbitrary order agree with
   an independent per-length hash LPM on 98,304 keys through both the batch
   and single lookups, and still agree after deleting a third, re-pointing a
   third and re-adding. (This is the gate `rte_fib` failed; `rte_fib` stays
   unimplemented here.)
3. **Concurrent readers only see justified answers.** Two registered readers
   look up keys while the writer churns /26 routes for 500 ms with a 4-group
   tbl8 pool, so nearly every add reuses a just-freed group. Every answer must
   be the covering /16's value or the /26's. With QSBR attached: 0 bad of
   ~3x10^8 lookups per run (3 runs). With `rte_lpm_rcu_qsbr_add` removed: the
   test fails 3/3 (7 unjustified answers in one ~3x10^8-lookup run) -- tbl8
   reuse under a reader is real and the QSBR wiring is what prevents it.
4. **Route/next-hop publication ordering.** Routes live in the in-place LPM,
   next hops in a K2 `ObjectTable` generation behind `RcuPtr`, so a neighbor
   update republishes only next hops and a route change never copies them.
   Rules enforced in `Router`: a route may only name an existing next hop,
   published first with a release fence before the LPM store; readers resolve
   routes, then an acquire fence, then load the next-hop generation; a next
   hop cannot be removed while referenced (`kNextHopInUse`), and its removal
   is published only after `RcuDomain::Synchronize()`.
   `ConcurrentChurnNeverLosesANextHop` (2 readers, 500 ms of
   add-hop/add-route/remove-route/remove-hop churn, ~290K rounds): 0 lost; with
   the grace period removed it fails 3/3 (2-7 lost of ~7.6M batches).
5. **Batch lookup body, chosen by measurement.** `LookupBatch` is a single
   pass of scalar `rte_lpm_lookup` with the hit test and default folded in
   (branch-free), not the `rte_lpm_lookupx4` path `IPLookup` used. A
   K4.5-style body study (`BM_LookupBody`, same table and keys, hugepages)
   found x4 never the fastest body; isolated scalar/bulk bodies were up to
   30% faster on cache-resident tables. Composed into the real path, a
   separate bulk-then-fix-up pass lost to x4 with a SIMD mask, and the
   single-pass scalar body won: 117-127 ns vs 114-134 ns for the raw x4 loop
   on cached rows, and 268-298 ns vs 333-482 ns for the composed x4 version
   on a DRAM-bound 4M-key stream. Prefetching tbl24 entries gave no
   consistent win (-15% to +15%): one independent load per lookup is already
   overlapped by the out-of-order core. Scalar is also the portable path.
6. **`IPLookup` migration.** Its private generation/rebuild code is gone:
   `add`/`delete` are single in-place changes, `clear` swaps a fresh table,
   the /0 route is the default gate, and error codes are preserved (`ENOENT`
   "no such rule"; deleting an unset default succeeds).

#### Benchmark evidence

`route_bench`, GCC release, `omarchy-benchmark --cpu 2 --isolate`, medians of
3, `--benchmark_min_time=0.3s`, EAL on the host's 1 GiB hugepage
(`BESS_DPDK_HUGEPAGE_MB=1024`). ns per 32-address batch; "cached" = a 32K-key
stream drawn from the routes, "DRAM" = 4M uniformly random keys walking the
64 MiB tbl24:

| routes | raw x4 + SSE swap (pre-K7 shape), cached / DRAM | `RouteTable::LookupBatch`, cached / DRAM | `Router::ResolveBatch`, cached |
|---:|---:|---:|---:|
| 1,024 | 114 / 307 | 127 / 268 | 167 |
| 16,384 | 133 / 259 | 117 / 298 | 167 |
| 65,536 | 134 / 222 | 126 / 279 | 168 |

Body study (raw table, ns per 32, hugepages):

| rows | x4 | scalar | bulk | pf+x4 | pf+scalar |
|---|---:|---:|---:|---:|---:|
| 1K, cached | 118 | 82 | 82 | 114 | 84 |
| 64K, cached | 132 | 106 | 107 | 112 | 90 |
| 1K, DRAM | 312 | 240 | 214 | 244 | 225 |
| 64K, DRAM | 220 | 240 | 213 | 216 | 276 |

One route change (4 KiB pages; the rebuild row is rte_lpm build cost):

| routes | in place (K7) | full rebuild (pre-K7 IPLookup) | ratio |
|---:|---:|---:|---:|
| 1,024 | 0.53 us | 9.4 ms | ~17,700x |
| 16,384 | 7.96 us | 34.5 ms | ~4,300x |
| 65,536 | 32.7 us | 341 ms | ~10,400x |

(The 1K rebuild is dominated by zeroing `rte_lpm`'s fixed 64 MiB tbl24; the
in-place cost grows with the rules at a depth because `rte_lpm_add` searches
them linearly.) A neighbor update (`SetNextHop`) republishes the next-hop
table: 1.09 us at 1,024 next hops, 80.7 us at 65,536.

#### Not in K7 (deliberately)

- IPv6 (`rte_lpm6`): same design when a consumer needs it.
- `rte_fib`: still excluded; entry 34's arbitrary-order failure is not
  revalidated, and this gate is the one it must pass first.
- Multi-route atomic transactions: in-place updates are per-route atomic;
  G1's dataplane transaction decides whether to batch via `Clear()`-style
  rebuild or accept per-route visibility.
- ECMP/next-hop groups, per-route/next-hop K6 counters, neighbor resolution.
- Memory: every table carries `rte_lpm`'s 64 MiB tbl24, and `Clear()`
  briefly holds two until the old one is reclaimed.

### K8 — generic IPv4 fragmentation/reassembly — PENDING (consumer-driven)

Add generic packet mechanisms around DPDK fragmentation/reassembly facilities.

Requirements:

- native `PacketHandle`;
- chained packet correctness;
- worker-local or intentionally sharded state;
- NUMA-safe ownership;
- explicit timeout/resource bounds;
- correct cleanup on partial failures.

These may be libraries rather than permanent graph modules.

Lower priority than K1–K3 and K5/K6.

---


## 14. Phase G1 — desired-state API and thin language SDKs — COMPLETE (1.x contract)

After G0 and enough K resources exist to design against real semantics, expose
the new public API. K1–K7 now provide the resource contracts G1 exposes.

### G1 status and plan

- **G1.1 — pipeline API: DONE (2026-09-25, entry 86).**
  `protobuf/control_v2.proto` defines service `bess.pb.v2.Control`
  (`GetPipeline`, `ValidatePipeline`, `DiffPipeline`, `PlanPipeline`,
  `ApplyPipeline`) over desired-state messages (`Pipeline` of ports, modules,
  connections, workers, traffic classes). `core/control/api_v2.{h,cc}` is a
  pure adapter: `FromProto -> ControlPlane -> ToProto`. It is served beside the
  legacy `BESSControl` from one shared `ControlPlane`, so both APIs see one
  runtime, lock and generation. Reads return the generation they observed,
  taken under the same lock (`ControlPlane::*Versioned`), so a client can
  apply with `expected_generation`. Errors are gRPC codes (`ABORTED` for a
  generation conflict) plus a typed `ErrorDetail` in the `bess-error-bin`
  trailer. Verified in process over a real gRPC channel
  (`control_api_v2_test`) and against a running `bessd` from Python.

**G1.2a — live single-table update paths: DONE.** ExactMatch, WildcardMatch
and Router have landed live update paths; generic Mode W operation rings stay
consumer-driven (D-008, §31.3 item 2).
- **G1.2b — dependency-safe transaction engine and resource providers: DONE**
  (D-021–D-025, D-032). ExactMatch, WildcardMatch, Router and Meter
  participate in dependency-ordered transactions. `ApplyTransaction`,
  `GetTransaction` and `ListTransactionResources` provide the unary typed RPC,
  idempotency and resource discovery.
  Every mutating request (`ApplyTransaction`, `ApplyPipeline`) names the
  daemon epoch it was built under, and every generation the API returns comes
  with its epoch: a restarted daemon refuses an older request before any side
  effect (`EPOCH_MISMATCH`, D-106), so a generation is never compared across
  restarts.
  A BUSY answer (reclamation behind readers) is first waited out by the
  daemon itself: up to 5 more attempts over about 6 ms, outside the control
  lock and within the request's deadline (`kBusyRetries`,
  `ConsistencyRpcTest.TheDaemonWaitsOutBusyWithinABound`).
- **D-032 session vertical slice: DONE at basic scope.** One transaction
  creates the ExactMatch action rule, action, K5 meter, next hop and route.
  `session_pipeline_test.cc` drives each stage and rejection/removal path in
  process. Four live-daemon tests check forwarding, metering, teardown and
  updates under traffic; the traffic-under-update case churns action-mode
  ExactMatch rules/actions, not the full meter/route chain.
- **G1.2d — transaction-integrated scope snapshots: DONE as the generic
  primitive (M8, D-050).** `ScopeCell`/`ScopeTable` (a packed meter+next-hop
  word that nothing used) were replaced by `dataplane::ScopeTable<Version>` /
  `ScopeResource<Version>`; a request can ask for `CONSISTENCY_SCOPE_SNAPSHOT`
  and gets `VISIBILITY_SCOPE_SNAPSHOT`, or a typed refusal. The reference
  vSwitch's policy root is a shipped consumer (D-197); `VISIBILITY_ATOMIC` is
  deprecated and never sent.
- **Other G1.2 follow-ons:** the live Mpps benchmark (D-027) covers unary
  ExactMatch rule churn; `live_transaction_bench --chain session` covers the
  full classifier→Meter→Router chain with failure injection that is refused
  after reservation and must roll back (`docs/benchmarking.md`).
  Production streaming is public: `Control.TransactionChannel`
  carries 1..64 independent transactions per frame over 1..64 persistent
  streams, driven by the Go, C++ and Python SDKs (D-210). The proto in
  `protobuf/tests/ingress_bench.proto` remains benchmark-only.
- **G1.3 — `GetSystem` / `GetCapabilities`: DONE.** `GetCapabilities` (version,
  RPCs, plugin API, classes, plugins, ports, resources), `GetSchema` (every
  init and command argument type with its descriptors, D-105) and `GetSystem`
  (one coherent pipeline, placement, capabilities and status snapshot, D-225)
  are served; the Go, C++ and Python SDKs expose `GetSystem`.
- **G1.4 — resource stats and events: DONE at the shipped surface (D-211).**
  The bounded event channel is `stats::EventHub` with `WatchEvents`
  (sequence, explicit gaps, daemon epoch, per-worker rings);
  `WatchCounters`/`watch_counters` narrow it to counter crossings; a module
  reads its own stats through its actions (`get_counts`, `get_status`,
  `get_changes`), and D-210 returns an operation's final values with the
  removing transaction. No generic `GetStats`/`WatchStats` RPC: D-159's
  owner rule and the one consumer decided against it (D-211).
- **G1.5 — Go SDK: DONE** (`sdk/go`); it is the SDK for external controllers
  such as the UPF (D-104).
- **G1.6 — C++ SDK: DONE** (`sdk/cpp`, `libbess-sdk` and the `bess-sdk` .deb).
  Both SDKs run one conformance suite live (`sdk/conformance/cases.json`, a
  driver per SDK, integration test `control_sdk_conformance`), so they cannot
  drift (D-104).
- **G1.7 — C++ `bessctl` on the public C++ SDK: DONE** (D-104; replaces the
  Python bessctl, removed by D-140). `bessctl/`'s code is on the SDK
  alone and ships inside bessd: `bin/bessctl` is a symlink to bessd, which
  runs the client under that name or as `bessd ctl` (D-120); the standalone
  `bessctl-standalone` links `libbess-sdk`, and each release ships it as one file at the
  architecture's base ISA, loading glibc only (D-136). JSON and YAML manifests (D-108; `get`, `validate`,
  `diff`, `plan`, `apply`; resource entries committed after the pipeline), `schema`, `status`,
  `resources`, `metrics`, `events`, module commands over control_v2
  (`command`, D-115), and administration over the v2 Admin
  service (D-107: `ports`, `pools`, `plugin`, `capture`, `pause`, `resume`,
  `shutdown`); live suite `live_bessctl` (tests/live, C++). Task placement is desired state, and
  all 39 `conf/samples` are manifests, each applied live (D-109, D-110,
  D-111, D-114, D-134); no `.bess` script ships (D-134: the metadata graphs are a
  C++ test, the port and plugin scripts manifests, perftest retired). The legacy
  commands are retired (D-226): `.bess` is gone (D-134), no interactive shell
  is carried, and `daemon start` belongs to the service manager or container,
  which starts `bessd` itself (forking by default, foreground with `-f`);
  `bessd` checks and holds its own pidfile and instance lock (D-031; none with
  `-f` unless `-i` names one).
- **G1.8 — v2 Admin service: DONE at D-104's scope (D-107).** Plugins, port
  status, capture into a client FIFO, packet pools, pause/resume of every
  worker and shutdown, epoch-checked like Control, in both SDKs and bessctl.
  Per-worker control, gate hooks other than capture and resume hooks stay on
  the legacy service; module and gate statistics belong in metrics (G1.4).
- **G1.9 — HTTP inside bessd: DONE at D-104's scope (D-125).** Off unless
  `--http_addr HOST:PORT` names an address (the host is required; beyond
  loopback is logged as unauthenticated). Protobuf-JSON over every unary
  Control RPC (`POST /v2/<Method>`), `WatchEvents` as server-sent events
  (`GET /v2/events`), Prometheus `GET /metrics` (replaces
  `tools/bess_prometheus.py`, deleted), and a compiled-in status page on
  that JSON API (`GET /`). Each request is a call on bessd's own gRPC server
  over an in-process channel: one code path, one authorization point. Web
  pages are kept out (DNS rebinding included) by Host, Origin,
  Sec-Fetch-Site and JSON Content-Type checks. Not on HTTP: the Admin
  service, TLS, authentication.

The old imperative API should not constrain the ideal end state.

A v2-style service should be coarse-grained and desired-state oriented.

Conceptually:

```protobuf
service Bess {
  rpc GetSystem(...) returns (...);
  rpc GetCapabilities(...) returns (...);

  rpc ValidatePipeline(Pipeline) returns (ValidationResult);
  rpc PlanPipeline(Pipeline) returns (PlanResult);
  rpc ApplyPipeline(ApplyPipelineRequest) returns (ApplyResult);
  rpc GetPipeline(...) returns (Pipeline);
  rpc DiffPipeline(...) returns (PipelineDiff);

  rpc ApplyDataplaneTransaction(DataplaneTransaction)
      returns (DataplaneTransactionResult);

  rpc GetStats(...) returns (...);
  rpc WatchStats(...) returns (stream ...);
  rpc WatchEvents(...) returns (stream ...);

  rpc Shutdown(...) returns (...);
}
```

Exact API should be designed only after G0/K primitives exist.

### 14.5 G1.2 — dataplane resource transactions (design, 2026-09-25)

#### Why: controllers do ordering and rollback today

The `ModuleCommand` path works: each command is live-safe and atomic to packets
(Phase J, K1–K7). What it cannot express is a change that spans entries or
modules. The OMEC UPF (`omec-project/upf`, `pfcpiface/`) shows the cost
concretely:

- `bess.go: SendMsgToUPFWithCompletion` programs one PFCP session by spawning
  one goroutine per PDR/FAR/QER. Each fires its own `ModuleCommand` at a
  different module (`pdrLookup` WildcardMatch, the FAR ExactMatch, the session
  and application QoS tables), concurrently and in no order. Packets can
  observe a PDR whose FAR or QER is not there yet.
- `addPDR` expands each PDR's port ranges in Go into a Cartesian product of
  ternary WildcardMatch entries, one RPC per entry, and uses only the first
  QER of the PDR.
- On a timeout "an unknown subset of its rules [is] programmed and still in
  flight", so the controller has to answer "accepted" for a session it cannot
  verify.
- `messages_session.go` implements rollback in the client: a compensating
  delete after a rejected establishment, and a restore-after-remove sequence
  for a rejected modification. About 80 lines of comments reason about
  stranded rules, moved keys, and "a window rather than a wrong state" in
  which packets are blackholed.

Principle (section 14.2, user-confirmed 2026-09-25): **clients do not order
BESS internals or roll anything back.** The v4 UPF end-state document
(`modernized_bess_omec_upf_end_state_v4.md`, sections 26 and 46–48, M4)
reaches the same conclusion, and sequences it as: an OMEC-owned immutable
aggregate `UpfGeneration` first, then the generic G1 mechanism extracted from
real shared consumers. G1.2 follows that sequencing.

#### Performance requirements (user direction, 2026-09-25)

Insertion speed matters. Borrow nothing from how today's controllers work
around the API. Specifically:

1. **Single-module inserts must not regress, and should get faster.**
2. **No impact on the dataplane hot path:** a lookup that hits executes the
   same loads it does today.
3. **Cross-module transactions stay fast,** with at most one extra dependent
   load, and only for consumers that opt into scope atomicity.

Baseline measured 2026-09-25 (`modules_exact_match_bench` `BM_RebuildCost`,
`omarchy-benchmark --cpu 2 --isolate`). The Phase J/K3 immutable-generation
design rebuilds the whole classifier on every `add`: **86 us at 1K rules,
0.78 ms at 10K, 7.9 ms at 100K per insert -- about 126 inserts/s at 100K.**
WildcardMatch, K5 `MeterSetBuilder::Build` and K2 `ObjectTableBuilder` follow
the same O(table)-per-change pattern. Only K7 routes (in place, 0.5-33 us) are
already O(change). Live safety was bought with O(n) writes; G1.2 buys it back
without giving up live safety.

#### Why tables are rebuilt today, and why that has to go

Phase J and K3 made every table update build a new immutable generation and
publish it through RCU. That gave lock-free readers, simple reasoning, and
atomic multi-rule visibility -- at O(table) per insert. It cannot reach
millions of entries. Other modules are worse off: L2Forward's `add`/`delete`,
ACL's rules and HashLB's gates are `THREAD_UNSAFE`, so each change pauses
every worker.

#### Mechanism: three update modes, chosen per table

A module picks, or the runtime picks for it, how each of its tables is
updated. The module's lookup code stays an ordinary lookup in every mode.

**Mode C -- concurrent shared table, direct insert (the default for large
tables).** One shared table; the control thread is its single writer and
inserts directly, O(1); workers read lock-free. BESS writes no new concurrent
data structures. It uses DPDK's:

- `rte_hash` with `RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF` for exact matches,
  plus `rte_hash_rcu_qsbr_add` (defer-queue mode) on the runtime's `RcuDomain`
  QSBR, so deleted key slots are reused only after workers quiesce. This is
  the same wiring K7 uses for `rte_lpm`.
- `rte_lpm` + QSBR for prefixes (K7, done).
- Write-once object slots for K2 actions and K5 meters, reached through an
  atomically stored id or pointer.

The one hot-path question is the cost of `rte_hash`'s lock-free lookup: it
re-reads a table change counter to catch concurrent key moves. That must be
measured against today's generation cuckoo before adoption (G1.2a).

**Mode W -- worker-applied, by message passing (for tables that must stay
plain).** The control thread posts typed ops to a per-worker SPSC ring
(`rte_ring`, one producer and one consumer). Each worker drains its ring
**at the end of a scheduler round, before the next one** -- the same point
where it already reports RCU quiescence -- and applies the ops to a table
only it touches:

- a **replica** per worker (for small/medium read-mostly tables: L2Forward's
  MACs, ACL rules, HashLB gates); or
- a **shard** it owns (flow and session state already partitioned by RSS:
  NAT flows, future UPF session state).

The hot path pays nothing: the table needs no synchronization at all, and the
only added work is one ring-empty check per scheduler round, not per packet.
The worker acks each ring batch through a completion counter. The control
thread returns when every worker has acked, or returns a generation to wait
on. All ops of one transaction are applied between the same two rounds, so a
worker never processes a batch that sees half a transaction -- **per-worker
atomicity across modules, with no indirection cell**. Costs: replicas
multiply memory by the worker count, and an update takes effect within one
round (microseconds under load; an idle worker drains on wake-up). Prevalidation
runs once on the control side against a control-side copy, so every worker's
apply is deterministic and cannot fail.

**Mode G -- generation swap: last resort only.** User direction
(2026-09-25): never rebuild a table unless the problem is unsolvable any other
way. G remains for a few special scenarios: a deliberate bulk load or replace
of a whole table (an initial million-route load, a restore), and structures
that have no incremental update at all -- `rte_acl` compiles its whole trie
on every build. Small ACLs therefore go to W (replicas updated in place, no
compile), and a large, frequently changing rule set waits for K3.8's range
backend to decide its update path. Small configuration (gate lists, a few
rules) goes to W, not G.

**Automatic selection.** Like `ResolveLookupBody`: the runtime chooses from
table size, worker count, modification rate and who writes the table. The
default is C for shared tables. W-shard is for tables the data path writes
(flows) and for modification rates beyond one writer. W-replica is for small
tables while `table_bytes x workers` fits a memory budget. G is only for an
explicit bulk load. A module can force a mode; `BESS_UPDATE_MODE` overrides
it for experiments.

#### G1.2a experiment results (2026-09-25)

`update_scale_bench` (`core/dataplane/`), GCC release, 8-byte keys, the EAL on
the host's 1 GiB hugepage, `omarchy-benchmark --isolate`. Mode C is DPDK
`rte_hash` with `RW_CONCURRENCY_LF` plus `rte_hash_rcu_qsbr_add` (defer
queue); "cuckoo-gen" is today's ExactMatch table (CuckooMap with the staged
batch probe).

**E1 -- one table, one thread (ns per key; churn = delete + insert, ns per op):**

| entries | cuckoo-gen hit / miss | rte_hash hit / miss / churn | rte_hash-LF hit / miss / churn |
|---:|---|---|---|
| 1K | 11.1 / 4.1 (insert: O(n) rebuild) | 9.7 / 5.6 / 25 | 9.8 / 5.8 / 52 |
| 64K | 12.2 / 5.1 | 11.5 / 5.8 / 35 | 11.5 / 5.8 / 61 |
| 1M | 25.6 / 18.8 | 22.9 / 11.0 / 128 | 24.0 / 13.2 / 235 |
| 4M | 33.7 / 32.3 | 33.9 / 21.3 / 139 | 33.6 / 21.5 / 260 |
| 10M | 38.0 / 35.2 | 36.0 / 23.7 / 147 | 37.3 / 24.2 / 270 |

Lock-free `rte_hash` lookups equal or beat today's table on hits at every size
and are 30-35% faster on misses from 1M up; its change-counter check costs
about nothing over plain `rte_hash`. Inserts go from O(table) (7.9 ms at 100K)
to 52-270 ns. **Mode C has no hot-path regression and is the default.**

**E2 -- 4 workers (CPUs 0, 2, 8, 10) plus 1 control thread (CPU 4); Mlookups/s
total, modifications/s applied:**

| entries | churn | shared-LF lookups / mods | partitioned lookups / mods |
|---:|---|---|---|
| 1M | 0 | 232.6 / -- | 229.5 / -- |
| 1M | 1M/s | 194.5 / 0.995M | 185.8 / 0.993M |
| 1M | max | 248.9 / **4.5M** | 109.0 / **36.6M** |
| 4M | 1M/s | 128.7 / 0.990M | 89.5 / 0.987M |
| 4M | max | 126.8 / **4.2M** | 14.2 / **36.5M** |
| 10M | 0 | 134.6 / -- | 87.8 / -- |
| 10M | 1M/s | 111.8 / 0.981M | 80.6 / 0.973M |
| 10M | max | 104.9 / **4.3M** | 10.1 / **34.3M** |

(Under churn, hit% falls in both modes alike, because workers keep probing
the original keys; the ~100 Mlookups/s-level rows are comparable. At "max",
partitioned lookups collapse because the rings are always full: the workers
are spending their time applying ops, by construction.)

What the data says:

- **1M modifications/s against a shared 10M-entry table costs lookups almost
  nothing** (113.7 -> 111.8 Mlookups/s) and uses about a quarter of one writer
  core (one writer peaks at 4.2-4.5M ops/s).
- **Worker-owned partitions scale writes, not reads, on this machine.**
  Aggregate apply capacity is 34-148M ops/s -- workers apply their own ops
  and free deleted slots at once, with no grace period. Lookups are equal to
  shared at 1-2 workers and **slower** at 3-4 workers for large tables, even
  though a lone shard is 38% faster single-threaded (E3: 23 ns vs 37 ns at
  10M/4). The multi-worker penalty is not explained yet; it needs hardware
  counters (Phase L1) and a server-class part before any conclusion.
  **Partitioning becomes first-class for write-heavy tables and
  data-path-written state, not as a lookup-cache optimization.**
- **Headroom must cover churn times grace period.** A 1K-entry shared table
  with 25% headroom stalled 231K times at 1M/s (adds waiting for the defer
  queue); from 64K up there were no stalls. Sizing rule: spare slots >=
  modification rate x the longest expected grace period, times a safety
  factor.
- **Two harness bugs, found and fixed,** recorded so later experiments avoid
  them: (1) partitioning by a CRC with a different seed is not independent of
  the table's CRC for fixed-length keys (it differs by a constant XOR), which
  crowded every shard into a quarter of its buckets; (2) timing must start
  only after every thread has built its inputs.

**E-cores (CPUs 12-19; E2 on 12-15 + control 16).** Same shapes at about
55-60% of P-core lookup throughput, with one difference that matters when
options are consolidated: **on E-cores today's cuckoo beats `rte_hash` for
cache-resident tables** (1K: 15.3 vs 17.6 ns hit; 64K: 16.4 vs 20.7), while
`rte_hash` wins from 1M up (1M: 25.0 vs 35.5; 10M: 43.4 vs 56.5). LF churn is
90-366 ns per op. E2 on E-cores at 10M: shared 72.6 Mlookups/s idle and 81.9
at 1M mods/s; writer peak 3.2M ops/s; partitioned apply 10-41M ops/s.

**E4 -- ingress (`core/dataplane/ingress_bench.cc`, benchmark-only service
`protobuf/tests/ingress_bench.proto`).** M ops/s decoded, and decoded +
applied into a 1M-key LF `rte_hash` (one writer, no concurrent readers):

| transport (P-cores) | batch 1 | 16 | 256 | 4096 |
|---|---:|---:|---:|---:|
| unary RPC, one message per op (UDS) | 0.015 | 0.23 | 2.8 | 8.4 / 6.3 applied |
| unary RPC, packed 16 B records (UDS) | 0.014 | 0.22 | 3.0 | 26 / 10 applied |
| client stream, packed (UDS) | 0.12 | 2.0 | **19 / 18 applied** | 71 / 14 applied |
| client stream, packed (TCP loopback) | 0.11 | 1.7 | 20 / 20 applied | 75 / 15 applied |
| shared-memory SPSC ring, two processes (pinned) | -- | -- | -- | 78-275 decode / 18-24 applied |

E-cores give the same picture: stream-packed at 256 is 18-21M ops/s;
shm-ring decodes 169-176M.

Conclusions:

- **One RPC per operation -- the pattern today's controllers use -- caps
  ingress near 15K ops/s** (about 70 us per round trip). That is the real
  limit of the current approach, not gRPC itself.
- **gRPC is not the bottleneck when the API streams packed batches:** 256-op
  batches on one stream carry about 20M ops/s including the table apply.
  Beyond that the single table writer limits, not the transport. **Decision:
  keep gRPC for G1.2c, and make the transaction API streaming with packed
  fixed-width op records** (a repeated message per op costs 2-3x at large
  batches).
- **A shared-memory channel (the VPP API's model) is 10x+ beyond any table
  writer** -- worth it only past about 20M ops/s per stream, or for latency.
  Keep it as a measured option (a plain SPSC ring of fixed records is
  enough). Zero-copy IPC frameworks (iceoryx2, Cap'n Proto/FlatBuffers over
  shared memory) solve a problem this workload does not have yet.

**Capacity by layer (measured, this laptop):** unary per op about 15K ops/s;
gRPC stream about 20M ops/s per stream; one shared LF table writer about
4.3M ops/s with 4 workers reading (14-24M with none); worker-owned shards
34-148M ops/s; shm ring 78-275M ops/s decode. So "1M modifications/s at 30
Mpps" is far from any limit. The dimensioning ceiling is about 4M ops/s per
shared table, scaled out with a writer per table and with worker-owned
shards, fed by one or more gRPC streams.

#### Designing for 1M modifications/s at 30 Mpps

Budget: 30 Mpps with 1-3 table lookups per packet is 30-90M lookups/s. From
E2, 10M-entry shared tables serve about 26-34M lookups/s per worker, so
lookups alone take 1-3 workers' worth of time. The whole pipeline, at a
roughly 150-300 ns per-packet budget, needs about 5-9 workers. Plan:

1. **Tables:** mode C (DPDK lock-free `rte_hash`, `rte_lpm`, write-once object
   slots) sized with churn headroom. The measured hot-path cost of 1M/s churn
   is under 2%.
2. **Writers:** one writer thread per shared table, not one control thread
   for everything. A 1M/s session rate is 2-3 table ops per modification
   (classifier + action + meter), about 2.5M table ops/s -- more than half of
   one writer's peak -- so independent tables get independent writers, fed by
   SPSC rings. Where one table's rate exceeds a writer (above ~4M ops/s), or
   the data path writes it, the table becomes worker-owned (W-shard, 34M+
   ops/s).
3. **Control ingress (measured in E4 -- not the bottleneck when streamed):** At 1M ops/s,
   unary gRPC per op (tens of microseconds) and a protobuf `Any` per op do not
   fit. Use batched or streaming RPCs (hundreds to thousands of ops per
   message), a compact packed op encoding (fixed-width records rather than
   nested `Any`), and several ingestion threads decoding in parallel,
   partitioned by table or scope so writers never contend. E4: 256-op
   packed batches on one gRPC stream carry about 20M ops/s including the
   apply.
4. **Reclamation:** batched grace tokens (one per transaction or per writer
   batch), reclaimed by the writer threads; the defer-queue depth follows the
   headroom rule.
5. **Transactions:** reserve/publish as above; the publish stores are
   nanoseconds -- the cost is validation and reservation, which parallelizes
   per writer.
6. **Hot path:** unchanged -- workers run the same lookups, report quiescence
   where they already do, and (for W tables) check one ring per round.

#### Consolidating options afterwards

Once mode C is in the modules and measured, the backend laboratory shrinks
(user direction): K3 today carries Cuckoo, `rte_hash` position and data,
direct and small exact backends, and CuckooMap underpins several modules.
Keep one default per shape, chosen by the E1 evidence: LF `rte_hash` for
shared exact tables beyond cache on every core type, plus -- only if an
E-core or small-table deployment needs it -- the cuckoo path for
cache-resident tables, where it is 13-20% faster on E-cores. Direct/small
backends stay only where a module has a measured need. Retire the rest in
one reviewed change, with benchmarks before and after.

#### Existing modules under the modes

| module | today | target |
|---|---|---|
| ExactMatch | **done (entry 91)**: was a K3 generation rebuilt per add (47 ms at 100K through the module) | C: `rte_hash` LF + QSBR, 0.30 us per add at any size; P-core hits unchanged, small-table misses +0.7-2 ns/pkt |
| WildcardMatch | generation rebuilt per add | C: one LF `rte_hash` per tuple; a new mask is a G swap of the tuple list (O(tuples)) |
| IPLookup | K7 in place + QSBR | C (done) |
| L2Forward | own table; add/delete pause every worker | W-replica (small tables), or C by moving to LF `rte_hash` |
| ACL / HashLB / other small config | pause every worker per change | W-replica or G (tiny); no global pause |
| NAT | flow table written on the data path | W-shard: each worker owns its flows; control queries via ring |
| K5 meters | builder rebuild per change | C: slab slot + atomic pointer store |
| K2 action tables | builder rebuild per change | C: write-once slots, atomic id publish |

#### Transactions on top of the modes

- **Reserve (all fallible work, nothing visible):** validate against the
  control-side copies; allocate ids and slots; check capacity; for C tables
  write entries into reserved slots without publishing them; for W tables
  prebuild the per-worker op batches.
- **Publish (infallible):** C tables publish in dependency order (referents
  before referrers; removal in reverse, with retirement under one grace token
  per transaction, reclaimed asynchronously). W tables post one batch per
  worker and apply it between rounds. A transaction that spans both publishes
  C referents first, then the W batches, then C referrers.
- **Scope atomicity:** free per worker in mode W; opt-in with one indirection
  cell (one extra load, only for modules that choose it) for C tables.

#### What BESS provides on top

1. **Resources.** A module or plugin may register named resources
   (`upf/pdr-v4`, `upf/actions`, `upf/meters`, `em0/rules`) implemented by the
   update modes above. Registration is opt-in; `ModuleCommand` is unchanged,
   and gets the O(1) insert too, because it drives the same table.
2. **Scopes and `ReplaceScope(scope, objects)`,** the desired-state primitive:
   BESS diffs a scope's current objects against the desired set and emits the
   minimal op list.
3. **One transaction per RPC** -- `ApplyDataplaneTransaction{request_id,
   expected_generation?, replace_scopes[], ops[]}` -- running reserve/publish.
   A batch of plain ops (no scope) is also the fast bulk path: one RPC, many
   entries, which amortizes the per-RPC cost that one-RPC-per-entry clients pay
   today.
4. **Idempotency:** a bounded `request_id` window; `GetTransaction(request_id)`
   for timeouts.
5. **Conflicts:** `expected_generation`, rejected with `ABORTED` before
   reserving.

#### Semantics, stated precisely

- **All-or-nothing:** a failed transaction was never visible.
- **Reference-safe:** a packet never resolves an id to a missing object.
- **Per-op atomic** by default; **per-scope atomic** with the opt-in cell.
- **Mutable state survives modifies:** a meter or counter keeps its state when
  its spec is unchanged (the write-once slot holds the policy; the state is
  referenced, not copied).
- **Id reuse is deferred** past a grace period, and past RX-queue drain once
  C-HW MARK offload exists (v4 section 48).
- **Routes are separate from sessions:** `ApplyRouteSet(domain, routes)`,
  with a whole-set replace done as a K7 build-and-swap.

#### Acceptance targets (measured in G1.2a/b; recorded, not promised)

| measure | today | target |
|---|---:|---:|
| ExactMatch single insert at 100K rules, in process | 7.9 ms | < 1 us (O(1)) |
| K2 action / K5 meter insert, in process | O(capacity) rebuild | < 0.5 us |
| Batched ops over one RPC | one RPC per op | >= 500K ops/s |
| UPF-shaped session (about 8 objects) in process | N RPCs + client rollback | >= 100K sessions/s |
| Hit-path lookup (exact, masked, LPM, action) | -- | unchanged within run-to-run noise |
| LF `rte_hash` lookup vs today's generation cuckoo | -- | measured; adopt C only within noise, else W-replica or a C++ variant chosen by benchmark |
| Mode-W cost per scheduler round (empty ring) | -- | a single check; no per-packet cost |
| Update latency, mode W | -- | at most one scheduler round |

#### Worked examples (Go SDK sketches; PFCP semantics stay in OMEC)

Establishment. Today: N concurrent `ModuleCommand`s plus a compensating
delete. With G1.2:

```go
tx := bess.NewTransaction(requestID)
tx.ReplaceScope("session:0x1a2b",
    bess.Obj("upf/meters",  meterID, &bess.TrTcm{Cir: 12_500_000, Cbs: 64 << 10, Pir: 25_000_000, Pbs: 128 << 10}),
    bess.Obj("upf/actions", actUL,   &upfpb.PdrAction{Far: farPlanUL, Qers: []uint32{meterID}}),
    bess.Obj("upf/actions", actDL,   &upfpb.PdrAction{Far: farPlanDL, Qers: []uint32{meterID}}),
    bess.Obj("upf/pdr-v4",  keyUL,   &upfpb.PdrRule{Precedence: 100, Action: actUL}),
    bess.Obj("upf/pdr-v4",  keyDL,   &upfpb.PdrRule{Precedence: 100, Action: actDL}),
)
res, err := client.Apply(ctx, tx) // one RPC: Applied, or Rejected with nothing visible
```

Modification. Today, `messages_session.go`'s restore-after-remove rollback.
With G1.2, the same call with the desired v17 objects. BESS computes that only
`actDL` changed (a new FAR plan) and reserves one write-once action slot for
the new plan. With the scope cell, it writes the session's new program slot
and publishes it with one store; without it, it swings the downlink PDR's
value to the new action id. The meter keeps its token state (unchanged spec).
The old action slot is retired after a grace period. A rejection happens
entirely in the reserve phase, so v16 was never disturbed and there is
nothing for the client to restore.

Deletion. `tx.ReplaceScope("session:0x1a2b")` with no objects. BESS clears
the PDR signatures first, so no new packet can acquire the session's actions,
then retires the actions and meters under one grace-period token, and
releases their ids only after it. This is v4 section 48's order, executed in
`bessd` rather than by the controller, and the writer does not wait for it.

Timeout. The Go side's context expires. It calls
`client.GetTransaction(ctx, requestID)`, which returns `Applied`, `Rejected`
or `NotFound` (never received). On `NotFound`, retrying with the same
`requestID` is safe.

Conflict. Two controllers race. Each sends the generation it read; the loser
gets `ABORTED`/`CONFLICT` and re-reads.

Port ranges. The PDR carries semantic `[lo, hi]` intervals. The resource
compiles them via K3 (the pending `rte_acl` range backend, section 28), and
the Cartesian product of ternary entries disappears from Go.

#### Build order and gates

1. **G1.2a -- measure, then make single-module inserts O(1).**
   - **Measure first.** LF `rte_hash` (+QSBR) lookup against today's
     generation cuckoo, hit and miss, from 1K to 10M entries; insert and
     delete rates; per-op cost in process and via `ModuleCommand` RPC for
     ExactMatch, WildcardMatch, L2Forward, IPLookup and meters.
   - **Build the two mechanisms.** Mode C wiring (`rte_hash` LF + runtime
     QSBR, write-once object slots) and mode W (per-worker SPSC op rings
     drained at the scheduler-round boundary, completion counters, the
     control-side prevalidation copy). Mutation-checked concurrency tests for
     both: no false miss or torn entry in C; no half-applied batch in W.
   - **Move the modules.** ExactMatch and WildcardMatch to C (or W-replica
     when small), L2Forward, ACL and HashLB off the global pause (W or G),
     with the automatic mode choice.
   - **Prove the hot path is unchanged** with the existing classifier,
     module and table-scale benchmarks.
   This step alone fixes today's O(n) inserts and pause-per-command modules,
   independent of any transaction API.
2. **G1.2b — resources and transactions in C++:** a registry in
   `RuntimeState`; reserve/publish with reference validation;
   dependency-ordered publish; grace-period retirement batched per
   transaction; deferred id reuse; the opt-in scope cell. Unit-tested without
   RPC; the session-rate target measured.
3. **G1.2c — RPC:** `ApplyDataplaneTransaction` and `GetTransaction` in
   `control_v2.proto`, the idempotency window, and ExactMatch/WildcardMatch
   rule sets exposed as resources (`ModuleCommand` kept). Batched-op RPC
   rate measured.
4. **G1.2d — first real consumer:** the in-tree OMEC UPF plugin (v4 M1) on
   `upf/pdr-v4`, `upf/actions`, `upf/meters` plus the scope cell; its interim
   `ApplySession` becomes a `ReplaceScope` client. G1.5's Go SDK carries the
   builder.

### 14.1 C++ remains authoritative

Business logic lives in `bessd` C++.

The gRPC layer performs:

```text
FromProto
  ↓
ControlPlane call
  ↓
ToProto
```

No client is responsible for rollback or ordering BESS internals.

### 14.2 SDK philosophy

SDKs are intentionally thin.

Go SDK responsibilities:

- ergonomic typed builders;
- obvious local type validation;
- serialization;
- RPC;
- typed errors;
- generation/conflict handling.

C++ SDK responsibilities are equivalent.

Python may remain temporarily while migration is in progress.

SDK transaction builders must **not** implement transactions as ten sequential RPCs plus client-side rollback.

For example:

```go
tx := client.NewDataplaneTransaction()

action := tx.AddAction(...)
tx.AddMeter(...)
tx.AddClassifierEntry(..., action)

generation, err := tx.Commit(ctx)
```

`Commit()` serializes one transaction request.

### 14.3 OMEC relationship

OMEC can remain Go.

That does not reduce the value of a robust C++ control plane; it increases it.

Responsibility split:

```text
OMEC Go:
    PFCP
    PDR/FAR/QER interpretation
    session lifecycle
    precedence/policy
    compile domain semantics to generic BESS resources

BESS C++:
    graph/resource validation
    dependency ordering
    object lifetime
    generations
    transactions
    rollback/abort
    worker coordination
    pause vs live-publication decisions
    generic resource publication

Go SDK:
    thin typed binding
```

This keeps all language clients consistent and prevents each SDK from becoming a partial reimplementation of BESS.

### 14.4 C++ bessctl

A future C++ CLI should use the same public transactional API.

Keep `bessctl` and `bessd` separate processes.

A Unix-domain-socket gRPC transport remains attractive for local management and permissions.

Do not fold the CLI into the privileged daemon merely because both are C++.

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

Current Ubuntu CI GCC 13.3 / Clang 18.1 can compile the tree at C++23.

Local newer compiler verification has also succeeded.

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


### Retained research detail (2026-09-17)


User asked to survey what current C++ language-level and compiler-ecosystem
work (the kind of thing Lemire/Sutter/Godbolt et al. keep publishing about)
could plausibly move more of this codebase's bug classes to compile time or
harden it for free, and to fold anything worthwhile in here rather than
start implementing — this phase (and Phase I) already exists for exactly
that purpose. **Nothing below is adopted or scheduled; it's backlog input
for whoever picks up Phase H.** Every item's real-world performance cost
(where known) is stated explicitly, per standing instruction to always
check that before recommending a hardening feature — a feature that
"eliminates a bug class" by adding cost to the packet hot path is a
tradeoff decision for Phase H to make deliberately, not something to
enable blindly.

- **`-fhardened` (GCC ≥14, GNU/Linux only)** — one meta-flag bundling
  `-D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -ftrivial-auto-var-init=zero
  -fPIE -pie -Wl,-z,relro,-z,now -fstack-protector-strong
  -fstack-clash-protection -fcf-protection=full`; it only fills in flags
  not already set on the command line, so it composes safely with this
  repo's existing `-Wall -Wextra -Werror` etc. **Performance**: most of
  these sub-flags are the same low-single-digit-percent-or-less overhead
  already standard in production Linux builds (stack protector, RELRO,
  CET) — but `-D_GLIBCXX_ASSERTIONS` specifically (libstdc++ container/
  smart-pointer precondition checks) has measured up to ~6% slowdown in
  some libstdc++ versions on containers-heavy code, and
  `-ftrivial-auto-var-init=zero` adds a real per-function stack-zeroing
  cost. **Recommendation for this repo**: safe to turn on for
  `bessctl`/control-plane C++ (Phase G) without much thought; for
  `bessd`'s dataplane build, benchmark `_GLIBCXX_ASSERTIONS` and
  `-ftrivial-auto-var-init` specifically against `core/*_bench.cc` before
  enabling — don't assume the "it's usually fine" number applies to a
  per-packet hot loop without checking, the same way Stage 1's
  `priv()`/`metadata()` change was checked by diffing actual generated
  assembly rather than trusting noisy sub-nanosecond timings alone (see
  commit 17 above — that objdump-diff technique, not just
  `--benchmark_min_time`, is the right verification method to reuse here).
  ([OpenSSF hardening guide](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html))
- **C++26 Standard Library Hardening (P3471R4, P3697, P3878)** — turns
  many stdlib UB cases (`std::vector::operator[]` out of bounds, null
  smart-pointer deref, etc.) into a terminating contract violation instead
  of silent corruption, once compilers ship it as the standard's default
  rather than a vendor flag. GCC 15/16 and MSVC 19.44 already partially
  implement the underlying checks today via `_GLIBCXX_ASSERTIONS` (same
  mechanism `-fhardened` above enables) — so this is not a new thing to
  adopt, it's the standardization of what's already actionable today.
  Track it for when it becomes default-on rather than opt-in.
  ([P3471R4](https://www.open-std.org/jtc1/sc22/wg21/docs/papers/2025/p3471r4.html))
- **GCC `-fanalyzer`** — evaluated, not a good fit yet: GCC's own C++
  support for it remains weak, and it shows a higher false-positive rate
  than tools like Cppcheck specifically on template-heavy C++ (this
  codebase's `core/utils/*.h` templates, `Module`'s CRTP-adjacent patterns,
  etc.) — revisit once its C++ mode matures rather than adding it to CI
  now and fighting noise.
- **C++26 reflection (`<meta>`) and contracts** — confirms this doc's
  existing caution was already correctly calibrated, not outdated: GCC
  16.1 shipped both, but GCC's own release notes say explicitly **"not
  recommended for production use"** — incomplete, may still change before
  the final standard's implementations converge. No change to the
  "revisit once non-experimental" stance already in this phase.
- **C++26 `std::simd` (§29.10)** — likewise still incomplete in both GCC
  (`simd.loadstore`/`simd.permute.dynamic` missing, `simd.math` partial)
  and Clang (further behind) as of mid-2026. Confirms the existing
  "prototype only, compare against scalar/x86/ARM kernels before ever
  defaulting to it" stance in this phase needs no change yet.
- **C++29 "Profiles" (P3589 framework + P3984 type-safety profile,
  Dos Reis/Stroustrup)** — the actual successor to the "Safe C++"
  proposal that flamed out of C++26 consideration. Proposes
  `[[profiles::enforce(...)]]`/`[[profiles::suppress(...)]]` annotations
  turning on compiler-enforced Bounds/Lifetime/Type/Initialization safety
  subsets *as a first-class language mechanism*, opt-in per
  TU/block/statement. This is directly relevant to Phase I's whole
  premise (hand-rolled strong IDs, scoped enums, etc., to catch invalid
  states at compile time) — **not shippable now** (targeted C++29, still
  a draft), but worth tracking: if/when it lands, some of Phase I's
  hand-written patterns might become expressible as
  `[[profiles::enforce(bounds)]]` annotations instead of bespoke wrapper
  types, which would be less code to maintain for the same guarantee.
  Don't design Phase I around a draft proposal today; just don't be
  surprised if this changes the shape of "how" later.
  ([P3589R3](https://www.open-std.org/jtc1/sc22/wg21/docs/papers/2026/p3589r3.pdf),
  [Stroustrup's type-safety profile](https://www.stroustrup.com/type-safety-profile.pdf))

**Adopt now (C++23, control-plane/CLI/SDK only):**
- `std::expected<T, Error>` as the standard fallible-call return type through
  `ControlPlane` and the C++ client SDK — replaces mixed
  integer-error/protobuf-error-field/exception conventions.
- Strong ID types (`enum class GateId : uint16_t {}` or a tagged `Id<Tag, T>`
  template) for `GateId`/`WorkerId`/`QueueId`/`PortId` — same technique the
  earlier dataplane-modernization plan already proposed for `gate_idx_t`
  etc., extended to the control-plane types too.
- Concepts (`BessModule`, `PortDriver`) to constrain module/driver interfaces
  at compile time instead of by convention/documentation.
- `consteval` parsers for network literals (`"10.0.0.1"_ipv4`,
  `"02:00:..."_mac`) — malformed literals become compile errors.
- `std::span`/`std::string_view` at API boundaries; `std::print`/`std::format`
  for CLI output; `std::filesystem` for plugin/config paths;
  `std::jthread`/`stop_token` for management-side background jobs;
  `std::pmr::monotonic_buffer_resource` for per-`Apply`-call arena allocation
  during graph validation/planning (freed as one block when the call
  completes — good fit for a transactional config-apply model).
- Compile targets should differ deliberately:
  `libbess-dataplane`: `-fno-exceptions` (verify nothing in
  dataplane code actually needs them first — the earlier plan noted this
  looks compatible with current practice, but didn't confirm it repo-wide);
  `bessd` control / `bessctl`: normal exception-enabled C++23. Don't let
  gRPC/protobuf's compilation requirements leak into the packet engine's
  build flags, or vice versa.

**Prototype only, not production-required yet (C++26, isolated):**
- `std::simd` for checksum/TTL/header-compare/rewrite kernels — build as a
  separate `libbess-simd26.a` compiled with `-std=c++26`, exposing
  C++23-compatible functions to the rest of the daemon, so this doesn't
  force the whole project onto an experimental standard. Compare against
  the existing scalar/x86/ARM kernels from Phase D before ever defaulting to
  it.
- RCU-style graph publishing (`active_graph.load/store` with
  acquire/release, `WaitForWorkersToQuiesce`, reclaim old graph) as the
  mechanism for live reconfiguration without a full pause/resume cycle.
  Design a `bess::RcuDomain` interface *now*, backed initially by DPDK's own
  QSBR/RCU primitives or a hand-rolled epoch scheme; swap in `std::rcu`
  underneath later once standard-library support exists, without changing
  callers. Do not block on C++26 `std::rcu` itself.
- Reflection (`<meta>`) and Contracts (`pre`/`post` assertions with
  ignore/observe/enforce build-mode semantics) are both explicitly
  interesting for killing registration-macro boilerplate and formalizing
  invariants respectively, but GCC 16 requires `-freflection` and calls both
  experimental — revisit once a compiler ships them non-experimentally.
- Do **not** adopt C++ Modules yet (build-time win only, not correctness/
  runtime, and still experimental in GCC 16). Use good header hygiene +
  PCH + ccache/sccache + include-what-you-use/clangd include-cleaner instead.

**Build/test/perf tooling to bring in alongside this phase** (most of this
is independent of G/H specifically and would benefit Phase A–F work too):
Meson+Ninja+pkg-config (DPDK itself is Meson-based and documents pkg-config
as the recommended consumption path — this repo already moved `core/`'s DPDK
consumption to pkg-config in Phase A, ahead of a full Meson migration);
CLI11 for `bessctl` argument parsing; replxx for the interactive shell
(BSD-licensed, not GPL-readline-coupled); GoogleTest/GoogleMock (already a
natural fit — `core/` already uses GoogleTest); Google Benchmark for a real
microbenchmark suite (already exists and is now actually built/run by CI —
`BM_PacketHeadData`/`BM_PacketAllocFree`/`BM_BatchForward` etc. in
`core/packet_bench.cc`, plus the pre-existing checksum/copy/cuckoo_map/
url_filter/traffic_class benchmarks; see Phase B's "Benchmark suite"
section for the full story and an `ExactMatch`-style module benchmark
gap that's still open); libFuzzer +
ASan/UBSan/TSan/MSan; clang-tidy/clang-format/clangd/include-what-you-use.
ThinLTO/PGO/BOLT are finishing-tools territory — only worth evaluating after
functional/performance parity is otherwise established, trained on a
representative corpus (PMD RX/TX, exact-match, ACL, NAT, rewrite, scheduler
traversal, vhost-user, AF_XDP, mixed packet sizes — not just `Source ->
Sink`, or the optimizer tunes for the wrong distribution).

**Explicitly avoid, per this proposal:** coroutines in the dataplane;
`shared_ptr`/`std::function` in per-packet paths; ranges in hot loops purely
for style (simple loops stay easier to verify in generated assembly);
exceptions for *expected* errors anywhere; hiding `native_mbuf()`-style
DPDK escape hatches from advanced modules (Phase B's `PacketRef` should
still expose the real `rte_mbuf*` for code that needs it).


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


## Cross-cutting design and acceptance rules

### 4. Linux I/O end state

#### 4.1 PMDPort is the generic DPDK port abstraction

Physical device:

```text
PMDPort(pci=...)
```

Virtual DPDK device:

```text
PMDPort(vdev=...)
```

This is sufficient for:

- vhost-user;
- TAP;
- AF_PACKET;
- memif;
- null;
- ring;
- AF_XDP;
- other DPDK ethdev vdevs;
- representor-style device arguments where supported by the PMD.

Do not add BESS port subclasses merely to wrap DPDK PMDs.

#### 4.2 AF_XDP policy

AF_XDP is configured through ordinary DPDK devargs:

```text
PMDPort(vdev="net_af_xdp,...")
```

There is **no planned AF_XDP-specific BESS protobuf/configuration layer**.

PMD-specific knobs remain DPDK devargs, including things such as:

- interface;
- copy/zero-copy mode;
- busy-poll related knobs;
- UMEM-specific settings;
- future AF_XDP PMD options.

BESS should only expose named fields for portable BESS semantics shared across backends.

#### Build dependency policy

Local:

```text
AF_XDP=auto
```

Official CI/release:

```text
AF_XDP=required
```

AF_XDP build dependencies are optional capabilities for local BESS development, but official supported builds must exercise them so the feature does not silently rot.

#### Runtime result already established

DPDK AF_XDP uses ordinary direct mbufs from the configured mempool:

- copy mode copies into normal mbufs;
- zero-copy overlays UMEM on the configured mempool;
- no BESS-specific external-buffer ownership adapter is required.

A root-owned userspace AF_XDP test through veths successfully forwarded real 64-byte traffic through BESS at roughly 1.92 Mpps / 0.984 Gbps with zero BESS-reported drops.

That number is a functional host/veth result, not a NIC performance claim.

---


### 11. Static graph, dynamic state

This is a core architecture rule for modern BESS applications.

High-frequency control changes should not require graph topology mutation.

For a UPF-like appliance:

```text
PFCP session change
    ✗ create/destroy arbitrary BESS modules per rule
    ✗ reconnect gates per session
```

Instead:

```text
mostly static packet graph
        +
dynamic classifier/action/meter/route generations
```

Structural pipeline mutation is comparatively rare.

Dynamic dataplane state mutation is frequent.

This motivates two transaction classes.

---


### 12. Two transaction classes

#### 12.1 Structural pipeline transaction

Rare.

Owns:

```text
ports
modules
connections
workers
traffic classes
```

Public operation later:

```text
ApplyPipeline
```

#### 12.2 Dataplane-state transaction

Frequent.

Owns generic mutable resources:

```text
classifier entries
actions/objects
meter profiles/states
routes/next-hops
```

Example:

```text
OMEC PFCP Session Establishment
        │
        ▼
OMEC Go PFCP compiler
        │
        ▼
BESS dataplane transaction
        │
        ├── create action
        ├── create meter
        ├── add classifier entry
        └── reference route/next-hop
        │
        ▼
validate all references
        │
        ▼
commit generation N+1
```

A failure before commit should not leave a half-programmed BESS dataplane.

---


### 13. G0 and K1 relationship

These are complementary.

```text
G0 ControlPlane
    decides WHAT state becomes active
          │
          ▼
transaction plan / generation
          │
          ▼
K1 RCU/QSBR
    decides HOW old dataplane state
    remains valid for active readers
          │
          ▼
workers report quiescent state
          │
          ▼
old objects reclaimed safely
```

Do not make the RCU library understand PFCP, pipelines, or transactions.

Do not make the transaction engine implement ad-hoc packet-path reader tracking.

---


### 15. Future hardware offload architecture

Do not allow application modules to construct PMD-specific `rte_flow` structures.

Future generic shape:

```text
software logical rule
        │
        ▼
semantic FlowProgram
        │
        ├── Match(...)
        ├── Mark(ActionId)
        ├── Queue(...)
        └── Count(...)
        │
        ▼
port.TryOffload(...)
```

Critical unification:

Software:

```text
classifier
  ↓
ActionId 4711
  ↓
action store[4711]
```

Hardware:

```text
NIC rte_flow
  ↓
MARK 4711
  ↓
action store[4711]
```

The continuation is identical.

Only classification placement changes.

Implementation/validation remains C-HW gated until suitable hardware exists.

---


### 20. Performance acceptance discipline

Modernization is allowed to change implementation, not silently sacrifice the dataplane.

Use the existing benchmark suite as a regression guard.

For software-only hot-path changes:

> Any repeatable regression larger than roughly 2% in a relevant benchmark must be investigated before signoff.

This is an investigation threshold, not a claim that every run must fall inside ±2%.

Use:

- pinned CPU;
- SMT sibling isolation where practical;
- same compiler/flags;
- same DPDK build;
- interleaved before/after observations;
- sufficient benchmark duration;
- median/variance rather than one sample.

Do not optimize based on noisy one-off CI timings.

CI benchmark runs are smoke tests, not performance measurements.

#### Important Stage 2B conclusion

Native `rte_mbuf *` transport itself was effectively flat.

The major lifecycle regression came from replacing BESS's specialized simple-packet lifecycle with fully generic DPDK allocation/free semantics.

The accepted design uses native raw APIs for safe/simple cases and generic fallback otherwise.

Do not reopen the packet representation to recover allocator microbenchmarks.

---


### 21. Generic classifier performance requirements

K3 must have a dedicated benchmark suite before it becomes a foundation for OMEC.

Measure at least:

```text
rule counts:
    16
    64
    256
    1K
    10K
    100K
    larger where memory allows

traffic:
    all hits
    all misses
    mixed
    hot-rule skew
    random-rule distribution

fields:
    exact only
    prefixes
    arbitrary port ranges
    mixed exact/prefix/range
```

Compare backend choices.

Benchmark:

- lookup throughput;
- cycles/packet;
- batch scaling;
- build/update cost;
- memory;
- worst-case rule position/distribution;
- generation swap latency.

Do not choose `rte_acl`, tuple space, or another backend based on a single synthetic rule shape.

---


### 22. OMEC UPF target relationship

The long-term desired division is:

```text
+------------------------------------------------------+
|                    OMEC UPF                          |
|                                                      |
| PFCP / PDR / FAR / QER / URR / GTP semantics        |
| session compilation                                  |
| Go control-plane logic                               |
+---------------------------+--------------------------+
                            |
                            | thin transactional Go SDK
                            v
+------------------------------------------------------+
|                 BESS C++ Control Plane               |
|                                                      |
| Validate / Diff / Plan / Prepare / Commit            |
| generations / conflicts / rollback                   |
+---------------------------+--------------------------+
                            |
                            v
+------------------------------------------------------+
|          Generic modern BESS dataplane substrate     |
|                                                      |
| RCU | ActionId | classifier | meter | stats | route  |
| packet mutation | fragmentation | PMD capabilities   |
+---------------------------+--------------------------+
                            |
                            v
+------------------------------------------------------+
|                  DPDK / NIC / Linux                  |
+------------------------------------------------------+
```

The goal is to make OMEC-specific code a consumer of BESS, not a permanent fork of generic dataplane infrastructure.

---


### 23. Things that should remain application-specific

Do not move these into generic BESS merely because OMEC needs them:

```text
PFCP message/session semantics
PDR precedence semantics
FAR behavior semantics
QER hierarchy and QFI meaning
URR accounting semantics
F-SEID/session identity
N3/N6/N9 interface semantics
GTP-U TEID interpretation
PSC semantics
Echo / End Marker policy
UPF buffering / NOCP behavior
UPF-specific SessionProgram
UPF-specific PdrAction/FarAction/QerState
```

BESS provides the mechanisms underneath.

---


### 24. Rejected or constrained directions

These decisions should not be repeatedly reopened without new evidence.

#### Do not restore a custom VPort/kernel module path

The legacy kmod/VPort architecture is gone.

Modern host/network integration is PMD-based.

#### Do not create an AF_XDP-specific BESS port

Use `PMDPort.vdev`.

#### Do not mirror `rte_eth_dev_info` into public protobufs

Expose semantic BESS capabilities, not raw backend implementation flags.

#### Do not globally enable checksum/TSO offload

BESS checksum modules may verify packets or produce checksums; those are different semantics.

Future TX offload must be explicit graph/action semantics with correct mbuf metadata preparation.

#### Do not replace `CuckooMap` globally with `rte_hash` without a concrete workload/result

The typed C++ map semantics are useful and the generic replacement cost is nontrivial.

#### Do not silently replace the existing toy ACL module with `rte_acl`

Build the new classifier framework with explicit modern semantics.

#### `rte_fib` is a selectable route backend; `rte_lpm` stays the default

D-130 (2026-10-13) root-caused the old correctness failures to an `rte_fib` defect
(DIR24_8's update loop wraps at 255.255.255.255 and overwrites the whole table).
D-132 carries the fix (and its `rte_fib6` twin) and three more `rte_fib` fixes as local DPDK patches (D-131) and
offers `rte_fib` as `backend: ROUTE_BACKEND_FIB` on IPLookup and Router, with the
same limits and errors as `rte_lpm`. `RteFibTest.*` and the `/Fib` route tests in `route_route_test` fail if a
build's DPDK lacks 0001, 0004 or 0005; the randomised oracle runs on both backends.

#### Do not treat RCU as a multi-writer synchronization primitive

RCU solves read-side lifetime/reclamation.

Writers still require correct serialization/transaction semantics.

#### Do not expose raw `rte_flow` to applications

Compile semantic BESS rules to a backend.

#### Do not use client-side RPC sequences as transactions

Transactions belong in `bessd`.

---


#### Rejected from the 2026-09-18 DPDK-proposal review

Listed so these don't get re-litigated from scratch later. Each was
considered and independently assessed against real code, not dismissed on
the reviewing document's word alone.

- **Replace `rte_hash` for `CuckooMap`** — reject. `CuckooMap<K, V, H, E>`
  (`core/utils/cuckoo_map.h`) is a typed C++ template; `NAT` stores
  `CuckooMap<Endpoint, NatEntry, ...>` as a real value type, and
  `ExactMatchTable`/`WildcardMatch` pass runtime-constructed
  hasher/comparator objects carrying a key length. `rte_hash` is a C API:
  fixed-size byte keys declared at create time, `void*` data, no
  iterators, no per-call comparator. Swapping means hand-rolling
  serialization for every `V` and losing type safety at every call site --
  squarely against "without losing flexibility and developer ergonomics"
  for a speculative lookup delta on a container that already has a
  benchmark (`core/utils/cuckoo_map_bench.cc`) showing it performs fine.
  The one genuinely useful thing in `rte_hash`'s modernization -- its QSBR
  integration pattern -- is achievable by making `CuckooMap`
  snapshot-publishable under Phase J, without replacing the container.
- **Replace the `ACL` module's engine with `rte_acl`** — reject as framed.
  `core/modules/acl.cc`/`.h` (~170 lines total) is a minimal demo module:
  it matches only IPv4 src/dst prefix plus src/dst port with `0` meaning
  wildcard, **ignores the IP protocol field entirely**, and reads the L4
  header assuming UDP-shaped layout regardless of actual protocol. Its
  maintenance burden is approximately zero. Adopting `rte_acl` means a
  rule-model translation layer, a context-rebuild control path, and *more*
  code -- to accelerate a module whose current semantics don't support a
  real ACL workload anyway. If a real ACL is ever needed: **write a new
  `rte_acl`-backed module and leave `ACL` alone**, don't swap the engine
  under a toy. Kept in the benchmark backlog below at low priority, under
  that framing only.
- **NAT RSS-affinity subsystem** (predictable RSS via `rte_thash` so
  NAT's translated-port choice makes the return flow land on the same
  worker) — reject the feature as scoped, but the underlying question
  ("is NAT single-worker *because* predictable RSS doesn't exist?") is
  worth answering precisely rather than dismissing (follow-up
  investigation, 2026-09-18): **no, not primarily.** `NAT::DoProcessBatch`
  calls `map_.Insert()` (`core/modules/nat.cc`) -- i.e. NAT mutates its
  `CuckooMap` of translation state **from the data plane itself**, on
  every newly-seen flow, not just via control-plane commands. That's
  structurally different from `ACL`/`IPLookup`/`ExactMatch`/
  `WildcardMatch`, which all *do* override `max_allowed_workers_` upward
  (verified: all four appear in the set of modules under `core/modules/`
  that override it) because their tables are only ever mutated by
  control-plane commands, never by `ProcessBatch` itself -- concurrent
  *reads* across workers are fine, only writes need serializing, and
  those already go through the pause-all path. NAT has no such
  separation: two workers processing two different flows could call
  `map_.Insert()` on the shared table concurrently, and `CuckooMap` isn't
  documented or verified safe for concurrent multi-writer access. **So
  the real blocker is table write-safety, not RSS.** That said, RSS
  affinity is still the *architectural key* to fixing it, just not on its
  own: a viable multi-worker NAT would most naturally shard its
  translation table one-per-worker (eliminating the shared-writer problem
  entirely), and that sharding only stays correct if forward *and*
  reverse packets of the same flow are guaranteed to land on the same
  worker -- which is exactly what predictable/symmetric RSS provides. So:
  predictable RSS is necessary but not sufficient; the table-sharding
  design is the other, undesigned half. Still a substantial new feature,
  still rejected as out of scope for modernization -- but noted precisely
  so a future NAT-scaling effort starts from the right diagnosis.

  **Does Phase J's RCU/QSBR help here? Not directly, but it's a natural
  third piece if this is ever built** (follow-up, 2026-09-18). RCU is
  built for one infrequent writer plus many frequent readers -- Phase J's
  actual target (control-plane rule changes, dataplane reads). NAT's
  problem is the opposite shape: **multiple frequent writers** (every
  worker inserting into one shared table on every new flow), and RCU says
  nothing about writer-writer races. It only becomes relevant *after* the
  per-worker sharding above: once each shard has exactly one writer (its
  owning worker -- confirmed via `core/modules/nat.cc`'s "lazy reclaim of
  expired" comment that expiry (`map_.Remove()`) already happens inline
  in the same per-packet path as insertion, not from a separate aging
  thread, so there's no second writer to worry about even within one
  shard), RCU is the right tool for **cross-shard reads**: a stats RPC,
  `GetRuntimeConfig`, or a future connection-tracking/debug API reading a
  shard from outside its owning worker, consistently, without locking the
  hot insert/expire path or pausing that worker. So the complete picture,
  if ever pursued: **symmetric RSS** (routes flows correctly) +
  **per-worker sharding** (eliminates writer contention structurally) +
  **RCU/QSBR** (makes cross-shard/control-plane reads safe) -- three
  pieces, not one.

  **Independent of NAT, one thing genuinely worth leveraging: symmetric
  RSS as a general `PMDPort` capability.** Verified `core/drivers/pmd.cc`
  configures `rss_key = nullptr` (PMD default key), `rss_key_len = 0`,
  and never calls RETA query/update -- the *only* RSS control BESS
  exposes today is which hash types to request. A symmetric hash key (a
  well-known technique: designing the Toeplitz key, or using `rte_thash`'s
  adjustment helpers, so a 5-tuple and its reverse hash identically) makes
  forward/reverse flows land on the same RX queue for **any** future
  stateful per-flow module wanting worker affinity -- not NAT-specific,
  and not blocked on redesigning NAT at all. This is small, general,
  non-speculative infrastructure. Add to Phase C: expose RSS key
  (including a symmetric-key helper/preset) and hash-type selection on
  `PMDPortArg`; RETA control as a follow-up once a real consumer wants
  non-default queue mapping.
- **`rte_flow` as an optional hardware-offload backend** — reclassified as
  **exploratory research, not a rejection** (per explicit direction,
  2026-09-18): don't schedule it, but don't file it as "no" either. The
  design constraint from the original assessment still stands and is the
  useful output of this pass: compile BESS logical rules down to
  `rte_flow`, never let a module secretly *become* `rte_flow` under the
  hood (same "expose BESS semantics, not backend implementation details"
  principle as the narrow `PortCapabilities` in Phase C and `PacketRef`
  in Phase B). The blocker is real -- the work presupposes a rule IR BESS
  doesn't have yet, so it can't start before Phase G's `GraphSpec`/
  `Capabilities` work exists -- but "blocked on a prerequisite" is a
  different status than "not worth doing," and this doc should say which
  one it means. Revisit as a real research spike once `GraphSpec` lands.
- **DMAdev** — reject/defer. Submission/completion overhead dominates for
  BESS's typical per-packet work (TTL decrement, MAC swap, small header
  rewrites); DPDK's own DMA docs use packet-copy-heavy workloads as the
  motivating case, which BESS mostly doesn't have. Revisit only if a
  genuinely copy-heavy path (e.g. async vhost) appears. (No change from
  the original assessment as of 2026-09-18 -- flagged for a second look
  but nothing new found to shift the verdict; revisit if a concrete
  copy-heavy use case shows up rather than re-litigating abstractly.)
- **`rte_eth_recycle_mbufs()`** — reject as a global default, but **the
  graph-aware angle raised 2026-09-18 is worth keeping as a research
  note, not dropping**: BESS's control plane already has full topology
  knowledge (today via the imperative connect-time graph; more
  explicitly once Phase G's `GraphSpec` exists), which is exactly the
  information needed to determine *per RX/TX queue pair* whether a
  simple, eligible 1:1-forwarding sub-path exists (no buffering, cloning,
  dropping, cross-worker handoff, or packet generation between a specific
  `PortInc` and `PortOut`) -- and to re-evaluate that eligibility whenever
  the graph changes, enabling/disabling the DPDK optimization dynamically
  per queue pair rather than as an all-or-nothing global switch. This is
  a genuinely different (and more interesting) proposal than the source
  document's static "detect a simple topology, use it" framing: it makes
  the optimization *follow* live topology changes instead of requiring a
  static deployment shape. It is **not buildable yet** -- it needs (a) a
  graph-analysis pass that can answer "is this specific path eligible"
  and (b) a way to toggle the recycle optimization per queue pair at
  runtime, neither of which exist -- and the API itself remains
  experimental in DPDK's ethdev layer regardless. Right home: revisit
  alongside Phase G's graph/topology work once `GraphSpec` gives BESS a
  real data structure to run this analysis over, not as a standalone
  `PMDPort` feature today.
- **`rte_bitset`** — reject. `kMaxWorkers = 64` (`core/worker.h`), so the
  existing `std::vector<bool>` active-worker set already fits one
  `uint64_t`; nothing to gain.
- **`rte_lcore_var`** — reject for `current_worker`. Per-worker state is
  already a per-thread `Worker` object with real lifetime semantics that
  `thread_local`/`constinit` (already tracked in Phase I) fits better than
  a lcore-indexed array abstraction.
- **`pdump`/`dumpcap`, DPDK CTF tracing as a fix for past concurrency
  bugs, replacing the graph runtime with `rte_graph`, replacing the
  scheduler with eventdev, DPDK multi-process for control-plane
  isolation** — reject, each with a concrete reason recorded in the phase
  section it's most related to above (`pdump`: Phase F, blocked by
  `--no-shconf`; tracing: Phase F, wrong fix for the wrong bug class;
  `rte_graph`/eventdev: not new rejections, this doc's Phase H/backlog
  language already treated both as reference-only; multi-process: doubly
  moot since `bessd` already passes `--no-shconf`, reinforcing Phase G's
  gRPC/UDS direction rather than changing it).


## 26. Current execution plan (2026-09-25)

K1–K7, G0, A, B, C-software, E, and the J live-update pilot are closed. The
next software phase is G1; do not restart already-closed architecture work.

### Done — K5 generic metering (2026-09-25)

`core/meter/`: `rte_meter` algorithms behind a BESS resource layer (validation,
interned profiles, cache-line states, exclusive/shared placement, monotonic
clamp, slab-backed `MeterSet` generations, prefetching batch checks). See the
K5 section for decisions and benchmark evidence.

### Done — K6 worker-local statistics (2026-09-25)

`core/stats/`: `WorkerLocal<T>`, seqlock-grouped single-writer slots,
`CounterSet`, `WorkerHistogram`, stamped snapshots, baseline resets, checked
deltas, typed `WorkerId`; `Track` migrated. See the K6 section.

### Done — K7 routes and next hops (2026-09-25)

`core/route/`: in-place `rte_lpm` route tables under the runtime QSBR,
`Router` with ordered route/next-hop publication, `RewriteL2`; `IPLookup`
migrated. See the K7 section. `RewriteL2` had no caller but its own unit test
until 2026-10-18, when the `Router` module began writing a resolved hop's
addresses into the frame (D-153): the addresses had a writer in the resource
layer and no reader on the packet path, so a frame crossed a routing boundary
with the addresses it arrived with.

### G1 status (updated 2026-12-26)

G1 is complete at the 1.x control contract. G1.1 desired-state pipelines,
the G1.2b dependency-safe transaction core and providers, and the G1.2c
unary and persistent-stream transaction RPC are implemented and driven by
the Go, C++ and Python SDKs. D-032 gives the generic session vertical slice
(ExactMatch → K5 Meter → Router, with the classifier writing both ids from its
rule result; D-174 removed the action table). The full-chain live gate
(`live_transaction_bench --chain session`) covers prepare-failure rollback
and Mpps under sustained updates, and scope snapshots/replacements are
public in all three SDKs.

G1.3 `GetSystem`/`GetCapabilities`/`GetSchema`, G1.4 stats/events, G1.5–G1.6
Go and C++ SDKs, G1.7 C++ `bessctl` (including retiring the legacy commands,
D-226), G1.8 the v2 Admin service and G1.9 HTTP are done; see section 14
below for the current status. Generic Mode W operation rings remain
deliberately deferred until two real consumers need them (D-008; §31.3 item 2).

### Following stages

0. **Phase N — network-function catalogue and service pipelines
   (section 29):** reference NFs that exercise every framework choice, plus
   the generic mechanisms they expose. They are interleaved with G1.2, and
   each stage's migrated modules and new NFs serve as its test consumers.
1. **Phase L — batch runtime (parallel performance track; section 27):**
   L1 measurability first, then bulk output partitioning, cross-worker
   handoff, and a measured batch-size study.
2. **K8 — fragmentation/reassembly (pending, consumer-driven):** schedule when
   a real consumer needs it; bound resources and test partial-failure cleanup.

### Parallel and deferred work

- **D (not started):** D1–D4, including the D3 `rte_bpf` evaluation and ARM
  build/test validation.
- **F (partial):** packaging, SBOM, signed/reproducible releases, sanitizer and
  static-analysis lanes, and a metrics exporter over K6 snapshots.
- **H/I (partial):** continue toolchain hardening and stronger types alongside
  concrete K/G1 APIs, rather than as a broad standalone refactor.
- **Decision benchmarks (agreed 2026-09-25, not started):** a manifest
  (`bench/decisions.json`) and `tools/decision_bench.py`.
  - Each entry names the `docs/decisions.md` id and the code it justifies,
    the benchmark binary and filter, a baseline recording the machine it ran
    on (CPU model, DPDK, compiler), and the comparison that says the
    decision still holds.
  - The runner takes a list of CPUs to pin to and a wrapper command
    (default `taskset`), with nothing machine-specific. It prints current vs
    recorded and flags any decision that flipped.
  - Run by hand on a DPDK pin change, a compiler bump, or new hardware.
    Correctness gates run in CI already (the `rte_fib` ones are `RteFibTest.*`
    and the `/Fib` instances of the route tests, D-130 and D-132).
- **C-HW (deferred):** real-NIC, offload, RSS, zero-copy, and hardware-meter
  validation remain a separate lab program and do not block software work.

---


## 27. Phase L — batch runtime (VPP-derived), and the external-review audit (2026-09-25)

The user's earlier external design conversation (BESS vs VPP deep dive, a
redone VPP-concept experiment list using deeper BESS knowledge, software
pipelining as a BESS primitive, and the 2017->2026 DPDK delta audit) was
re-read end to end and every proposal checked against this roadmap. The DPDK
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

## 28. OMEC UPF consumer program — BESS-side items (from the v4 end-state document, 2026-09-25)

The user's `modernized_bess_omec_upf_end_state_v4.md` (source-grounded
against `develop` at `ea5e52af`, 2026-09-24) sets the UPF end state and the
BESS/OMEC boundary. Its review rule decides placement: *could a firewall,
NAT, router, load balancer or tunnel application use this without
understanding 3GPP?* If yes, it belongs in BESS; PFCP/PDR/FAR/QER semantics
stay in OMEC. Where it now stands against this roadmap:

| v4 BESS-side item | Status here | Placement |
|---|---|---|
| Reuse K1-K4 unchanged; no parallel RCU/packet/classifier/checksum systems | Honored | -- |
| K5 metering as thin `rte_meter` adapter | **Done** (K5) | -- |
| K6 worker-local counters/snapshots | **Done** (K6) | Stats API: closed (D-211) |
| K7 routes/next hops on proven `rte_lpm`; `rte_fib` only after an oracle gate | **Done**; `rte_fib` passed the gate with D-130's fix and is a selectable backend (D-132) | -- |
| **K7 route domains (`RouteDomainId`, VRF-like) for Network Instance** | **Missing** | **K7.1:** a domain id per `RouteTable`/`Router`, and `ApplyRouteSet(domain, routes)` |
| IPv6 as a separate key/table family (no universal key) | Missing (K7 is IPv4) | K7.2 when the UPF v6 path starts (`rte_lpm6`) |
| **K3 `rte_acl` RANGE backend** (source+destination arbitrary closed ranges, precedence), differential vs a scalar reference | **Missing** (K3 closed without it) | **K3.8:** replaces the Go-side Cartesian port expansion; any LUT/SIMD specialization only on benchmark evidence (v4 13.7) |
| Hierarchical classifier composition (v4 13.8) | Not planned | Decide in K3.8's design, from UPF's exact+residual-range grouping |
| **`ActionId` vs `ResultSlot` contract**: a UPF typed classifier returns `ActionId` directly, with no `PackedValueStore` hop | Implicit only | Document in the K2/K3 sections alongside K3.8 (v4 "immediate" course correction) |
| **K2/K3 update cost at 100K/1M entries and production PFCP rates** | **Measured: O(table) per insert** (ExactMatch 7.9 ms at 100K) | **G1.2a:** live tables with O(1) in-place inserts (section 14.5) |
| Frequent session-state transaction; `request_id` idempotency; `Unknown` reconciliation; no client rollback | Planned | **G1.2** (section 14.5) |
| Bounded dataplane->control event channel (DDN, URR thresholds, offload state) | **Done** (`WatchEvents`/`EventHub`) | **G1.4 closed (D-211):** bounded, gap-explicit, per-worker rings; correlation in the event fields |
| Packet replication (clone) | Done (K4 clone/copy) | -- |
| **Bounded packet store** (for BUFF/BAR buffering; OMEC owns the policy) | **Missing** | **K9:** generic ownership-safe packet store with limits and release/discard, when BAR work starts |
| Session-owner worker affinity; UL/DL same-owner RSS; worker handoff with direct action resolution | Partial (Phase L3 queues; C-HW RSS) | L3 (handoff) + C-HW H1 (effective directional inner/outer RSS) |
| Narrow flow-steering seam (MARK+QUEUE+COUNT), mark tombstones, drain-before-reuse | C-HW | C-HW H2; ID-reuse deferral already in G1.2 semantics |
| K4.4b mixed GTP/PSC TX profiles tested (plain v4, outer v4/GTP+inner v4, with and without PSC) | Profiles exist, UPF layouts untested | Test with the UPF plugin (v4 acceptance test 4) |
| Stable external plugin build/ABI, so OMEC can stop vendoring BESS | Missing | **Phase F:** plugin devel package (v4 M6) |
| Structural graph via G0 only; never `ApplyPipeline` per PFCP rule | Honored (G1.1 is topology only) | -- |

**BESS platform update (2026-10-01; D-032, D-038, D-039, D-041).** Since this
v4 snapshot, the K3.8 range backend, K7.1 route domains, K9 bounded packet
store, generic session vertical slice and curated `bess-dev` package have
landed. D-032's ExactMatch action mode writes `ActionId` to packet metadata.
This table and the v4 sequencing below remain an OMEC integration plan, not
the current BESS work queue: UPF-specific classifier/session compilation and
SDK work remain application integration, while transaction-atomic scope
publication and the full-chain live failure/Mpps gate remain open. See §14
and §29.9 for current BESS status.

Sequencing, per v4 section 64: M1, an in-tree UPF plugin on the existing
substrate (static G0 graph, typed `ActionId` classifier, aggregate
`UpfGeneration`) -> M2, K3.8 ranges -> M3, K5/K6/K7 (done here) plus K7.1
domains -> M4, G1.2 generic transactions and the Go SDK -> M5, NIC lab
(C-HW H1, then H2) -> M6, external plugin packaging.

## 29. Phase N — network-function catalogue and service pipelines (2026-09-25)

Recorded at the user's request, so this does not slip.

### 29.1 Why

The built-in modules mostly demonstrate one mechanism each: ExactMatch shows
exact match, WildcardMatch shows ternary match. Nothing shows a complete
network function built from the framework, and basic L2/L3 services are
missing. That leaves three problems:

1. Nobody can see what composing a real dataplane from BESS looks like.
2. There is no proof that the framework's choices (tables, update modes,
   transactions, counters, meters) serve more than one use case.
3. UPF would be the only real consumer, which is the over-fitting risk D-008
   warns against.

Phase N adds reference NFs, reusable NF building blocks, and service
pipelines that compose them. UPF can later reuse the same services as
value-add features: a firewall, CGNAT, rate limiting, mirroring.

### 29.2 What exists today

- **L2:** L2Forward (a static MAC table: no learning, no aging, no flooding
  domains), VLAN push/pop/split, ArpResponder (static entries).
- **L3:** IPLookup (LPM only), UpdateTTL, IPChecksum. `core/route/Router`
  (next hops, L2 rewrite) exists; the L2 rewrite had no module caller until
  2026-10-18, when the `Router` module began writing a resolved hop's addresses
  into the frame (D-153).
- **L4 and state:** NAT (basic, one worker), StaticNAT, ACL (a linear scan),
  HashLB (a hash over fields), URLFilter, BPF.
- **Tunnels:** VXLAN encap/decap, generic encap/decap, MPLS pop.
- **Queueing:** Queue, DRR. DRR allows several workers, yet writes its flow
  map from `ProcessBatch` without synchronization (entry 92); this is an
  open issue.

### 29.3 Missing basics (L2/L3)

- **N0. Virtual interfaces (vifs): the foundation under N1-N7, proposed
  2026-09-26.**
  - **What a vif is.** A control-plane object: MAC(s), VLAN, IP prefixes,
    MTU, route domain, and K6 counters, bound to a physical port. Several
    vifs share one NIC.
  - **Realized as:**
    - one `VifDemux` per port and per worker;
    - per-vif ingress and egress gates;
    - per-vif L2/L3 service modules;
    - rows in shared tables (neighbours, routes, counters).
  - **Demux: hardware first, software fallback per rule.**
    - On vif creation, each rule (dMAC/VLAN/dIP/UDP port) is offered to the
      NIC through `rte_flow_validate()`, with actions "steer to queue
      group (RSS)" and "MARK = vif id".
    - Accepted rules: the demux just reads the mark (O(1)).
    - Refused rules (or a NIC without support): the rule goes into a
      software `ConcurrentExactTable` keyed by (VLAN, dMAC), or by
      (VLAN, dIP) for IP-mode vifs on a shared MAC.
    - Correctness never depends on the NIC: unmarked packets always take
      the software path.
    - The capability is probed once per port and recorded (D-011 style).
    - Per-vif RSS queue groups give flow affinity (§29.5).
  - **L2/L3 services in BESS, not the kernel:**
    - ARP/ND reply and resolution, feeding `Router`'s next hops;
    - ICMP echo and TTL-exceeded;
    - MTU enforcement (fragmentation via K8 later);
    - broadcast and multicast handling.
  - **The kernel sees only punted traffic:** a per-vif TAP or virtio-user
    exception path for PFCP, BGP, BFD, SSH and the like (the §29.5
    exception-path gap).
  - **Egress:** push the VLAN, set the source MAC, check the MTU, then send
    on a per-worker TX queue. There is no shared-queue lock.
  - **UPF interfaces, two correct deployment shapes:**
    1. **Kubernetes:** N4 (PFCP) arrives on the pod's default network, a
       kernel-owned interface BESS never touches. N3/N6/N9 are vifs on
       DPDK-bound SR-IOV VFs or Multus-attached NICs.
    2. **Single shared NIC:** N3/N6/N9 and N4 are all vifs on one port. N3
       and N9 carry a flow rule on UDP 2152 steering GTP-U to the UPF
       workers, and N4's PFCP is punted to the kernel through that vif's
       exception path.

    The UPF code is the same in both.
  - **What the fast path does, and what is left to the kernel.** The rule:
    anything needed to forward traffic at line rate is fast path; protocols
    with sessions, timers and human-scale rates are kernel or control-plane
    daemons.

    | layer | fast path (BESS, per vif) | kernel / control plane (punted, or on a kernel-owned port) |
    |---|---|---|
    | Ethernet | destination-MAC filter; broadcast/multicast handling; MTU check | — |
    | VLAN | 802.1Q push/pop (802.1ad QinQ later) | — |
    | link aggregation | DPDK bonding PMD runs LACP itself | — |
    | ARP | reply for vif addresses; next-hop resolution (cache, timers, bounded pending queue); gratuitous ARP on up/address change | proxy-ARP policy, if ever needed |
    | IPv6 ND | NS/NA for vif addresses and next-hop resolution | DAD, RS/RA, SLAAC |
    | IPv4/IPv6 forwarding | validation, TTL/hop-limit, checksum, LPM, ECMP, route domains | route computation: BGP, OSPF, IS-IS (e.g. FRR), synced into BESS via the v2 API |
    | ICMP/ICMPv6 | echo reply for vif addresses; TTL-exceeded, unreachable, packet-too-big (all rate-limited) | everything else addressed to the box |
    | fragmentation | IPv4 fragmentation/reassembly (K8, consumer-driven) | — |
    | tunnels | VXLAN, GRE, GTP-U encap/decap; GTP-U echo (UPF plugin) | GTP-C |
    | liveness | — | BFD first (fast-path BFD only if timers demand it) |
    | multicast control | — | IGMP/MLD |
    | discovery | — | LLDP |
    | addressing | vif addresses are v2-API desired state | DHCP client, if used |
    | sessions/management | — | PFCP (N4), SSH, DNS, NTP, PTP (hardware timestamps later), metrics |

  - **Punt policy: configurable, per vif (user direction, 2026-09-26).**
    Traffic addressed to the box, or a protocol the fast path does not
    forward, is matched against a per-vif punt table. The first match by
    priority decides the action.
    - **Match fields:** ethertype, IP protocol, L4 destination port,
      destination IP, ICMP type/code, VLAN, and "addressed to this vif".
    - **Actions:**
      - *fast path*: handled in BESS by the built-in services (ARP/ND for
        vif addresses, ICMP echo, TTL-exceeded);
      - *punt → kernel*: the vif's TAP/virtio-user twin (SSH, FRR
        BGP/OSPF, LLDP, DHCP client);
      - *punt → bessd control core*: a ring to a non-worker bessd thread
        running slow-path logic without the kernel (neighbour timers and
        retries, ICMP errors above fast-path limits, learning
        notifications, NF slow paths);
      - *punt → app channel*: a shared-memory ring to an external
        control-plane app that bypasses the kernel entirely, for example
        PFCP straight to the UPF control plane. It is a small punt/inject
        API in the SDK;
      - *drop*.
    - **Rate limiting:** per rule (pps and/or bps plus burst), plus a cap
      per destination so the sum of rules cannot overrun the kernel TAP,
      the control thread or an app ring. A full destination counts as a
      drop, never a worker stall. Per-worker exclusive `MeterSet` meters
      each hold a share of the configured total, so there is no shared
      lock.
    - **Counters per rule and destination:** matched, sent, dropped over
      the limit, destination full.
    - **Defaults:** ARP/ND/echo in the fast path; to-the-box traffic punted
      to the kernel only for explicitly listed protocols; everything else
      addressed to the box dropped and counted. Operators change it through
      the v2 desired-state API.
    - **Built from existing parts:** the table is a `ConcurrentMaskedTable`
      (in-place O(1) policy changes, no pause); actions are ids into an
      `ObjectTable` (destination, meter, counters); counters are K6
      per-worker cells.
  - **Kernel mirror:** each vif that punts has a TAP twin with the same
    MAC and addresses, so Linux daemons bind normally, and the routes they
    learn are synced into the BESS router. This is the model of VPP's
    linux-cp plugin (prior art).
  - **Consumers (D-008):** the edge router, CGNAT (inside and outside
    vifs), the L4 load balancer, a BNG, and UPF.
  - **Phases:**
    - V1, software only: the vif object, demux and egress modules, ARP/ICMP,
      counters; CI-testable on `net_null`/AF_PACKET;
    - V2: the kernel exception path;
    - V3: `rte_flow` offload with the capability probe and per-rule
      fallback, validated per PMD in the C-HW lab;
    - V4: vifs as v2-API desired-state objects inside G1.2b transactions
      (create the vif, install demux rows and flow rules, then publish
      routes).
  - **Order:** V1 and V2 before N1 and N2, which build on them.

- **N1. Learning bridge.**
  - MAC learning with aging;
  - bridge domains and per-VLAN learning;
  - flooding of unknown unicast and broadcast (Replicate);
  - static entries;
  - learning is rate-limited against MAC floods.
- **N2. IPv4 router pipeline**, built on `Router`:
  - input checks: header validity, checksum, TTL;
  - TTL expiry answered with an ICMP time-exceeded;
  - an ICMP echo responder for router addresses;
  - local delivery / punt;
  - LPM → next hop → L2 rewrite;
  - neighbour resolution: an ARP request/reply state machine, a neighbour
    cache with timers, and a bounded queue of packets pending resolution;
  - MTU checks (fragmentation stays with K8 when needed).
- **N3. ECMP.** Next-hop groups in `Router`: a hash over a configurable
  5-tuple, stable (resilient) hashing when a member changes, and
  per-member counters.
- **N4. IPv6.** LPM6 (`rte_lpm6` or `rte_fib6`, measured and gated the same
  way as D-003), NDP (the neighbour state machine shared with ARP), ICMPv6
  basics.
- **N5. VRFs / route domains** (K7.1). Several route tables, selected by a
  metadata tag.
- **N6. Policer and shaper modules.** A policer on `MeterSet` (per flow or
  per class, with colour marking or dropping), and a hierarchical shaper
  over `rte_sched`.
- **N7. Mirroring and tapping.** Filtered copy to a port or tunnel
  (Replicate plus a classifier), with a snap length.

### 29.4 Reference stateful NFs

Each NF is chosen to exercise specific framework mechanisms:

| NF | what it exercises |
|---|---|
| **N8. Connection tracking + stateful firewall** | TCP/UDP/ICMP state machine; per-worker flow shards with RSS affinity (worker-owned or mode W); policy as a WildcardMatch table (C once migrated); per-rule counters (K6); flow aging by timers |
| **N9. CGNAT** | port-block allocation from the control plane (C tables); endpoint-independent mapping and filtering; per-worker session shards; session-create/delete logging events to control; per-subscriber limits; hairpinning |
| **N10. L4 load balancer** | a VIP table (C); Maglev consistent hashing, where the lookup table is rebuilt as a generation when backends change (G is right here: small, and must switch atomically); connection affinity via conntrack (N8); backend health state; optional DSR |
| **N11. IPFIX/flow export** | K6 snapshots plus flow-end events; exercises the event path and per-object counters |
| **N12. IPsec gateway** (later) | `rte_security` / `lib/ipsec`; SA tables (C) and SPD (masked); crypto devices |

### 29.5 Generic framework gaps these expose

These are the core candidates. Each lists its consumers, so D-008's
two-consumer rule is visible:

| gap | consumers |
|---|---|
| **Dataplane → control event path.** A bounded per-worker ring of typed events (learned MAC, neighbour miss, new NAT session, quota reached, flow end) drained by the control thread and delivered to subscribers via the v2 API | N1, N2, N9, N11, UPF usage reporting and idle-UE downlink notification |
| **Per-worker timers / aging.** A timer wheel run between scheduler rounds, with bounded work per round | N1, N2, N8, N9, UPF inactivity timers |
| **Flow affinity.** RSS/steering configuration, and worker-owned sharded flow tables with a documented rule for which worker owns a flow (this is mode W) | N8, N9, N10, UPF sessions |
| **Per-object counters at large scale.** Counters indexed by object id (millions of flows or sessions), worker-local, snapshotted per object or in ranges | N8, N9, N10, N11, UPF usage reporting |
| **Exception path to the kernel.** TAP or virtio-user punt/inject for control protocols (ARP/ND, routing daemons, BFD) | N2, N4, UPF (GTP echo, PFCP when co-located) |
| **Multi-table transactions** (G1.2b) | N2 (route + next hop + neighbour), N10 (VIP + backends + Maglev table), N9 (pool + mapping), UPF sessions |
| **IPv6 in the table substrate** | N4, N8, N9, N10, UPF |

### 29.6 Service pipelines

- **Pipeline composition:** reusable NF modules plus a classifier that
  assigns traffic to a service chain via metadata. Each NF module reads the
  chain tag and passes packets it is not responsible for through, the way
  SFC/NSH does, but inside one BESS pipeline.
- **Management:** a pipeline is described and changed as desired state
  through the v2 API (G1.1), so adding a firewall to a chain is one
  transaction.
- **Reference pipelines** (examples in `bessctl/conf/` plus an end-to-end
  benchmark each):
  1. **Edge router / CPE:** learning bridge → IPv4 router with ECMP →
     stateful firewall → CGNAT → policer.
  2. **L4 load balancer:** VIP classify → conntrack → Maglev → encap or DSR.
  3. **UPF with value-add services:** PDR classify → firewall / CGNAT / rate
     limit / mirror chains → FAR, reusing (1)'s NFs unmodified. This one is
     built last, per D-008.

### 29.7 Order and exit criteria

1. **N1 + N2 + N3 first.** They are basic services, and they are the first
   non-UPF consumers of the event path, timers and transactions.
2. **N8 + N9 next.** They make mode W and per-object counters concrete.
3. **N10, N11, then the pipelines.**

Exit criteria for each NF:

- a module test through the live daemon;
- a deterministic invariant test for any concurrency it adds (D-007);
- a benchmark row;
- an entry in `docs/dataplane-tables.md` saying which structures it uses and
  why;
- a D-entry for any new choice.

Generic mechanisms go into core only when their consumer list has at least
two non-UPF entries.

## 31. Work queue and open ideas — for any agent (2026-09-26)

Everything discussed and not yet finished, so nothing slips. Each item has a
status, where the reasoning lives, the next step and what "done" means. The
decisions it cites are in [docs/decisions.md](docs/decisions.md); the table
guide is [docs/dataplane-tables.md](docs/dataplane-tables.md). Pick any item
whose prerequisites are met; update its status here when you start and
finish.

### 31.0 Priorities (2026-09-27, after the OMEC UPF review)

An OMEC UPF author reviewed the branch against what OMEC maintains
today. The adapter (`pfcpiface`) launches separate work per
PDR/FAR/QER, translates each into module commands, and treats a
timed-out batch as accepted with unknown dataplane state. Its PDR
compiler expands port ranges into ternary entries, rejects simultaneous
source and destination ranges, and programs only the first QER.

The review's conclusion, adopted here: **the decisive simplification for
OMEC is the resource-transaction and plugin contract, not another
optimized packet primitive.**

It is consistent with D-008 (UPF is a consumer). The generic features
below each have non-UPF consumers, noted per item. The UPF slice is the
validation consumer that shows which APIs are awkward; it does not
drive the design.

**Order of work:**

| # | priority | deliverable | removes from OMEC | non-UPF consumers | status |
|---|---|---|---|---|---|
| 1 | P0 | **G1.2b transaction engine and providers**: reserve/publish, dependency ordering, reference safety, retirement (D-021); ExactMatch, WildcardMatch, Router and Meter (D-022–D-024, D-032) | manual ordering, best-effort rollback | routers, firewalls, NAT | complete |
| 2 | P0 | **G1.2c unary transaction RPC:** `ApplyTransaction`, `GetTransaction`, `ListTransactionResources`, `request_id`, generations and daemon epoch (D-025) | per-rule RPC orchestration and timeout ambiguity | any controller | unary and persistent streams complete (Go, C++ and Python SDKs) |
| 3 | P0 | **Scope-snapshot publication:** one pointer store selects a complete old or new immutable policy version | overlapping PDR/FAR/QER modification windows | route-set replace, firewall policy swap | `ScopeTable`/`ScopeResource` and `CONSISTENCY_SCOPE_SNAPSHOT` complete with two test applications (D-050); the reference vSwitch's policy root is a shipped consumer (D-197); scope replacements and erases are available through the engine, RPC and all three SDKs |
| 4 | P1 | **Generic session vertical slice** (D-032): ExactMatch → K5 Meter → Router, with the meter and next-hop ids in the rule's result record (D-172, D-174), programmed in one transaction | controller-side ordering/rollback | session policy, firewall/QoS/forwarding chains | basic in-process and live-daemon slice complete; the full-chain live gate is complete through `live_transaction_bench --chain session` (5.97-6.01 Mpps at the 0.50 hit fraction; every injected transaction -- a valid rule upsert plus a rule naming a missing meter, refused by the reference check after both were reserved -- rejected and its upsert rolled back, 0 leaked; `docs/benchmarking.md`, 2026-11-28) |
| 5 | P0 | **External plugin package** (`bess-dev`) with an explicit header contract | vendored BESS fork | out-of-tree module authors | curated 51-header source API and installed-plugin checks complete (D-037, D-041); no C++ ABI promise |
| 6 | P1 | **K3.8 range backend** (arbitrary source/destination ranges and precedence), differential against scalar reference | Go ternary expansion and Cartesian products | ACL, firewall rules | complete (D-038) |
| 7 | P1 | **K7.1 route domains** (`RouteDomainId`, `ApplyRouteSet`) | Network Instance workarounds | VRFs, multi-tenant routers | complete (D-039; unified into `Router` by D-046) |
| 8 | P1 | **G1.4 resource statistics API over K6** (`GetStats`/`WatchStats`) | per-object polling and custom aggregation | every NF | closed as realized (D-211): module actions, `WatchEvents`/`WatchCounters`, D-210 final values; no generic RPC |
| 9 | P1 | **K9 bounded packet store + G1.4 event channel** | custom buffering and unreliable notifications | NAT/ARP pending queues, punt paths | K9 packet store complete; event channel complete (D-211: `WatchEvents`/`EventHub`) |
| 10 | P2 | **Worker affinity and cross-worker handoff:** first expose the effective RSS configuration and queue-to-worker mapping, then generic handoff (DRR's ingress ring is the first instance, D-019) | UPF-specific queue plumbing, multi-worker limits | NAT, stateful firewall, DRR | core primitives complete: PMD RSS key/hash-fields/RETA configuration and applied readback (#212, #213), `GetSystem` placement snapshot (#216), Queue per-worker handoff counts (#209) and live hold (#214), Split-to-Queue burst test (#210); direct-NIC placement is C-HW |
| 11 | P2 | **Narrow hardware steering:** a lifecycle-managed `rte_flow` interface for the flow shapes actually needed. Capabilities come from exact feature tests with conservative fallback, never driver-name guesses (the PMD's current GTP checksum inference by driver name is to be replaced) | UPF-maintained PMD code | N0 vif demux | partial: fake-device lifecycle and RSS/IPv6/GTP-U capability probes landed (#215, D-070); real-NIC validation is C-HW, and replacing the PMD's driver-name GTP checksum inference remains open |
| later | -- | IPv6 routes, fragmentation/reassembly, more NIC features | remaining protocol limits | -- | -- |

**Decided with the user (2026-09-28), next after D-027:**

- **Both partitioned and shared (multi-writer) tables**, chosen per
  module and deployment. NICs cannot always steer cleanly (GTP-U uplink
  without TEID/inner-header RSS; N6 NAT without port-range steering), and
  the right choice depends on the insert-to-lookup ratio. Packet-path
  writers: NAT/CGNAT, conntrack/stateful firewall, L2 MAC and ARP/ND
  learning, IP reassembly, load-balancer affinity, flow telemetry, a UPF
  application-detection flow cache.
  - Facts (DPDK 25.11 source): `rte_hash` writers serialize on one table
    rwlock (no per-bucket locks; TSX absent on current Intel); lock-free
    readers use one table-wide change counter; `MULTI_WRITER_ADD`'s
    per-lcore free-slot cache has no `LCORE_ID_ANY` guard (a write from a
    non-lcore thread indexes out of bounds); `rte_hash` has no
    insert-if-absent, which a shared NAT needs (two workers seeing a new
    flow's first packets must not both win).
  - Plan: `ConcurrentExactTable` gains a writers option -- single (today)
    or shared (insert-if-absent under a writer lock; fixed capacity, since
    a table written by workers cannot be copied to grow); a partitioned
    helper (one single-writer table per worker plus a key-to-owner
    function); an in-process benchmark of new-flow inserts plus lookups at
    1/2/4/8 workers -- partitioned vs our lock vs DPDK multi-writer, P and
    E -- whose numbers decide the default and whether lock striping or a
    per-bucket-lock table is needed. Then NAT on both.
- **Per-entry statistics are split from lookup** (the user's design): the
  lookup table stays control-written and carries a counter id; counters
  are K6-style worker-local arrays indexed by that id (one plain add per
  packet, no sharing); transactions allocate and free counter ids with
  their entries (a reused id starts from a baseline); after an erase the
  removal cascade reads the final values once no worker can increment
  them -- a UPF's final usage report on PDR/URR deletion. RPC/SDK:
  `GetStats(resource, keys)` with generation and epoch, and final values
  delivered with the removing transaction or a watch stream (row 8, G1.4).

**Course corrections adopted:**

- **D-009 backend consolidation is scheduled right after G1.2b.** Keep
  measured specialized paths; retire overlapping general-purpose exact
  tables that exist only because K3 experimented.
- **No mode-W infrastructure ahead of consumers** (already §31.3 item 2).
- **Hardware metadata proportional to verified use** (row 11).
- **Phase N (virtual interfaces, routing, bridging, firewall, NAT, service
  pipelines) is not a prerequisite for the UPF slice.**
- **ThreadSanitizer and mutation-checked concurrency tests are gates**
  (§31.7). Performance results never substitute for memory-model
  correctness; the L2 AVX2 probe is the standing example.
- **The WildcardMatch presence filter (§31.3 item 1)** is benchmarked with
  representative UPF rule distributions, but it does not delay the
  transaction API.

**The Go SDK carries the atomicity levels explicitly:**

- the default dependency-safe transaction, in which packets may see
  operations take effect one by one, in dependency order;
- an opt-in atomic scope for modifications that change overlapping
  PDRs, FARs and QERs together.

Session establishment defaults to the first. Typed errors and per-operation
results are preserved, never collapsed into a boolean. An illustrative
shape, not a commitment:

```go
tx := bess.NewTransaction().ForSession(key).ExpectGeneration(gen).WithRequestID(id)
tx.PutMeter(ul); tx.PutAction(act); tx.PutClassifierRule(match, actID); tx.PutRoute(domain, route)
res, err := tx.Commit(ctx) // Applied | Rejected{per-op errors} | Conflict; GetTransaction(id) after a timeout
```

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

### 31.2 Recently landed (2026-09-26)

WildcardMatch on mode C (entry 97, D-014); the `rte_hash` lookup fixes
(entry 98, D-015); benchmark methodology, CI on x86-64-v3 and the ISA
survey (entry 99, D-016); HashLB and ACL on G, L2Forward on C (entry 100,
D-017). The accepted trade-off still open: multi-tuple
WildcardMatch lookups on small tables are +15..+31% (§31.3 item 1).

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

### 31.4 Performance and ISA (per the user: compiler features first, hand-rolled last)

1. **Function multiversioning, if §31.2.1 section 3 shows native materially
   beats corei7.** Order of preference:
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
   | key compare | fixed | equality-only kernel (§31.2 item 2) |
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
   rejected it unless the gap mattered; revisit if §31.2.1 or a real
   pipeline shows the residual matters.
2. **A versioned-slot table** that drops QSBR for inline values (D-013).
3. **Backend consolidation** (D-009): after WildcardMatch and L2Forward
   settle, keep `ConcurrentExactTable`/`ConcurrentMaskedTable` for
   runtime-updated state, one immutable backend, and Small/Direct only
   where measured to win.
4. **Decision-benchmark manifest and runner** (section 26):
   `tools/ab_bench.py` is the engine to build it on.
5. **Server-class validation:**
   - every number so far is from one laptop;
   - the multi-worker lookup penalty (entry 89) is unexplained;
   - no NUMA and no real NIC so far.
6. **gRPC replacement:** only if a single control stream must exceed about
   20M ops/s (D-005).

### 31.6 Network functions and UPF (Phase N, section 29; D-008)

- **N0 virtual interfaces first** (section 29.3): V1 software vif, demux,
  egress and ARP/ICMP; V2 kernel exception path; V3 `rte_flow` offload
  with software fallback; V4 v2-API objects in transactions. The
  foundation for N1/N2. UPF can run N3/N6/N9 on DPDK/SR-IOV vifs, with
  N4 either on a kernel-owned port (Kubernetes default network) or punted
  from a vif on a shared NIC. The fast-path-versus-kernel protocol split
  is tabled in 29.3.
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

### 31.6a Tracked in other sections (not repeated here)

- **Section 28 (UPF consumer program):**
  - K7.1 route domains;
  - K3.8 `rte_acl` range backend;
  - K9 packet store (idle-UE downlink buffering);
  - plugin packaging;
  - the UPF plugin items.
- **Section 27 (Phase L):**
  - L1 measurability (per-module counters; it also explains the entry 89
    multi-worker penalty);
  - bulk output partitioning;
  - cross-worker handoff;
  - the batch-size study.
- **Section 26:**
  - K8 fragmentation/reassembly (consumer-driven);
  - Phases D, F, H, I and C-HW.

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

These remain useful, but should not distract from the active G1 work.

- symmetric RSS configuration as a generic PMD capability;
- RETA control if a real consumer appears;
- graph-aware mbuf recycling research after a desired-state graph representation exists;
- power-aware scheduler idle/wakeup design;
- C++26 `std::simd` prototype when toolchains/library maturity justify it;
- stable external plugin ABI;
- stable plugin development package/export metadata;
- optional Unix-domain-socket gRPC transport;
- streaming stats/events API;
- PGO/BOLT/ThinLTO only after representative workloads and architecture settle.

---


## End state

### 27. Definition of the software-only modernization end state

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


### 28. Hardware validation end state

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


### 29. Final architectural principles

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
Closed: A, B-software, C-software, E, J (subsumed by K1), G0, K1–K7, K9,
G1 (G1.1–G1.9), and M2 curated plugin package.
Partial: F, H, and I. Not started: D and K8 (consumer-driven).
---


### 30. Current handoff

**Historical baseline (2026-09-25):** K5, K6, K7, K4.6 and K4.6b had
landed; GCC and Clang full local Meson suites passed 91/91 at that snapshot.
The current status below supersedes this baseline; detailed evidence remains
in the dated entries above.

Closed: A, B-software, C-software, E, J (subsumed by K1), G0, K1–K7, K9,
G1 (G1.1–G1.9), and M2 curated plugin package.
Partial: F, H, and I. Not started: D and K8 (consumer-driven).
C-HW remains a separate deferred hardware-validation track.

**Start here:** §14 G1 status and §31.3 remaining work, updated 2026-12-26;
entry 168 lists the November landings. Historical entries below/above record
what was planned at the time; do not reopen completed transaction
core/providers or duplicate the D-032 session slice.

**Next software work:** continue Phase L (section 27) as a parallel
performance track; G1 has no pending item. The unary control-path ceiling arms
parked on 2026-10-17 (performance-contract.md §4) resume when a consumer's
numbers ask for them. Do not block software work on real-NIC validation.

Benchmarks are run through `omarchy-benchmark` (pinned, isolated,
performance governor); multithreaded gbench rows must self-pin each thread,
because the EAL pins the main thread and isolated partitions do not load
balance. Concurrency tests are mutation-checked: remove the mechanism under
test and confirm the test fails before trusting a pass. Beyond-cache rows
must use key streams far larger than the caches (a small cycling stream stays
resident -- K2.6, K4.5c, K7 all hit this), and DPDK-memory rows should run
with `BESS_DPDK_HUGEPAGE_MB=1024` (one 1 GiB page on this host).


## Benchmark / experiment backlog (from the 2026-09-18 DPDK-proposal review)

Ordered by "what must exist before other answers here are trustworthy."
None of these are decided adoptions -- see the phase sections above and
the rejected list for what's already been decided either way.

1. **[x] PMD loopback forwarding benchmark — done 2026-09-18
    (`core/pmd_bench.cc`, entry 27 below).** Was "do this first; it unblocks
    most of the rest of this list", closing the gap Phase B's own benchmark
    section flagged ("needs a real NIC or a simulated one ... not attempted
    here"). Needed no DPDK rebuild: `librte_net_null.a`/`librte_net_ring.a`
    were already linked and `PMDPort` already accepted `vdev=`.
    `BM_PmdNullTx` (TX + alloc/free rate) and `BM_PmdRingRoundTrip`
    (self-loopback through real `rte_eth_rx/tx_burst`), batch sweep 1-32,
    zero drops throughout. A later review pass corrected two weaknesses
    without changing the numbers' meaning: `NullTx` now reports actual
    sent (not requested) items with drops as an explicit counter, and two
    `EndToEnd` twins (alloc + TX + RX + free all timed) were added for
    allocator-adjacent questions, since the originals time only the
    PMD/interface boundary by design. Baseline medians (this sandbox, g++, malloc-
    backed `--no-huge` EAL — relative comparisons only, not production
    numbers): NullTx 4.5→100.7M/s, RingRoundTrip 4.6→108.3M/s at batch
    1→32. Still open on top of it: the cross-worker
    `PortInc → Queue → PortOut` harness (mempool experiment's own work,
    gated on the `DumpMempool()` fix) and real-NIC numbers.
2. **[x] `llring` vs modern `rte_ring` — done 2026-09-18, `llring.h`
    deleted** (entry 28 below). Compared in `Queue`'s exact mode (MP
    enqueue-burst, SC dequeue-burst) at 1/2/4/8/16 producers → 1 consumer
    (`core/ring_bench.cc`, new file, kept — the `rte_ring` variants stay
    as the ring perf guard). **First measurement was misleading and
    would have decided wrong**: the generic `rte_ring_enqueue_burst` /
    `dequeue_burst` wrappers dispatch on creation flags at runtime and
    measured 10-30% slower than `llring`'s explicit calls across the
    board. Re-ran explicit-against-explicit and the deficit inverted:
    rte MP/SC medians 320/273/212/139/100M vs llring 253/243/196/132/100M
    items/s (1/2/4/8/16 producers) — faster-or-equal everywhere, so per
    the decision rule `core/utils/llring.h` (1193 lines) is gone and
    `Queue` (MP/SC), `DRR` (SP/SC), `LockLessQueue` (runtime flags) moved
    to `rte_ring`. RTS/HTS measured no better than classic MP/SC here;
    zero-copy has no API in DPDK 25.11 (verified absent), both dropped.
    `DRR`'s SP/SC rings were migrated alongside (same mechanical change,
    not benchmarked separately per the original scoping note).
3. **[x] Mempool backend × cache size × worker topology — done 2026-09-19,
   entry 32** (`core/mempool_bench.cc`, kept; the doc's item text below is
   the original scoping). Cross-worker results (`--pin=cores`, two P-cores,
   batch 32, median of 3, CV <= 2% for everything at cache >= 32): the
   per-lcore cache is worth ~30-70% over cache 0 but **saturates at the
   worker's burst size** -- cache 32 == cache 128 == cache 512 within CV,
   while 512 parks 766 of 8191 objects in the two caches (consumer 511,
   producer 255); no reproducible difference between `ring_mp_mc` /
   `ring_mt_rts` / `ring_mt_hts`; `lf_stack` is 1.5-2× slower than the ring
   backends and `stack` is not measurable in this harness yet (its locked
   variant serialises both workers: CV up to 11%, 28-95 Mpps across runs).
   Single-threaded the ordering inverts (cache ~2×; cacheless `stack`
   fastest at 2.9 ns/pkt vs 4.9 for `ring_mp_mc`). Shipped default
   unchanged. `--lcore_mode=register` matches BESS's manual `_lcore_id`
   write within drift, so the WorkerId/lcore decoupling is unblocked and
   this binary is its regression guard. Still open on top of it:
   cross-socket `--pin=numa` and NIC-backed numbers on real hardware (item
   6's `MBUF_FAST_FREE` remains gated on both), plus a stats-instrumented
   DPDK (`-Dc_args=-DRTE_LIBRTE_MEMPOOL_STATS`) if flush/refill *frequency*
   is ever needed. Original scoping text: Backends: `ring_mp_mc`
   (current), `ring_mt_rts`, `ring_mt_hts`, `stack`, `lf_stack`
   (`librte_mempool_stack.a` already linked). Cache sizes: 0/32/64/128/
   256/512 (current `kMaxCacheSize = 512`, `core/packet_pool.h`, applied
   only above 1024-capacity pools). **The workload that matters is
   cross-worker**: `PortInc`(worker A) → `Queue` → `PortOut`(worker B),
   since pools are shared per-NUMA-socket across workers while the
   per-core cache is keyed on `rte_lcore_id()` -- single-core Source→Sink
   won't show the effect. Establish this before any DPDK bump past 25.11
   (see Phase F's version-discipline note above).
4. **DPDK BPF vs the FreeBSD JIT** — see Phase D above for full detail;
   listed here for backlog completeness.
5. **[x] `rte_fib` vs `rte_lpm` — done 2026-09-19, entry 34: FIB not
   adopted** (order-dependent wrong answers at 512K routes; `rte_lpm`
   stays, and `core/fib_bench.cc` is the guard for any future DPDK fix).
   FIB remains tempting for update-heavy workloads: 0.75 vs 5.56 us per
   route build at 64K, 497 vs 8299 ns per delete+add.
6. **`MBUF_FAST_FREE` on/off** — needs a real NIC and (1); re-run after
   Phase B Stage 2 lands, since clones/external buffers can invalidate its
   preconditions.
7. **`PortOut` MCS lock vs PMD MT-lockfree Tx** — 2/4/8 workers on one Tx
   queue, on a PMD advertising the capability. Low priority; few PMDs
   support it.
8. **Burst size sweep** (superseded by Phase L4, section 27) — 32 (current `PacketBatch::kMaxBurst`) / 64 /
   128 / 256, through `traffic_class_bench` and the new PMD loopback
   bench from (1), to check DPDK's own claim that 256 is a common sweet
   spot on server x86/ARM64. Informational only -- `kMaxBurst` is deeply
   wired into the codebase; this is not a proposal to change it, just to
   measure before anyone does.
9. **`rte_acl` as a *new* module** (low priority, only under the framing
   in "Rejected" above) — if a real ACL workload ever materializes,
   compare a new `rte_acl`-backed module against the existing toy `ACL`
   at 16/64/256/1K/10K/100K rules with varying match position.
10. **Power-aware idle** — legitimate but mostly a **scheduler** problem,
    not primarily a DPDK-adoption one: `core/scheduler.h` already has a
    `TODO` stating BESS "currently ha[s] no functionality to support such
    whole-scheduler blocking/unblocking." The scheduler would need to
    compute an earliest-wake condition across queue work, rate-limiter
    wakeups, timers, and multiple `PortInc` tasks before any DPDK
    monitor/pause primitive is useful. Judge by idle watts, p50/p99 wake
    latency, low-rate CPU consumption, and full-load throughput -- not
    packet rate. Not evaluable in this sandbox (no real NIC/power
    control). Track as a scheduler-redesign item first.




