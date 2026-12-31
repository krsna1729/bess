# Benchmarking BESS

How to produce numbers that can be trusted and compared. Decisions in
[decisions.md](decisions.md) cite benchmarks run this way (D-016).

CI's nightly benchmark workflow measures a fixed subset at several `develop`
commits in one job and flags within-run regressions; see
[benchmark-trends.md](benchmark-trends.md) for the workflow, thresholds and
the `benchmarks` history branch. The rest of this document is for manual,
comparable A/B measurement.

## Build

- Benchmark a **release** build compiled for the machine you measure on:
  `meson setup build/bench -Dcpu=native --buildtype=release`.
  `-Dcpu=x86-64-v3` also works when the result must represent a portable
  build.
- Do not quote numbers from a portable-baseline test build. Older baselines
  such as `corei7` lack BMI1/AVX2: the compiler emits `bsf` for bit scans,
  which is 6 uops on AMD Zen 3 against `tzcnt`'s 2.
- DPDK should be built for the same target (`tools/bootstrap_dpdk.py
  --cpu`).
- `-Dtune=<name>` changes only `-mtune` (the scheduling model). Compare tunes
  of one compiler, from one tree, in one paired run; the matrix below is how.
  Compilers do not share a default: at `-Dcpu=x86-64-v3` GCC tunes `generic`
  and Clang `haswell`.

## Machine state

- **Pin each benchmark to one CPU, and isolate that CPU from other
  tasks** where you can: a cgroup v2 isolated partition, `isolcpus`, or at
  least `taskset`. Use the performance governor.
- **Record the power profile beside the number.** On this host
  `powerprofilesctl set performance` moves these metrics 13-20%: the same
  release binary, ten fresh daemons each, gave F.floor 1.91 / F.hop/16 8.11 /
  M.base 6.80 under `balanced` against 1.65 / 6.87 / 5.93 under
  `performance`. A `performance` run is therefore not comparable to a
  `balanced` one, and the recorded baselines (D-127's tune matrix among them)
  were taken under the default profile. State `powerprofilesctl get` with any
  number you keep, and put the profile back afterwards.
- **On hybrid CPUs, measure on each core type** (for example one P-core
  and one E-core); results differ materially.
- **Make sure the machine is otherwise idle.** A stray busy process never
  shares the isolated CPU, but it shares the chip's power, thermal and
  cache budget, which moves absolute numbers. Check with
  `ps -eo pid,etime,pcpu,args --sort=-pcpu | head`. `tools/ab_bench.py`
  refuses to start while another process uses more than 20% of a CPU.
- Run benchmarks under `timeout`, so a hang cannot keep spinning after
  the session.
- Multi-threaded benchmarks must pin each thread themselves: the DPDK EAL
  pins only the main thread, and an isolated partition does not load
  balance.
- Tables meant to exceed the caches need key streams far larger than the
  caches; a small cycling stream stays cache-resident.

## Comparing A and B

Use `tools/ab_bench.py`, not two separate runs:

```
tools/ab_bench.py OLD_BINARY NEW_BINARY --filter 'BM_Lookup' \
    --rounds 8 --wrap "taskset -c 2"
```

- **ABBA order** (A B B A A B B A …): slow drift such as thermal state,
  frequency or background load affects both sides equally.
- **Paired ratios:** each A run is compared with the B run next to it.
  The report gives the median ratio, its min..max, and how many pairs
  agree.
- **The significance rule:** a difference is called only when the median
  ratio is outside ±3% and at least 3/4 of pairs agree on its sign.
- **Two implementations in one binary:** use `--filter-b` with
  `--rename-b 'PATTERN=>REPLACEMENT'` to pair their names.
- **Reporting:** state the machine (CPU model and core type), the build
  (`-march`, buildtype, compiler, DPDK version), and the command.

### Paired baseline across the DPDK 26.11 pin

`tools/run_m0_baseline.py` defaults to the historical M0 pair (f4fdab03
against e035e892). `docs/baselines/m0-baseline.json` stays that record. The
refresh across D-218 runs the same 6-pair ABBA matrix with `M0_REV_A=ff89bae6`
(the last commit on DPDK 25.11.3) against the tree on DPDK 26.11; both DPDK
installs were built for x86-64-v3 with GCC 16.2.1, and the 26.11 install was
bootstrapped from the pinned tarball with the three FIB patches. It writes
`docs/baselines/m0-baseline-dpdk2611.json`. That run was measured without CPU
isolation (`--allow-busy`; the host could not create an isolated cgroup), so
its metadata marks it provisional; rerun it under `omarchy-benchmark --isolate`
on a quiet host before treating a ratio as a regression decision. The run's
metadata records the exact pkg-config paths; the sequence was:

```
export M0_REV_A=ff89bae6084e6fd1faab16ba4fafd03731d3de07 M0_BASE=../base-ff
python3 tools/bootstrap_dpdk.py --cpu x86-64-v3 --profile bess --jobs 6
export M0_DPDK_PKGCONFIG_A=<bess-main>/deps/dpdk-25.11.3/install-ci-gcc/lib/pkgconfig
export M0_DPDK_PKGCONFIG="$PWD/deps/dpdk-26.11/install/lib/pkgconfig"
export M0_LOCK=<bess-main>/.scratch/build.lock
python3 tools/run_m0_baseline.py build --jobs 6
for group in packet classify state threads; do
  flock "$M0_LOCK" python3 tools/run_m0_baseline.py measure \
    --group "$group" --outdir ../m0-measure --rounds 6 --allow-busy
done
python3 tools/run_m0_baseline.py summarize \
  ../m0-measure/{packet,classify,state,threads}.json \
  --output docs/baselines/m0-baseline-dpdk2611.json
```

## Live packet rate under transactions

`live_transaction_bench` (C++ on the SDK, built with the tests as
`build/<dir>/tests/perf/live_transaction_bench`; D-139) measures a running
bessd: packets classified by a real ExactMatch module on one worker while a
client changes its rules through the transaction RPC (D-025) at given rates. By
default each transaction adds one session's rule and removes the oldest;
`--upserts N --erases M` set that shape, where equal counts keep the table's
size fixed (which is what makes a sweep a slope, not table growth), and `--keep`
leaves the pipeline applied so another client can be measured against the same
modules and the same live traffic. Run interleaved with the Go SDK's own
benchmark (`livebench_test.go`) on one daemon, three ABBA rounds per shape, the
worker on a core of its own (`--worker-core 2`; with the default it shares CPU 0
with the daemon's control thread, which costs both clients about 3x on p99 and
halves the packet rate). Medians of six runs per client, with the range of those
runs in brackets: p50 at 2, 8 and 16 operations is C++ 111 (103-120), 161
(150-166) and 191.5 (185-240) us against Go 93 (84-100), 110 (106-111) and 136
(131-140) us. Ratios of 0.84, 0.68 and 0.71, or about 99 us fixed plus 5.8 us
per operation against 87 us plus 3.1 us. Nothing measured splits a per-operation
cost between the client, the wire and the daemon's table update, and one run per
client means little: the spread within a client reaches a quarter of the median
here. It prints
Mpps through the module, the hit fraction (about 0.5 while the live set stays
the shape's size, which checks that rules steer packets; a table that grows
shows more), transactions/s achieved, client-side
latency and the daemon's busy answers. Start bessd isolated on the worker core
as for any benchmark, run the tool from another core (`--grpc-url`,
`--worker-core`), and compare rates within one run (`--rounds` interleaves
them). `--worker-core auto` lets the daemon place the worker (D-123 order: a
free CPU, striped across the sockets). Before it measures, the tool prints the
daemon's own placement line and warns for any worker the daemon reports on a
shared physical core, on a control CPU, or off its memory node
(`control_v2.WorkerPlacement`, the resolver's verdict read back through
GetPipeline — the client derives no topology); `--allow-dirty-placement`
silences the warning. Numbers taken while siblings compete measure contention,
so treat a warned run as the caveat says.

`--fail-every N` also submits, after every Nth committed transaction, a
transaction the engine must refuse after it has reserved a valid operation:
an upsert of the next session's rule, plus an operation refused once that
upsert is reserved. With `--chain session` it is a rule naming a meter that
does not exist (0x00ffffff), which the engine's reference check refuses after
every operation is reserved; with the exact chain it is an erase of an absent
rule, refused at its own reservation after the upsert's. The refusal must roll
the upsert back: the bench then erases that key and expects "not found". A
round with injections must also keep the idle round's hit fraction (within
0.02). Each rate prints one `# failure_injection` line with
attempted/rejected/unexpected/leaked counts and the mean rejection latency;
the process exits non-zero if an injected transaction was applied, refused
for another reason, or left its upsert applied, or if a round's hit fraction
drifted.

`--chain session` builds the G1 full chain instead: ExactMatch -> Meter ->
Router. The rule's 8-byte result record names a shared meter (BE32 id 1) and
a next hop (BE32 id 1..kGates); the setup transaction creates `mt/meters` and
`rt/next_hops` first, and the rules reference them (the engine orders each
rule after its references). The Mpps column and the counter window report the
router's forwarded packets; the hit fraction still comes from the exact match.
A four-round sweep on 2026-11-28 (i9-13900H, `build/perf-release`, 4 clients,
8192 sessions, 1 upsert + 1 erase, 2 s per rate at 0, 1000, 10000 and max,
`--fail-every 10`; bessd `--mem_backing=normal` pinned to CPUs 6,8 with the
worker on 8, the bench to 4; the host was shared, so the pins were the
isolation) served 5.97-6.01 Mpps at the 0.50 hit fraction from 0 to 9560
tx/s with 0 busy answers; round-to-round Mpps varied by at most 0.01 per
rate. The daemon's packet worker used 1.00 core and its control side
90.1-116.2 us per transaction (at 1000 tx/s the process-wide figure is
1105.0-1115.0 us/tx: the worker's poll divided by the few transactions).
Every injected transaction was rejected and rolled back (200/200 each round
at 1000 tx/s; 1879-1912 at 10000; 1894-1906 at max; 0 unexpected, 0 leaked,
no hit-fraction drift; 289.8-324.1 us mean rejection latency). These are
pins-on-a-shared-host numbers, not a quiet-host record.

An isolated rerun on 2026-11-29 (`ac1a17ca`, with local SDK scope-erase
changes; i9-13900H, release `x86-64-v3`, DPDK 25.11.3) used the same
four rounds and process pins. `omarchy-benchmark --isolate --cpu 4-9
--no-offline-siblings --turbo keep` reserved all three physical cores
including their SMT siblings; turbo was off. It forwarded 6.15–6.20 Mpps
at a 0.50 hit fraction, with up to 9154 tx/s and no busy answers. All
15,271 injected transactions were rejected with no leaked upsert. The
CPU reservation excludes normal scheduler work, not interrupts or
firmware activity. This is an isolated observation, not a paired
comparison with the shared-host run.

## Control RPC worker reuse: PR #149

Measured 2026-11-08: clean parent `f5d94731` against merged `529e5374`,
using this repository's `live_transaction_bench`, Go `bessbench`, and Go
`BenchmarkBuild`/`BenchmarkCommit`. The shipped control path is faster, but
not every short-window tail or packet-rate point improves.

[Per-window measurements and binary hashes](baselines/pr149-control.json)
retain all 120 primary live runs, 24 diagnostic live runs, SDK samples and
the anomalous results. Full daemon logs and host observations remain
laptop-local under the UPF workspace's `.scratch/evidence/bess-control-149/`;
a fresh BESS checkout has the measurements, not those logs.

### Conditions and comparison

- Intel Core i9-13900H; GCC 16.2.1, release `-O3 -DNDEBUG`,
  `-march=x86-64-v3`, no LTO/sanitizers; DPDK 25.11.3, gRPC 1.84.0.
  Both revisions used the same configured build directory and dependencies,
  separate installed stages, and their own matching C++ SDK library.
  Go clients used Go 1.27.2 with `GOWORK=off`, `GOGC=100`.
- AC connected, turbo off, balanced profile, powersave governor and
  `balance_performance` EPP throughout. Each campaign started after package
  temperature <=55 C and fan <=3000 RPM for 60 seconds. Observed temperatures
  were 49–65 C; the package throttle counter did not increase.
  Laptop power/thermal helpers are outside the repository.
- Control on P-core CPU 6, packet worker on CPU 8, clients on CPUs 2/4/10.
  The E-core check moves only control to CPU 12. This is process affinity,
  not exclusive cpuset isolation; the desktop remained running.
- Fresh daemon per run, normal-page backing, 32,768 packet buffers and a
  1,536 MiB daemon limit. The bounded service had no swap and
  `LimitRTTIME=infinity`. All 144 clients and daemons exited cleanly.
- Four adjacent pairs in `A B B A A B B A` order. Values below are medians;
  gains are medians of paired B/A ratios, not ratios of the two medians.
  Apply the existing +/-3%, 3-of-4-sign rule, not a cross-machine threshold.
  No profiler or race detector was present during measurement; the existing
  benchmark's timing/CPU counters and approximately 1 Hz laptop observations
  were retained. No build or heavy analysis ran alongside the timed campaigns.

### C++ live control

Each client owns 32,768 resident rules and one connection. Transactions contain
equal upserts and erases, with individual acknowledgements and bounded
concurrency. Each primary run sweeps `0,1000,10000,100000,max` for one second
per point. The table below is the **actual maximum transaction rate**, not
the configured 100K pacing ceiling.

| Transport / control | Clients | Ops/transaction | Parent tx/s | Merged tx/s | Paired gain |
|---|---:|---:|---:|---:|---:|
| TCP / P | 1 | 2 | 5,327.5 | 7,584 | 43.2% |
| TCP / P | 1 | 8 | 4,169 | 5,073 | 22.0% |
| TCP / P | 1 | 16 | 3,140 | 3,750 | 21.0% |
| TCP / P | 8 | 2 | 7,965.5 | 14,560 | 83.0% |
| TCP / P | 8 | 8 | 7,099.5 | 10,602 | 49.2% |
| TCP / P | 8 | 16 | 6,280 | 8,300 | 33.5% |
| Unix / P | 1 | 2 | 6,112.5 | 8,059 | 31.2% |
| Unix / P | 1 | 8 | 4,482.5 | 5,459.5 | 22.5% |
| Unix / P | 1 | 16 | 3,440 | 3,954 | 16.0% |
| Unix / P | 8 | 2 | 9,099 | 15,257.5 | 67.7% |
| Unix / P | 8 | 8 | 7,956 | 11,139.5 | 40.4% |
| Unix / P | 8 | 16 | 6,873.5 | 8,770.5 | 27.2% |
| TCP / E | 8 | 2 | 3,472 | 6,154 | 77.2% |

All 13 rate gains agreed in all four pairs. Process CPU minus packet-worker
CPU per completed transaction fell by paired 28.8–49.5% at these points.
The primary and diagnostic C++ windows retained hit fraction 0.50 and no busy
answers; the Go sweeps also reported no busy answers.

The 100K label is not 100K capacity: these clients are closed-loop and simply
fall behind their schedule. This is neither an open-loop loss/backlog test
nor an N4 session-rate rating. Go and C++ use different preload and message
construction paths, so these measurements compare revisions within each
client, not one language against the other.

For idle packet-rate diagnostics use `--rates 0 --duration 10 --counter-window`.
The optional `# counter_window` JSON brackets the benchmark's existing Metrics
calls on its persistent SDK connection; it adds no RPC and no per-packet clock.
It reports raw packet deltas, minimum/maximum counter elapsed times and the
legacy thread-loop denominator separately. With `--daemon-pid`, process/worker
CPU deltas are included even at zero transactions (10-ms process-stat ticks;
per-thread runtime uses nanosecond `schedstat` counters).
Keep the ordinary plain run as a reference and retain both counter-time bounds;
a new `bessctl metrics` process per endpoint includes CLI startup and is not a
precise substitute. This option does not change the default table or old data.


### Go live control and warm lookup

The original three-client-core TCP block had large temporal outliers in both
revisions, including several merged arms. Its mixed medians are not a clean
TCP win. The separate TCP diagnostic uses one client P-core (CPU 4),
`GOMAXPROCS=1` and three-second windows. The Unix primary keeps CPUs 2/4/10,
`GOMAXPROCS=3` and one-second windows. Do not use these rows to compare
transports or attribute the original TCP outlier cause.

| Go fixture | Ops/transaction | Parent p50, us | Merged p50, us | Paired reduction |
|---|---:|---:|---:|---:|
| TCP, single-core diagnostic | 2 | 129.0 | 81.8 | 36.6% |
| TCP, single-core diagnostic | 8 | 149.4 | 101.0 | 32.5% |
| TCP, single-core diagnostic | 16 | 166.6 | 119.8 | 28.0% |
| TCP, single-core diagnostic | 32 | 208.6 | 158.7 | 23.9% |
| Unix, primary | 2 | 135.1 | 90.7 | 32.6% |
| Unix, primary | 8 | 153.5 | 106.6 | 30.6% |
| Unix, primary | 16 | 171.5 | 126.0 | 26.5% |
| Unix, primary | 32 | 204.0 | 167.7 | 17.6% |

Each p50 improvement agreed in all four pairs. Some p99 pairs crossed parity;
the full per-run tails remain in the data rather than becoming a universal
latency guarantee.

The existing Go `Build` and bufconn `Commit` benchmarks were unchanged:
paired time ratios 0.992–1.016, with identical bytes/allocations. They bind
their resource before timing and therefore bypass the changed lookup path.
`BenchmarkResourceLookup` now measures that missing warm-cache path in the
same benchmark file. Applied identically to both revisions, four pairs gave:

| Warm resource lookup | Parent | Merged |
|---|---:|---:|
| Median ns/lookup | 352.6 | 31.535 |
| Bytes/lookup | 752 | 0 |
| Allocations/lookup | 2 | 0 |

This is a paired 11.18x cache-lookup speedup, not an 11x RPC or N4 speedup.
The complete Go SDK tests passed under `-race` with the added benchmark.

### Tails and packet-rate limits

Do not discard the primary short-window regressions. For example, TCP with
eight clients/eight operations at 1K/s had a paired p99 increase of 46.3%,
and Unix with the same shape at maximum rate increased 8.5%. Separate
ten-second windows at that shape reduced TCP 1K/s p99 by 8.8%, Unix 1K/s by
8.2% and Unix maximum-rate p99 by 26.2%, all four pairs agreeing. The code
did not change between campaigns: the longer diagnostic does not erase
the original observations or qualify every other tail.

Five of the 13 zero-update packet-rate cases declined in **all four pairs**:

| Transport / control | Clients | Ops in the run's update phases | Paired idle packet-rate change |
|---|---:|---:|---:|
| TCP / P | 1 | 2 | -3.2% |
| TCP / E | 8 | 2 | -1.3% |
| Unix / P | 1 | 2 | -1.4% |
| Unix / P | 1 | 8 | -1.6% |
| Unix / P | 8 | 2 | -2.2% |

Only one breaches the 3% rule, but the consistent sign of the smaller losses
must not be dismissed as noise. Their cause remains unattributed.

A separate live affinity probe used the same `taskset -c 6,8` and
`--control_cpus=6` settings during eight-client churn. At both revisions,
every sampled gRPC synchronous-server, event-engine and global-timer thread
had allowed CPU 6 only; the packet worker had CPU 8. No RPC-worker affinity
leak onto the packet CPU was observed. The data file retains the complete
sampled masks, including DPDK auxiliary threads seen on 8 and 6 during the
setup/client lifecycle at both revisions; this probe does not attribute their
CPU cost or the idle-rate loss.

In the longer eight-client/eight-operation checks, paired packet-rate changes
were -0.3% at TCP 1K/s, -0.9% at Unix 1K/s and -1.5% at Unix maximum rate.
Those separate cells do not cancel the consistent primary losses, and a
sub-threshold change does not prove parity. This establishes a control-
throughput/CPU improvement, not a universal dataplane improvement.

### Reproduction

Build both commits with identical release options, and preserve each matching
installed SDK library. Alternate fresh daemons in the order above. These are
the workload commands; choose the corresponding version's executable and
`LD_LIBRARY_PATH`. Start the daemon from a bounded service whose realtime
runtime limit permits packet workers, not a terminal with a zero limit.

```sh
# Daemon, for each revision's installed stage:
taskset -c 6,8 "$stage/bin/bessd" --mem_backing=normal \
  --mem_limit_mb=1536 --buffers=32768 -skip_root_check \
  --grpc_url="$endpoint" --control_cpus=6 -f -logtostderr

# C++ client; vary clients (1,8), upserts/erases (1,4,8) and TCP/Unix endpoint:
taskset -c 2,4,10 "$build/tests/perf/live_transaction_bench" \
  --grpc-url "$endpoint" --worker-core 8 --daemon-pid "$pid" \
  --clients 8 --sessions 32768 --upserts 1 --erases 1 \
  --duration 1 --rates 0,1000,10000,100000,max

# Go live single-core diagnostic:
GOWORK=off go -C sdk/go build -o /tmp/bessbench ./cmd/bessbench
GOGC=100 GOMAXPROCS=1 taskset -c 4 /tmp/bessbench \
  -addr "$endpoint" -worker-core 8 -seconds 3s -shapes 2,8,16,32 -json

# Warm lookup: use the identical added benchmark at each revision.
GOWORK=off GOMAXPROCS=1 go -C sdk/go test -c -o /tmp/bess-sdk.test ./bess
GOGC=100 GOMAXPROCS=1 taskset -c 10 /tmp/bess-sdk.test -test.run='^$' \
  -test.bench='^BenchmarkResourceLookup$' -test.benchtime=1s -test.benchmem
```

The nightly hosted-runner subset deliberately excludes live/paced workloads
([benchmark trends](benchmark-trends.md#the-measured-subset)). Do not turn
these laptop results into a fixed hosted-runner pass/fail threshold.

## Transaction-stage floor ladder

Measure the native in-process floor first. Then add codecs, public service,
RPC and SDK construction without changing the resource payload.

The fixture keeps **eight** connected `ExactMatch` modules, `stage0` through
`stage7`, with 1,024 seeded entries each and no Source or active packet reader.
A transaction replaces one existing entry in each of the first **1, 2, 3, 4 or
8 distinct resources**. Stage count is not the number of updates in one table.
Keys are one four-byte field at offset 26: `BE32(0x0b000001 + slot)`.
The value's gate alternates 1/2 on each key revisit, including spread runs.
All gates lead to the next stage or the final sink. This graph implies no
resource-reference edges. ExactMatch uses its public default growth policy;
an absent fixed `Resource::Capacity()` is not a zero capacity or an error.

`core/modules_exact_match_transaction_bench` provides these native cases:

- `BM_StageOwned`: typed `TransactionEngine::ApplyOwned` under the control
  lock. This excludes public epoch, deduplication, receipt and event work.
- `BM_StageAdapter`: `DataplaneTransactions::Apply`, including codecs,
  deterministic digest and the bounded admitted receipt ledger.
- `BM_StageService`: the direct public `ControlV2Service` handler.
- `BM_StageProto`: request and receipt serialization/parsing around that handler.
- `BM_StageTcp` and `BM_StageUnix`: generated C++ gRPC stubs to that service
  in the benchmark process. Client and server CPU are both in process CPU.

Setup, seeding and a separate cold call are outside the warm loop. Warm native
work includes reusable input mutation, application and individual outcome
validation. Hot and spread localities are separate. One writer is the floor;
eight writers are a separate contention experiment. Every public transaction
has a unique ID, epoch, full receipt and per-operation status check. Client
observation storage is bounded; do not archive every full client receipt in a
minimum-cost loop. The normal server receipt policy remains enabled.

Both SDK stage runners accept **1..65536 iterations**, inclusive, and validate
that limit before graph changes or transaction-array allocation. Go accepts
1..32768 resident entries per stage; use 1024 to match the C++ and native fixture.
Before any seeding or timing, the SDK runners read the eight named map resources
through the public resource-bearing pipeline snapshot API and check the daemon
epoch, ExactMatch key/value types, and contents. Each table must be empty or
contain exactly the requested resident population (1024 in C++), with every
encoded fixture key present exactly once and only the encoded gate-1/gate-2
values. Partial tables, extra or substituted keys, duplicate keys, and
incompatible values/types are rejected without erasing caller-owned entries.
An empty graph can therefore be seeded, and a previously measured exact fixture
can be attached and reseeded. Configured or observed workers and task placements
are rejected, even if paused: the stage floor requires a dedicated worker-free,
task-free graph rather than assuming there are no packet readers. These are
single-writer precondition checks, not protection against another controller
changing contents or starting workers after the snapshot.

Go `-stage-graph-only` creates/inspects the graph but does not seed it:
`retained_entries` is the observed entry count (zero for a fresh graph), while
`target_entries` is the intended seeded population. Successful seeding updates
the retained count. Prebuilt Go transactions are released after each Commit,
including a failed Commit, so transaction-local cached results do not archive
all warm receipts. Replayed receipts are not accepted as fresh stage work.
C++ stage output is one complete JSON object even on failure, with `ok:false`,
completed measurements, and bounded failure context (phase, prefix, ordinal,
accepted count, and request/receipt outcome evidence when available); failure
exits nonzero. Its ordinary packet-churn output is unchanged.

Build and run after setting the dependency library path for this release tree:

```sh
ninja -C "$build" core/modules_exact_match_transaction_bench \
  tests/perf/live_transaction_bench
GOWORK=off go -C sdk/go build -o /tmp/bessbench ./cmd/bessbench

BESSD_MEM_LIMIT_MB=512 taskset -c 6 \
  "$build/core/modules_exact_match_transaction_bench" \
  --benchmark_filter='BM_Stage.*/stages:(1|2|3|4|8)/spread:(0|1)/.*threads:1$' \
  --benchmark_min_time=1s --benchmark_repetitions=3 \
  --benchmark_out=native-stages.json --benchmark_out_format=json
```

Use `UseRealTime`/whole-process CPU block means, not the benchmark caller's
thread CPU alone: thread CPU misses RPC server work. Check JSON for skipped/
error cases even when Google Benchmark exits zero. Preserve every repeat,
including non-monotonic rows. A cold-call scalar is not a latency distribution.
The in-process fixture excludes normal daemon maintenance; it is not a full
daemon or UPF capacity rating.

For a topology-matched language comparison, start an otherwise empty real
daemon on a separate control core. Both SDKs use its normal maintenance,
validation, publication and receipt behavior. Each command below has one
synchronous caller. Use the same transport, resident set and key locality:

```sh
# Create the idle graph once; do not replace an unrelated existing pipeline.
GOGC=100 GOMAXPROCS=1 taskset -c 4 /tmp/bessbench \
  -addr "$endpoint" -stages 1 -stage-graph-only

# Public C++ SDK: prepared messages, timed transaction build/pack/Commit.
LD_LIBRARY_PATH="$build/sdk/cpp:$LD_LIBRARY_PATH" taskset -c 4 \
  "$build/tests/perf/live_transaction_bench" --grpc-url "$endpoint" \
  --daemon-pid "$daemon_pid" --stage-counts 1,2,3,4,8 \
  --stage-iterations 5000 --stage-locality hot --stage-mode message

# Public Go SDK: separate build, prebuilt Commit, and reseeded build+Commit.
GOGC=100 GOMAXPROCS=1 taskset -c 4 /tmp/bessbench \
  -addr "$endpoint" -no-graph -stages 1,2,3,4,8 \
  -stage-iterations 5000 -stage-resident 1024 \
  -stage-mode message -stage-locality hot
```

Repeat with `spread`, Unix gRPC, reversed stage order and `encoded` mode in
both clients. C++ `--stage-mode encoded` uses `Transaction::UpsertEncoded`:
the SDK copies the caller's protobuf wire bytes and the daemon validates them
against the resource schema before applying anything. Go `-stage-mode encoded`
borrows the bytes until Commit returns. Neither mode changes the public
transaction, epoch, replay, atomicity or individual-receipt contract.
Keep prepared-wire and ordinary message packing results separate.

Stage output includes accepted counts and block wall/client-process CPU means.
`started_monotonic_ns` and `ended_monotonic_ns` bracket each warm block using
`CLOCK_MONOTONIC`; use those windows to exclude setup/seed/schema/teardown from
profiles. They add no per-call clocks. The C++ daemon CPU option uses `/proc`
ticks, so short-cell values have coarse resolution. Go daemon CPU must be
observed separately. Always pair a sampled run with otherwise identical plain
runs; report observer cost rather than correcting the result by an assumed
constant.

Go `-stage-concurrency N` selects bounded callers (powers of two in 1..64).
Parallel callers require `spread`, a resident set divisible by N, and at least
N iterations. Each caller owns a disjoint strided key lane and waits for its
individual receipt before advancing; revisits still alternate the value.
Seeding and the cold transaction remain serial and outside the warm window.
Build remains serial; Commit and build+Commit use the selected caller bound.
Parallel output retains accepted counts and the last outcome per caller,
including failed/unknown outcomes before stopping further work.
At N > 1, block `mean_wall_ns` is wall time divided by accepted operations:
the inverse of throughput, **not** individual acknowledgement latency. Tail
latencies need a separate observer run corroborated by a plain run.
Use `-stage-measure-acks` only for that diagnostic observer run. It emits
sample count, p50 and p99 using the existing Shape quantile convention, for
each prebuilt Commit and combined-phase Commit. Clocks bracket SDK Commit plus
individual-receipt validation, including retries; combined-phase build work
is outside these acknowledgement clocks. This is closed-loop caller latency,
not offered-arrival/N4 queue latency. Plain runs omit the per-call clocks,
sample array and latency fields. Match payloads, caller bound and binary;
report the observed arm's overhead against both surrounding plain controls.

All three public SDKs offer opt-in persistent gRPC transaction leases. Go uses
`DialTransactionStreams(target, N, ...)` or
`NewClientWithTransactionStreams(conn, retry, N)`; C++ uses
`Client::DialTransactionStreams(target, N, retry)`; Python uses
`Client(target, transaction_streams=N)`. N is 1..64. Ordinary dial remains unary.
The rest of the control and admin API is unchanged; only transactions use
the public `Control.TransactionChannel` RPC.
The benchmark flags are Go `-transaction-streams N` and C++
`--transaction-streams N`; zero/default selects unary. Match stream leases to
the bounded callers when comparing transports. C++ stage measurements still
have one caller, even when the pool permits more.

Each stream has one unacknowledged frame. A frame carries 1..64 independent
ApplyTransactionRequests, a per-stream correlation ID and a remaining budget
shared by the frame; the response has one result per transaction, in order.
The Go client combines the commits already queued behind a busy stream, without
a timer; C++ and Python send one transaction per frame. Parallel callers beyond the
streams queue. The existing gRPC message limit also bounds each frame's wire size.
Native processing retains admission, epochs, atomicity, replay, events, and
per-transaction typed status/details. The budget starts when the native service
reads the frame; a frame's stream is cancelled once all its callers stop
waiting. That is not a
transaction rollback or a guarantee that a sent operation did not apply.
Missing/mismatched acknowledgement or EOF remains UNKNOWN and uses the same
GetTransaction recovery; never retry it with a new request ID.

Go Close cancels owned streams but preserves a borrowed connection. The
unresponsive-peer regression test covers waiting/active deadlines and lease
cancellation isolation. `BESS_BENCH_URL` enables the live Go tests against an
owned idle eight-stage fixture: lost native APPLIED acknowledgement resolves
through the real replay record and table; closing streams preserves a borrowed
channel. Do not point these mutation tests at a production graph.

Do not subtract same-core in-process RPC from a separate-core Go client and
label the result a language cost. Do not subtract this generic replacement
fixture from an N4 establishment/delete cycle. UPF's compiler fixture checks
its actual 1/2/3/4/8 resource combinations separately; codecs, rule types,
dependencies, operation mix and counter actions differ. Keep plain runs as
the reference for separately sampled arms, and qualify packets, reporting,
restart and the intended resident population before publishing an equipment
rate. None of these benchmarks makes a 100K PFCP-session claim.

## Matched C++, Go and Python SDK comparison

`tests/perf/sdk_comparison.py` starts a fresh, worker-free daemon on a
separate core and seeds eight `ExactMatch` keys. Every transaction replaces
one existing key, alternating between gates 1 and 2. All three SDKs use
the same protobuf payloads and public transaction methods, over Unix gRPC
for live rows. No packet traffic, prepared bytes, or bulk RPCs.

| Mode | Measured work |
|---|---|
| `build` | Default request ID, transaction construction, type checks and packing the same key and value into the operation's two `Any` messages. No RPC or full request serialization in the timed block. |
| `unary` | One synchronous caller; build, pack, unary round trip and receipt checks. |
| `stream` | Same caller and workload on a warmed persistent stream; one transaction per frame. |
| `parallel-single` / `parallel-batch` | Go only: eight callers, disjoint keys, one persistent stream in both arms. The single-frame control waits directly for the lease rather than enqueueing for coalescing. Both arms count real outgoing frames. |

The runner excludes schema lookup, graph setup, seeding and 32 warm-up
operations per caller. It preserves the raw per-round observations and
rotates client order. Throughput is accepted transactions divided by block
wall time. Live p50 and p99 are caller-observed build-plus-commit latency
(receipt checks happen after the individual clock stops). Live timings
include gRPC and daemon work; subtracting rows does not isolate SDK cost.
Use the parallel comparison to measure Go's coalescing policy, not to
compare languages. CI runs a small smoke case without timing thresholds.

From the repository root, with the standalone Python SDK wheel installed
and the release tree's dependency library path set:

```sh
mkdir -p build/run
ninja -C "$build" tests/perf/sdk_comparison core/bessd
GOWORK=off go -C sdk/go test -c -o "$PWD/build/run/sdk-comparison-go" ./bess
"$python" tests/perf/sdk_comparison.py \
  --daemon "$build/core/bessd" --cpp "$build/tests/perf/sdk_comparison" \
  --go build/run/sdk-comparison-go --client-cpu 16 --daemon-cpu 17 \
  --rounds 4 --count 512 --build-count 32768 >build/run/sdk-comparison.json
```

Select CPUs on separate physical cores. Use an isolated host for a
performance claim; pinned CPUs on a shared desktop are a smoke comparison,
not a capacity or regression baseline.

### Shared-host reference

Four rounds on an Intel Core i9-13900H, balanced power profile, CPUs 16
and 17, one-minute load average 1.86. C++ and bessd: GCC 16.2.1 release,
`-march=x86-64-v3`; Go 1.27.2; Python 3.11.16, `grpcio` 1.83.1.
Build rows used 32,768 iterations; each live row used 512 transactions per
round. Values are medians of the per-round statistics.

| SDK | Build + pack, µs/tx | Unary tx/s | Unary p50 / p99, µs | Single-frame stream tx/s | Stream p50 / p99, µs |
|---|---:|---:|---:|---:|---:|
| C++ | 8.33 | 2,897 | 340 / 411 | 4,268 | 230 / 307 |
| Go | 3.55 | 3,585 | 261 / 793 | 5,537 | 172 / 301 |
| Python | 21.35 | 2,027 | 484 / 562 | 2,029 | 483 / 611 |

With eight Go callers on one stream, coalescing reduced actual outgoing
frames from 512 to 128 in every round. Median throughput went from 5,453
to 12,608 tx/s; median p99 went from 3.10 to 1.80 ms. Python's unary and
stream throughput were effectively tied in this sample. These are
shared-host wall-clock observations; no hardware-counter or capacity
claim is made.

## The firewall table

`classifier_firewall_table_bench` (`core/classifier/firewall_table_bench.cc`)
measures the table's packet path (`LookupBatch` over 32 keys) against the scalar
scan of the same rule list, and the masking kernel against the portable loop it
replaced. Build and run it from the release tree, pinned to one benchmark core
(`build/relsem` is a release lane with `-Dcpu=x86-64-v3` and benchmarks on):

```
ninja -C build/relsem core/classifier_firewall_table_bench
taskset -c 2 build/relsem/core/classifier_firewall_table_bench \
    --benchmark_repetitions=3 --benchmark_report_aggregates_only=true
```

Args are `{rules, batch, dist, family}`: `dist` 0/1/2 is "every key hits the
first rule", "hits spread over the rules", "every key misses". Measured on this
host (release, `-march=x86-64-v3`, `balanced` profile, pinned to core 2, medians
of 3, cv <= 0.5%, and a desktop load of ~3 on 20 CPUs: the absolute values moved
about 20% between two such runs, so read the ratios and re-measure before
quoting a number):

| policy, 32 keys per batch | ns per batch | M keys/s |
|---|---|---|
| v4, 10 rules, first rule hit | 281 | 114 |
| v4, 1,000 rules, hits spread | 945 | 34 |
| v4, 1,000 rules, all miss | 709 | 45 |
| v4, 10,000 rules, hits spread | 1,349 | 24 |
| v6, 1,000 rules, hits spread | 1,243 | 26 |
| scalar scan, 10 rules, first rule hit | 274 | 117 |
| scalar scan, 1,000 rules, hits spread | 67,659 | 0.47 |

A handful of rules is cheaper to scan than to index - at 10 rules the scan wins
by 1.26x - and the index's advantage grows to 72x at 1,000. Building the table
(what an apply costs) is about 50 µs at 1K rules and about 1 ms at 10K
(`BM_FirewallBuild`; 44-58 µs and 0.82-1.07 ms across runs).

What a controller pays is `modules_firewall_update_bench`
(`core/modules/firewall_update_bench.cc`, D-179): one transaction through the
module's `<name>/rules` resource, `BM_RuleTransaction/<rules>/<ops>`, with the
operations decoded beforehand so only the apply is timed. It reports µs per
transaction and `busy`, the retries the engine asked for. The cost should
follow `rules` (one build per transaction) and barely move with `ops`; the
D-179 table is the reference.

`classifier_range_vs_firewall_bench`
(`core/classifier/range_vs_firewall_bench.cc`, D-186) puts one IPv4 5-tuple
policy into WildcardMatch's table with per-field ranges
(`ConcurrentMaskedTable`) and into `FirewallTable` (and `FirewallScan` up to
100 rules), and checks before timing that every key gets the same winner from
each. `BM_Lookup/<impl>/<rules>/<shape>/<dist>` cycles a 4,096-key stream
(`dist` 0 spread hits, 1 misses) or repeats one 32-key batch (`dist` 2, the
harness above: a best case, because the branch predictor learns the batch);
`BM_TableUpdate` and `BM_ModuleUpdate` time one rule added and removed, in the
table and through each module's `<name>/rules` resource. Run it as above:

```
ninja -C build/relsem core/classifier_range_vs_firewall_bench
taskset -c 2 build/relsem/core/classifier_range_vs_firewall_bench \
    --benchmark_repetitions=3 --benchmark_report_aggregates_only=true
```

D-186 has the numbers and the tuple and group counts.

## Flow-state tables

`flow_bench` (`core/flow/flow_bench.cc`, D-052) covers `WorkerFlowTable` and
`SharedFlowTable` against the backends they were chosen over. Build and run it
from the release tree, pinned to one P-core for the single-thread benchmarks:

```
ninja -C build/perf-release core/flow_bench
taskset -c 2 build/perf-release/core/flow_bench --benchmark_repetitions=3 \
    --benchmark_report_aggregates_only=true \
    --benchmark_filter='BM_Worker|BM_Baseline'
```

`BM_SharedLookup` is the one-thread row of `SharedFlowTable` (scalar and batched
`Peek`, hit and miss, 64K and 1M flows): its `real_time` is one lookup (or one
batch), so `tools/ab_bench.py` can pair it A/B when the shared read path changes.
The multi-thread rows below report `Mlookups_s` as a counter and a nominal
`real_time` (a 5 ms sleep per iteration), so `ab_bench.py` cannot compare them;
pair those by hand (alternate the two binaries ABBA, compare the counter).

The multi-thread benchmarks (`BM_SharedReaders`, `BM_SharedReaderWriter`) pin
their own threads to the CPUs the process may use, except the CPU the
benchmark thread sleeps on. Give the process one CPU more than the threads it
should start, and set `FLOW_BENCH_MAIN_CPU` to that spare CPU:

```
FLOW_BENCH_MAIN_CPU=0 taskset -c 0,2,4,6,8,10 flow_bench \
    --benchmark_filter='BM_SharedReaders/[0-9]+/(1|2|4)/[01]/'
```

`FLOW_BENCH_LARGE=1` also registers the 10M-flow cases: the worker table with the
smallest key and State (about 0.5 GB) and `BM_SharedLookup` at 10M (about 1.8 GB
of EAL heap). It also brings the EAL up on the 4 KB-page no-hugepage heap (3,000
MB: `BESSD_MEM_BACKING=normal`, `BESSD_MEM_LIMIT_MB=3000`,
`BESSD_MEM_RESERVE_MB=0`, each unless already set) instead of hugepages, for
every EAL-backed row in
that process (`BM_Shared*`, `BM_BaselineRteHash`, `BM_BaselineConcurrentExact`), so
compare a LARGE run only with another LARGE run. Lookup benchmarks report
`ns_per_lookup`, `tsc_per_lookup` (TSC ticks, not core cycles) and `bytes_per_flow`.

## Expiry

`expiry_bench` (`core/dataplane/expiry_bench.cc`, D-053) runs the same
schedule / refresh / cancel / poll operations through the mechanisms the roadmap
says to evaluate (the wheel, an eager-refresh wheel, a hashed single-level wheel, a
heap with lazy deletion, a periodic scan, DPDK `rte_timer`); `flow_expiry_bench`
(`core/flow/flow_expiry_bench.cc`) measures what each way of refreshing a flow
costs a packet loop over a `WorkerFlowTable`, and the cost of a scan of the table.
Run them from the release tree on one P-core, one candidate at a time (the EAL
comes up in the first benchmark, so `LD_LIBRARY_PATH` must name DPDK's libraries):

```
ninja -C build/perf-release core/expiry_bench core/flow_expiry_bench
taskset -c 2 build/perf-release/core/expiry_bench --benchmark_repetitions=3 \
    --benchmark_report_aggregates_only=true --benchmark_filter='^BM_[A-Za-z]+/wheel/'
taskset -c 2 build/perf-release/core/flow_expiry_bench --benchmark_repetitions=3 \
    --benchmark_report_aggregates_only=true
```

`EXPIRY_BENCH_LARGE=1` also registers 10M timers for the wheel and the scan.
Timing is in ticks of one nanosecond; the drain benchmarks report
`ns_per_expiry`, `worst_poll_ns` and `p999_poll_ns` (single poll, TSC-timed),
and every benchmark reports `bytes_per_timer`. `rte_timer` reads the real TSC and
has no budget, so its expiring distributions are compressed to a few microseconds
(the comment in the source says how). The hashed wheel is a baseline only (see
its comment) and is not run at 1M timers over an hour: that is 440M visits.

## Handoff

`handoff_bench` (`core/dataplane/handoff_bench.cc`, D-054) runs the same
handoff through the candidates the roadmap says to compare: the Queue module's
exact ring calls (a ring of bare pointers, single-producer enqueue, single-consumer
dequeue), `rte_ring_elem` rings with 8 to 64 byte elements, the flag-dispatching
generic calls, multi-producer variants, a cached-index single-producer ring
(a yardstick only; no such queue ships), and the real `HandoffChannel`. It needs
two CPUs and pins its own two threads to the first two CPUs the process may use,
so run it under `taskset` with two **physical** cores (on this machine CPUs 2 and
4: siblings share a core), one candidate family at a time:

```
ninja -C build/perf-release core/handoff_bench
export LD_LIBRARY_PATH=$PWD/deps/dpdk-26.11/install/lib/x86_64-linux-gnu:$PWD/deps/dpdk-26.11/install/lib
taskset -c 2,4 build/perf-release/core/handoff_bench --benchmark_repetitions=3 \
    --benchmark_report_aggregates_only=true --benchmark_min_time=0.3s \
    --benchmark_filter='BM_RoundTrip_(ptr_ring|elem|cached)'
```

Families: `BM_RoundTrip_*` (one burst in flight: a handoff and its resume, per burst
and per packet), `BM_OneWay_*` (producer and consumer; the second argument is the
consumer's per-burst delay in `pause` loops: 0 is balanced, 400 is a producer
that outruns its consumer and reports the refused fraction and the cost of a
producer-loop iteration when the queue is full), `BM_RefuseFull_*` (the cost of a
refused call, one thread) and `BM_PacketRoundTrip_*` (both sides touch the
packet, as a real slow path does, so that where the context lives is priced
honestly). Every run first moves a verified stream; a spin that makes no progress
for 20 s aborts. Counters: `ns_per_burst`, `ns_per_item`, `bytes_per_item` (ring
element), `ring_bytes`. For a paired A/B between two rows of one binary use
`tools/ab_bench.py` with `--filter-b` and `--rename-b`.

## Classified live perf tests (`tests/perf/live_perf`)

A sample pipeline says that something got slower, not what. `live_perf` (C++, a client of the C++ SDK over
control_v2; built with the tests as `build/<dir>/tests/perf/live_perf`) runs small pipelines on one pinned worker,
each isolating one cost, and reports ns per packet: the measured modules' output-gate packet counters (the Track
hook every connection has by default, read from `ListMetrics`) over a window the client times. Pipelines and table
entries go in as one `PipelineBuilder` transaction, the same path a controller uses.

- **F, framework (cross-cutting):** `F.floor` (Source -> Sink), `F.hop/N` (N Bypass hops; the slope is the cost
  of one module hop, including the Track hook every output gate has by default), `F.hopnt/16` (the same with
  those hooks removed: the hop alone), `F.fanout/4`, `F.split/2`, `F.fanin/4`, `F.tc/N` (scheduler with N
  leaves), `F.size/1500`, `F.queue` (cross-worker Queue), `F.flowgen` (FlowGen -> Sink: a source module, so
  `F.floor` is its control, not `M.base`).
- **M, modules (localised):** each module after the same Source -> Rewrite -> RandomUpdate (1,024 flows) front
  end, reported as ns per packet above `M.base` (the front end with a Bypass); `M.base`'s own row is the
  absolute baseline the others are measured from, so an arm and its control subtract to the module's cost.
- **M.gtpu_\* and M.urr_count\*, out-of-tree modules** (here the UPF plugin, krsna1729/upf `datapath/`):
  `--plugin DIR` appends `--modules=DIR` to the daemon command and enables them; without the flag they are
  skipped, so a lane without the plugin stays green. Each arm brings **its own control** (`M.gtpu_decap.base`,
  `M.gtpu_encap.base`, `M.urr_count.base`, `M.gtpu_decap.qfi.base`), with a Bypass in the module's slot so the
  delta is the module alone; read an arm and its control as a pair. The `M.gtpu_decap.qfi` pair carries the
  container frame and a reader of both `upf_teid` and `qfi`, so it is the one whose chain walk runs:
  (qfi - qfi.base) minus (decap - decap.base) is what the container adds to the decap. The GTP-U pair's control
  is the shipping graph's own front and
  tail -- the TEID classifier and its rule, the ActionId write, the tunnel record, the reader that keeps the
  decap's attribute real -- and its frames are the UPF smoke test's (`deploy/smoke-gtpu.yaml`), byte for byte:
  the numbers describe the graph that ships. The `M.urr_count` pair's is the same chain with the module
  swapped for the Bypass: SetMetadata writes the PDR rule's ActionId (D-141), a reader keeps the attribute
  real, and the frame is the chain the compiler writes a charged session into. Measuring a module that needs a
  tunnel frame against `M.base` would report the frame size, not the module.

- **C, route churn:** the packet rate of a Router in destination mode while a client commits route changes, against
  the same table with a silent control plane. A row is `C.<v4|v6>.<1k|10k|64k>.<change>.<rate>`; `silent` is each
  table's baseline and is added to any selection. The source and sink are in memory, so a row is an upper bound for
  the datapath, not the rate of a NIC.
  - Changes: `idle` withdraws and re-adds prefixes no packet uses; `withdraw` does so to prefixes packets use, which
    a default route then covers; `move` points prefixes packets use at another next hop; `mac` rewrites the MACs of
    next hops in use; `bulk` is `move` with 256 routes in each transaction.
  - Rate: changes per second, open loop from one client. A transaction carries one change up to 1,000 a second and
    a thousandth of the rate above that; `max` sends single changes (`bulk`: 256) back to back. The report gives the
    rate reached and the commit latency beside Mpps and ns per packet.
  - Check: after the window the workers pause, and every packet the source sent must have left the router by a gate
    the changes allow: only the original one for `idle` and `mac`, also the default's for `withdraw`, also the new
    hop's for `move` and `bulk`, and these three must have used it. Then, with the last change undone, every packet
    of a further 50 ms must leave by the original gate. A row that fails either, and one with a refused commit, is an
    error, and `live_perf` exits 1. The check reads gates only: it does not see whether a `mac` or `idle` change took
    effect, nor which route a packet took while changes ran.
  - Traffic uses the first half of the prefixes. An IPv6 table is /48s and an IPv4 table /24s.
  - With two builds, the comparison table has the C rows too, with the change and the pairs.
- **L, router latency under churn:** the C rows of the 10k tables with the Router between a Timestamp and a Measure.
  It reports the p50, p99 and p99.9 of the time from the stamp to the measurement, which is one batch's time in the
  router. The two modules cost time, so an L row is not a throughput.

C and L run only when `--tests` names them; the default is `F,M`.

The thread that commits a C or L row's changes runs off the worker's CPU, and off `--control-cpu` and the other
`--cpu` CPUs while an allowed CPU is left. Give the isolated set a fourth CPU:

    omarchy-benchmark --isolate --diagnose --cpu 2,4,6,10 -- taskset -c 2,4,6,10 build/perf-release/tests/perf/live_perf \
        --cpu 4,6 --control-cpu 2 --counters --rounds 3 --tests F.floor,M.base,C,L

That run (i9-13900H, release `x86-64-v3`, GCC 16.2.1, DPDK 26.11, turbo off, balanced profile; medians of three
one-second windows) lost and misrouted nothing in 192 rows. The silent tables forward 24.1-24.7 Mpps of IPv4 and
20.1-20.8 Mpps of IPv6 on one core. Read an `idle` or `mac` row for what the control plane itself costs the worker:
their instructions per packet stay within 2 of the silent row's at every rate and size. `withdraw`, `move` and
`bulk` also split bursts over two output gates while part of the table is changed, and that is a cost of the
traffic: `bulk` adds 28-29 instructions per packet at 1k routes and 6-7 at 64k, where fewer of the packets
meet a moved route. One client's single-change commits reach 4,800-6,400 a second, and 256-route transactions
74,000-151,000 changes a second. In the L rows p50 moves by at most 60 ns and p99.9 by at most 230 ns.

If `F.floor` or the `F.hop` slope moves, every pipeline moves: look at the scheduler, Source/Sink, the packet
pool and batch dispatch. If one `M` delta moves alone, the cost is in that module. `live_perf --list` prints the
tests.

    omarchy-benchmark --isolate --diagnose --cpu 2,4,6 -- taskset -c 2,4,6 build/release/tests/perf/live_perf \
        --cpu 4,6 --control-cpu 2 --counters \
        --build current --build other=/tree/build/release/core/bessd --rounds 8 --save run.json
    build/release/tests/perf/live_perf --build current --tests F --baseline run.json --threshold 5   # exits 1 on a regression

`current` is the bessd next to the tool (`../../core/bessd`), and `live_perf`'s default builddir is
`build/perf-release`: measure there. `build/fast` is configured with meson buildtype `plain` plus fast.ini's
`-O1 -g0`, so a number from it is not comparable to the release baselines -- reading the two against each other
is how a 2x "regression" was once written up that was nothing but the build (F.floor read 3.7-4.0 on
`build/fast` against 1.91 on `build/perf-release`). A build may also name a tree, its build directory and
bessd flags, comma-separated: `current:<tree>:<builddir>:<flags>`, or a binary and flags: `name=<bessd>[,flag...]`.
The binary may be a copy under any name (`bessd.parent`): a round stops its daemon by the pid it wrote (`-i`).
The same binary under different flags is then two builds, paired like any others (D-126 compared
`current:<tree>:build/fast` with `current:<tree>:build/fast:--simd_width=256`). master is an archival snapshot of
upstream and is not a build `live_perf` drives; the master comparisons in D-092 to D-127 were made with the Python
tool it replaced (D-138).

Give every thread that is not a worker its own isolated CPU, the lowest of the set, and put the workers above it.
The isolated partition holds only what the wrapper starts, but inside it the kernel balances threads freely.
bessd keeps its control threads (main, gRPC, DPDK service threads) off worker CPUs (D-027), within its starting
CPU set. master pins them all to its EAL main lcore, which is the lowest CPU it may use. `--control-cpu` moves any
daemon thread still allowed on several CPUs onto that CPU once the daemon is up. With the workers on 2 and 4 (the
old recipe), master ran its gRPC threads on worker 0's CPU. `--diagnose` reports IRQ and softirq activity on the
set and allows the perf counters (`--counters`) for the run. The wrapper takes the SMT siblings (here 3, 5 and 7)
offline and restores everything on exit.

CI runs it report-only: the gcc lane, on pushes and the nightly run, runs one round of every F and M test, and of the
C rows on the 1k tables, on its own build (`ci_profile.py live-perf`) and uploads `live-perf.json` as the artifact
`live-perf-<sha>`. A shared runner is not an isolated machine, and the lane is not a release build, so compare runs
with each other, never with a local baseline; decisions still come from isolated paired runs.

`live_perf` reports the same verdict itself before it measures: the daemon's placement line and a warning for any worker it reports
on a shared physical core, on a control CPU, or off its memory node — once per distinct placement, since a round reuses the same
cores for every test — and `--allow-dirty-placement` silences it. A warned run still measures; the numbers carry the caveat.
`live_perf` and `update_scale_bench` keep their CPUs explicit — they pin their own threads and read perf counters — so their
`--cpu`/`--cpus` stay one CPU per physical core; only `live_transaction_bench` places workers automatically (see above).
`update_scale_bench` has no daemon to ask, so it reads the same resolver's topology (`bess::runtime::ReadTopology`,
`core/runtime/numa_placement.h`) and warns on shared physical cores among its own pinned CPUs: it has no worker
placement and no memory node to check.
`live_transaction_bench` additionally takes `--clients N` (N committers, one connection and one pacing thread
each; the report pools their latency, sums their rate and adds a `clients:` line, and each rate point prints the
client CPU it cost), `--daemon-pid` (the daemon's per-thread CPU per transaction, with the busy-polling workers
subtracted) and `--attach`/`--block-offset`/`--blocks-total` (several bench processes against one daemon, each
owning a slice of the rule space; the builder runs with `--keep`).

A bench run with `LD_LIBRARY_PATH` naming a stage (`build/stage-<lane>/usr/local/lib`) loads the **staged** `libbess-sdk.so`, not
the one in the build directory: after any change to the SDK's headers, re-install (`meson install -C build/<lane> --no-rebuild
--destdir build/stage-<lane>`) or the bench runs an old SDK against new headers, which is a crash, not a mismatch it can report.

Builds must be release builds with `NDEBUG` (`b_ndebug=if-release`): a tree configured with `b_ndebug=false`
pays `_GLIBCXX_ASSERTIONS` everywhere (MODERNIZATION.md entry 148).

## Noticing a counter threshold: the three paths

`stats_counter_paths_bench` (`core/stats/counter_paths_bench.cc`) measures what
each way of noticing that a per-key counter passed a limit costs: the packet
path's own counter write (`KeyedCounters::Plane::Add`, D-154), the one compare
the event path adds after it (`CrossingNotifier::Crossed`, D-152), the
crossing's `WorkerEvent` (`CrossingNotifier::Note` -> `EventHub::Post`, D-152),
arming K keys and sweeping them (`ThresholdTable::Sweep`, D-151), and a
controller reading every key (`Total`, the polling path). Build and run it from
a release tree, pinned to one benchmark core:

```
ninja -C build/fast core/stats_counter_paths_bench   # -Dbuild_benchmarks=true
taskset -c 2 build/fast/core/stats_counter_paths_bench \
    --benchmark_repetitions=3 --benchmark_report_aggregates_only=true
```

Measured on this host (debugoptimized `-O2`, `-march=x86-64-v3`, pinned to core
2, medians of 3, cv <= 1.2%; this host has no isolated CPUs, so read the ratios
and re-measure before quoting a number):

| row | K = 1024 | K = 16384 | per unit |
|---|---|---|---|
| packet path: counter bump (`Plane::Add`) | 0.425 ns | 0.425 ns | per packet |
| packet path: bump + the crossing compare (`Crossed`) | 0.586 ns | 0.597 ns | per packet |
| packet path: the crossing (`Note` -> `EventHub::Post`) | 322 ns | -- | per crossing |
| control side: arm K keys | 23.4 us | 336.6 us | 22.8 / 20.5 ns per key |
| control side: poll every key (`Total`) | 684 ns | 10.88 us | 0.67 / 0.66 ns per key |
| control side: sweep every armed key, nothing crossing | 1.39 us | 22.44 us | 1.35 / 1.37 ns per key |
| control side: sweep every armed key, one entry firing | 1.73 us | 23.17 us | one K-entry walk, +0.35 us at K = 1024 for the fire and the erase |

The shape of the answer: the event path's per-packet tax in the steady state is
the compare, not nothing -- 0.59 ns against 0.425 ns for the bare bump, about
0.16 ns a packet, and `CrossingNotifier::Crossed` is `constexpr`. Its cost when
a key crosses is 322 ns, about 760 counter bumps, so the per-packet tax is that
322 ns divided by the packets a key takes to cross. The two control-side paths
read every key for about the price of a load: 0.67 ns per key to poll, 1.37 ns
per key to sweep (the sweep also compares against the limit and removes what
fired -- a firing entry adds 0.35 us to the 1024-key walk, not less: the library
walks every armed entry, and only `stop()` ends the walk early). 16,384 keys
cost 10.9 us to poll and 22.4 us to sweep, once per interval, against a
per-packet tax only the event path pays. Arming is a one-time 20-23 ns per key.

## Compiler tuning matrix (D-127)

`-march=x86-64-v3` release trees of one source (`-Dbuildtype=release`, `b_staticpic=false`, DPDK 25.11.3 shared,
linked with mold), one per `-Dtune`, measured in one live_perf run each: 8 palindromic rounds, workers on P-cores
4 and 6, control on 2, under `omarchy-benchmark --isolate --diagnose` (i9-13900H; GCC's `-march=native` tunes for
`alderlake`, the native column). Cells: median worker cycles per packet [min–max over the rounds] / median
instructions per packet, then the paired median cycles ratio against the first column and the rounds in which the
tune was faster. Absolute cycles of the whole pipeline (M rows include M.base). Raw data:
`docs/baselines/d127-tune-{gcc,gcc-floor,clang}.json`.

GCC 16.2.1 (the release compiler's family; first column = the default):

| test | generic | graniterapids | znver5 | alderlake (native) |
|---|---:|---:|---:|---:|
| F.floor | 7.3 [7.3–14.0] / 34.8 | 7.3 [7.3–14.8] / 34.8 (+0.2%, 3/8) | 13.4 [7.2–14.8] / 34.7 (+42.7%, 3/8) | 7.3 [7.3–7.3] / 35.0 (-0.3%, 5/8) |
| F.hop/16 | 34.9 [33.7–39.7] / 108.8 | 34.7 [34.0–45.0] / 111.4 (+0.5%, 4/8) | 36.6 [33.0–40.7] / 109.3 (+0.2%, 4/8) | 34.3 [33.2–35.1] / 109.0 (-1.5%, 5/8) |
| M.base | 25.8 [25.3–32.6] / 119.6 | 26.4 [25.3–34.9] / 119.7 (+2.3%, 3/8) | 28.4 [25.0–34.1] / 117.7 (+1.5%, 4/8) | 25.1 [24.8–39.6] / 117.9 (-2.5%, 5/8) |
| M.exactmatch | 57.6 [56.9–63.3] / 286.5 | 58.4 [57.6–65.9] / 287.4 (+2.4%, 0/8) | 59.4 [58.8–70.7] / 284.7 (+4.0%, 0/8) | 58.0 [57.7–67.5] / 283.8 (+1.5%, 1/8) |
| M.wildcardmatch | 73.9 [72.7–75.0] / 360.1 | 71.7 [70.1–78.4] / 357.9 (-2.8%, 6/8) | 72.5 [71.4–79.6] / 357.9 (-1.1%, 4/8) | 74.7 [73.9–82.4] / 355.3 (+1.9%, 2/8) |
| M.iplookup | 32.4 [31.1–37.4] / 154.1 | 31.3 [30.9–40.1] / 154.1 (-1.2%, 5/8) | 30.9 [30.6–37.4] / 152.0 (-3.4%, 6/8) | 31.0 [30.4–34.7] / 152.2 (-4.3%, 5/8) |
| M.metadata | 39.4 [37.9–51.8] / 178.1 | 39.6 [38.1–65.1] / 169.8 (+2.2%, 3/8) | 38.0 [37.2–46.3] / 176.1 (-3.4%, 6/8) | 38.3 [37.6–42.4] / 176.4 (-2.8%, 6/8) |

F.floor is bimodal in every tree: a fresh bessd runs it at about 7.3 or about 13–15 cycles per packet, with the
same instruction count. The znver5 median above is that (5 of its 8 daemons); a 16-round rerun of F.floor,
M.base and M.exactmatch put every tune at about 7.3 (2–4 slow daemons each), M.base at -3.3% (znver5) and -3.0%
(alderlake), and M.exactmatch again slower than generic in every tune (+1.6% to +3.8%; 3–4 of 16 rounds faster).

Clang 22.1.8 (first column = the default, `-mtune` unset, which is Haswell's model):

| test | default (haswell) | generic | graniterapids | znver5 | alderlake |
|---|---:|---:|---:|---:|---:|
| F.floor | 11.6 [11.5–12.0] / 36.9 | 11.3 [11.1–11.5] / 37.6 (-3.6%, 7/8) | 11.8 [11.6–12.0] / 36.7 (+1.3%, 2/8) | 10.5 [10.2–10.7] / 36.4 (-10.4%, 8/8) | 11.8 [11.5–12.0] / 36.7 (+0.9%, 3/8) |
| F.hop/16 | 41.6 [40.0–46.9] / 104.4 | 41.5 [40.6–43.2] / 105.1 (-0.6%, 5/8) | 40.9 [40.6–42.3] / 105.8 (-0.6%, 4/8) | 39.6 [38.4–42.9] / 104.0 (-5.2%, 7/8) | 42.4 [41.2–43.9] / 105.8 (+1.1%, 4/8) |
| M.base | 38.4 [37.0–42.1] / 123.0 | 37.4 [36.5–40.9] / 124.8 (-2.8%, 5/8) | 36.9 [36.0–38.4] / 122.8 (-4.5%, 8/8) | 35.4 [35.1–37.9] / 121.8 (-6.2%, 7/8) | 37.5 [36.2–41.3] / 122.9 (-2.8%, 5/8) |
| M.exactmatch | 69.5 [68.2–74.0] / 285.3 | 68.3 [68.0–70.5] / 286.8 (-1.3%, 7/8) | 71.0 [70.3–73.7] / 284.3 (+2.8%, 3/8) | 66.9 [65.7–69.2] / 283.8 (-3.9%, 7/8) | 69.5 [68.4–73.6] / 284.4 (+0.7%, 3/8) |
| M.wildcardmatch | 96.2 [94.6–98.3] / 389.9 | 91.5 [90.3–93.9] / 389.2 (-4.4%, 8/8) | 92.7 [91.6–95.3] / 384.8 (-3.3%, 8/8) | 90.4 [89.4–93.2] / 383.0 (-6.4%, 8/8) | 92.5 [91.9–96.0] / 385.0 (-3.3%, 7/8) |
| M.iplookup | 42.7 [42.3–44.5] / 153.5 | 43.3 [42.6–48.0] / 156.7 (+1.0%, 3/8) | 46.2 [45.0–51.6] / 142.5 (+8.3%, 0/8) | 41.6 [40.8–44.5] / 151.2 (-2.1%, 6/8) | 47.1 [46.5–48.7] / 142.5 (+10.2%, 0/8) |
| M.metadata | 53.9 [53.2–57.8] / 188.6 | 56.0 [55.3–62.4] / 193.5 (+3.5%, 0/8) | 56.7 [56.0–67.2] / 187.1 (+5.3%, 1/8) | 54.1 [52.9–57.4] / 186.2 (+0.1%, 3/8) | 55.0 [53.3–56.2] / 187.2 (+1.6%, 3/8) |

bessd text segment in bytes (`size`; the GCC files are 10.0–10.5 MB, the Clang ones 8.5 MB):

| tune | GCC 16 | Clang 22 |
|---|---:|---:|
| default | 8,193,549 (generic) | 6,349,058 (haswell) |
| generic | 8,193,549 | 6,322,994 |
| graniterapids | 7,701,160 | 6,364,746 |
| znver5 | 7,736,334 | 6,388,859 |
| alderlake | 7,710,370 | 6,370,062 |

GCC's generic text is 6% larger than its three CPU tunes. Per object against alderlake, 442 KB of the growth is
control-plane, startup, protobuf and SDK code (`control_transaction`, `control_pipeline_spec`,
`stats_metric_registry`, `runtime_startup`, ...) and 41 KB is modules (`exact_match` +9 KB, `ip_lookup` +5 KB,
`wildcard_match` +3 KB); Source, Sink, Bypass and Rewrite are within 50 bytes.

## ACL checked-key path

ACL keeps the common checked IPv4 key path inline; the general parse stays out of line and returns a
16-byte result by value. The rule list is a contiguous array of masked address-pair and port-pair
comparisons, in first-match order. Init and rule replacement cache the first all-wildcard rule's verdict
as the fallback and omit the unreachable rules after it. A non-IPv4 frame uses that fallback without
scanning named-field rules; a malformed frame is still dropped before any rule.

Release measurement on the i9-13900H, GCC 16.2.1, `-O3 -march=x86-64-v3`, NDEBUG, shared DPDK 25.11.3,
ld.bfd 2.47, balanced profile, turbo off: 8 paired palindromic `live_perf --counters` rounds, workers on
4/6, control on 2, under `omarchy-benchmark --isolate --diagnose`, 1 s samples and 0.3 s warmup. The
table is the median of each round's excess over its own M.base (not the difference of two medians).

| row | instructions/packet above M.base | cycles/packet above M.base | ns/packet above M.base |
|---|---:|---:|---:|
| M.acl | 106.15 | 51.38 | 19.84 |

IRQ/softirq contamination was observed. The unchanged controls retain their instruction counts but can
move in cycles and ns with code placement; do not attribute every time change to the key path. The A/B
table and before/after codegen are in the change's commit message. No architecture-specific kernel is used.

## Packet-safety clawback: final checked paths

Final product code: `95797b46`. The same run measured the pre-safety baseline
`39bffa06`, the PR base `c04e6b08`, and the final code: 35 rows, eight
palindromic rounds, one fresh daemon per build and round. Raw data:
`.scratch/p7-kernel-runs/final.json`; retained binaries:
`.scratch/p7-bin/<commit>/`. Old-to-new comparisons are in the evidence commit.

i9-13900H P-cores; GCC 16.2.1, release `-O3 -march=x86-64-v3`, NDEBUG,
ld.bfd 2.47, shared DPDK 25.11.3. Balanced profile, powersave governor,
EPP balance_performance, turbo off. Workers on 4/6, control on 2, isolated
with SMT siblings 3/5/7 offline during the run. Samples were 1 s after
0.3 s warmup, with worker instruction and cycle counters.

These are **final values**, not the difference of column medians. For every
M row except M.base, subtract that build's M.base in the same round, then
take the median. M.base and F rows are absolute. Other tables in this
document describe separate runs; do not combine their columns.

| row | instructions/packet | cycles/packet | ns/packet |
|---|---:|---:|---:|
| F.floor | 34.61 | 7.32 | 2.82 |
| F.flowgen | 554.93 | 284.49 | 109.51 |
| M.base | 129.67 | 26.75 | 10.32 |
| M.exactmatch | 161.77 | 31.46 | 12.15 |
| M.exactmatch/miss | 97.87 | 18.67 | 7.20 |
| M.split/2 | 47.61 | 8.71 | 3.36 |
| M.wildcardmatch | 228.67 | 46.30 | 17.83 |
| M.wildcardmatch/13b | 334.39 | 70.06 | 27.02 |
| M.session | 592.55 | 210.66 | 81.32 |
| M.router | 351.63 | 69.87 | 26.98 |
| M.l2forward | 85.79 | 15.45 | 5.94 |
| M.acl | 106.01 | 50.97 | 19.69 |
| M.split_offset | 63.40 | 12.77 | 4.95 |
| M.measure | 13.33 | 2.87 | 1.10 |
| M.firewall | 310.74 | 92.78 | 35.82 |
| M.firewall/miss | 227.24 | 42.32 | 16.32 |
| M.hashlb | 126.56 | 36.01 | 13.92 |
| M.update | 62.26 | 12.53 | 4.83 |
| M.macswap | 21.36 | 3.91 | 1.53 |
| M.ipswap | 66.48 | 13.53 | 5.21 |
| M.update_ttl | 80.67 | 16.26 | 6.27 |
| M.static_nat | 171.20 | 28.79 | 11.11 |
| M.ip_checksum | 128.14 | 22.32 | 8.62 |
| M.ip_checksum/verify | 116.23 | 24.34 | 9.38 |
| M.l4_checksum | 198.39 | 32.41 | 12.51 |
| M.l4_checksum/verify | 116.43 | 20.82 | 8.03 |
| M.nat | 297.75 | 57.17 | 22.03 |
| M.vlan | 71.68 | 12.89 | 4.97 |
| M.genericencap | 49.26 | 9.97 | 3.84 |
| M.ether_encap | 45.71 | 8.73 | 3.37 |
| M.vxlan_encap | 207.81 | 36.35 | 14.02 |
| M.ip_encap | 62.63 | 32.52 | 12.56 |
| M.generic_decap | 26.55 | 3.72 | 1.44 |
| M.metadata | 78.28 | 15.14 | 5.84 |
| M.bpf | 84.54 | 19.23 | 7.43 |

IRQ/softirq contamination was observed, including Wi-Fi/storage interrupts
on worker 4. F.floor remains bimodal across fresh daemons. Untouched rows
can move in cycles and ns without a corresponding instruction change:
ACL did so between this PR's base and final code. Instruction reductions
and the isolated kernel probe support the retained kernels; this is not
a broad timing-win claim.

### Parser

Eight paired `ab_bench.py --filter BM_Parse --rounds 8 --min-time 0.2s`
rounds, CPU 4 isolated, with the same build and power settings. The
busy-machine preflight was explicitly overridden; IRQ/softirq activity
was observed. PMU counts came from a separate eight-round paired run,
explicitly selecting `cpu_core/{instructions,cycles,branches}/u` on this
hybrid CPU. Each sample used exactly 10,000,000 iterations; subtract the
one-repetition process count from six repetitions and divide by 50,000,000.
All counters ran at 100%; this removes process-startup work instead of
charging it to each parse. Raw counts:
`.scratch/p7-kernel-runs/parser-final-counts.json`.

| case | instructions/parse | cycles/parse | branches/parse | ns/parse |
|---|---:|---:|---:|---:|
| /0 TCP/IPv4 | 52.01 | 9.02 | 13.00 | 3.477 |
| /1 two-tag UDP | 91.01 | 15.55 | 20.00 | 5.988 |
| /2 IPv6 + two extension headers | 128.01 | 20.33 | 34.00 | 7.852 |
| /3 truncated | 24.01 | 4.02 | 7.00 | 1.545 |

### Residuals and rejected candidates

Safety checks remain. Several writer rows still cost more than the
pre-safety code; this report does not claim full recovery.

- **M.base:** Rewrite keeps its template/tail bounds; RandomUpdate keeps
  writable-head ownership and length checks. The first update is fused
  into the checked pass, but the checks are not removed. Every absolute
  M pipeline pays this base; the table removes it from module rows.
- **HashLB, IPSwap, UpdateTTL and StaticNAT:** the emitted fast paths
  retain EtherType/IHL, IP total-length, fragment and TCP/UDP length checks.
  Writers also retain direct-buffer/refcount/COW checks. The IPv6 walk is
  only in ParseIp's version-6 branch, never on the IPv4 path.
- **ACL:** the key is inline and rules use compiled masks, but checked
  IPv4/L4 extraction and malformed-frame rejection still precede the
  first-match rule loop. This is not the old unchecked packet-field loop.
- **Checksums:** IPChecksum and L4Checksum retain checked parsing,
  datagram coverage and protocol/fragment handling. Non-verify modes
  also prove writability. The existing checksum kernel is unchanged;
  the residual is validation and packet mutation, not a new sum loop.
- **Update, VLAN and MACSwap:** checked length and ownership branches
  remain. VLAN proves all 16 bytes touched by its kernel. MACSwap's
  length branch selects a three-instruction load/shuffle/store or an
  exact-width scalar tail.
- **Encapsulation/decapsulation and metadata:** headroom, ownership and
  removal bounds remain before mutation; KeepIf avoids redundant survivor
  stores but cannot remove failure checks. M.metadata includes Timestamp
  bounds and GenericEncap, so it is not an untouched control.
- **Split offset, L2Forward and Measure:** the short-head guards remain.
  Split still has its pre-existing per-packet EmitPacket call.
- **Parser /2:** the general IPv6 walk retains AH recognition and the
  shared L4 validation; its extra branches explain the remaining cost.
  /3 retains fixed-layout dispatch and length rejection, with timing
  within noise. /1 is within noise: the source tests 802.1Q first, but no
  new compiler-ordering hint or forced branch sequence is needed.
- **Rejected work:** IPSwap rotations did not give a reliable runtime
  improvement. HashLB's existing scalar L3/L4 folds emit two/six
  instructions; the byte-vector candidates emitted three/eight and
  agreed on 100,000 randomized identities on this host. Keep scalar.
  Firewall's native gather is retained only with the portable/scalar
  identities and the dependency-probe evidence in its kernel header.
