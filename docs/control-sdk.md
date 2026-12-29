# Control SDKs (C++ `sdk/cpp`, Go `sdk/go`, Python `sdk/python`, M27)

A thin client over the generic control API (`protobuf/control_v2.proto`). It
adds no semantics of its own: resources are whatever modules registered
(`<module>/<table>`), keys and values their own protobuf messages. What it
adds is the part of the protocol that is easy to get wrong when every
controller writes it again.

Go (`github.com/krsna1729/bess/sdk/go/bess`), C++ (`sdk/cpp`) and Python
(`sdk/python`, D-146) are first-class clients over the same wire. The
[Python SDK](../sdk/python/README.md) ships as a standalone wheel in CI and is
attached to GitHub Releases; PyPI index publishing is pending trusted-publisher
configuration ([ci-parity.md](ci-parity.md)).
Go
(`*ConflictError`, `*RejectedError`, `*BusyError`, `*TransportError`,
`*DaemonRestartedError`, `*StaleResourceError`, `*InvalidRequestError`):

```go
client, err := bess.Dial("localhost:10514")
rules, err := client.Resource(ctx, "em0/rules")
tx := client.Transaction(bess.WithExpectedGeneration(g))
err = tx.Upsert(rules, key, value)     // any proto.Message, types checked
applied, err := tx.Commit(ctx)
```

The Go module carries its generated `control_v2` code (`sdk/go/controlv2`),
made by `tools/gen_go_sdk.sh` in a pinned container; CI regenerates it and
fails on any difference, so it never drifts from the `.proto`. Keys and values
of module resources need no generated Go types: any `proto.Message` works,
including `dynamicpb` messages built from a descriptor set.

C++ (`sdk/cpp`, `#include <bess/sdk/client.h>`, pkg-config `bess-sdk`, C++23),
the same guarantees with `std::expected` results whose `Error::kind` names the
outcome (`kConflict`, `kRejected`, `kBusy`, `kTransport`, `kDaemonRestarted`,
`kStaleResource`, `kInvalidRequest`, `kPipelineConflict`):

```cpp
auto client = bess::sdk::Client::Dial("localhost:10514");
auto rules = client->Resource("em0/rules");
auto tx = client->NewTransaction({.expected_generation = g});
tx.Upsert(*rules, key, value);         // any protobuf Message, types checked
auto applied = tx.Commit();            // Result<Applied>
```

`libbess-sdk` carries the generated `control_v2` code and installs
`control_v2.pb.h` next to its headers; it depends on gRPC++ and protobuf, not
on bessd. Release builds ship it as the `bess-sdk` .deb (a static archive, its
headers and `bess-sdk.pc`), which needs no `bess` package. Keys and values may
be `DynamicMessage`s built from a descriptor set. `WatchEvents` blocks and
calls back per event; stop it with a `std::stop_token`. A `Transaction` refers
to the `Client` that made it, which must outlive it. The Go SDK is the one for
external controllers such as the UPF; the C++ SDK is the one the C++ bessctl
(G1.7) is built on (D-104).

**Counter watches.** A module that watches its own counters keeps the limits as
one of its resources (the sample plugin's usage report keeps `<name>/quotas`),
so arming one is a transaction like any other, and the crossings come back on
the event stream. C++, Go and Python provide `WatchCounters` or
`watch_counters`, which narrow and optionally resume the stream for the
`bess.counter_threshold` events one module reported and parse their fields into
numbers, so a controller need not know the event's shape (`docs/plugin-api.md`
states it). A crossing whose fields do not parse ends the watch with an error
rather than being skipped, because a missed crossing is a missed quota; so does
a gap in the daemon's log or a restart, which the helper raises instead of
passing over, so a controller re-reads its counters and watches again.

## Prepared values and persistent transaction streams

Go `UpsertEncoded`, `SetEncoded` and `EraseEncoded` accept `bess.Encoded`
protobuf wire bytes. Keep them immutable until Commit returns **and between
retries of that transaction**. The stream driver takes its own encoded snapshot
before asynchronous use, so a cancelled caller can reuse its inputs after return.
C++ `UpsertEncoded`, `SetEncoded` and `EraseEncoded` copy bytes into the transaction.
Python supports `upsert_encoded`, `set_encoded` and `erase_encoded` with
`bess.Encoded` immutable bytes. All three use discovered resource types;
malformed input is rejected atomically. Ordinary message operations remain
available.

Go, C++ and Python optionally use the public `Control.TransactionChannel` bidi RPC:

| Client | Factory | Ownership |
|---|---|---|
| Go | `DialTransactionStreams(target, N, ...)` | Owns connection and streams |
| Go | `NewClientWithTransactionStreams(conn, retry, N)` | Borrows connection; Close cancels its streams only |
| C++ | `Client::DialTransactionStreams(target, N, retry)` | Returns `Result<std::unique_ptr<Client>>`; owns connection and streams |
| Python | `bess.Client(address, transaction_streams=N)` | Closes the channel and streams |

N is 1..64 streams. Each stream has one outstanding frame of 1..64 independent
transactions; each transaction is applied atomically on its own and answered
by its own correlated result. The Go client sends every commit already queued
behind a busy stream in its next frame, without waiting to fill it; C++ and
Python send one transaction per frame. The default remains unary, and all
other control/admin/action/snapshot/report APIs remain available
over the ordinary channel. Opt-in requires the daemon's advertised
`TransactionChannel` RPC; there is no silent unary fallback.

Native admission, epochs, replay, atomicity and events are unchanged. The daemon
applies a frame's transactions under one acquisition of its control-plane lock,
released between frames and while a BUSY answer is waited out, so another
control call waits for at most one frame (64 transactions) to finish. A remaining
budget is carried in each frame, shared by its transactions, and starts when the
server reads it; Go uses the latest member deadline. A refused frame (zero
attempt ID, negative budget, 0 or more than 64 transactions) has no results and
applies nothing. Client deadline/cancellation is active during stream creation
too. A frame's stream is cancelled once all its callers stop waiting; that is
not a rollback of the transactions' possible effects. A successful result
must contain a record for the original request ID. Missing/foreign records,
locally oversized acknowledgements and EOF remain UNKNOWN; the SDK uses ordinary
GetTransaction recovery and exact-ID/payload retry rules. Go/C++ distinguish an
untyped transport RESOURCE_EXHAUSTED from an actual typed native refusal.
Go stream admission bounds the physical queue at `N * 64`, all pending
transactions (including reservations before encoding) at `2 * N * 64`, and the
combined wire size of accepted queued/active requests at 64 MiB minus 22 bytes
of frame overhead. A full budget or individually oversized request is refused
before sending as `InvalidRequestError` with `Code == codes.ResourceExhausted`.
An earlier unanswered send still makes the outcome UNKNOWN: a later local or
native refusal, or a newer rejection after resending, cannot erase that
uncertainty. An original rejection recovered before any resend remains definite.

Cancelled, unclaimed queue entries detach their context, identity and payload
immediately; claimed requests retain their reservation until their driver exits.
Each request is encoded once into owned bytes; scatter/gather frame headers
avoid a second whole-frame copy. Successful Go transactions keep their cached
result, not operation payloads. Retry/reconnect backoff honors caller cancellation.

For local diagnostics, build the daemon with `-Dtransaction_trace=true`
(`sys/sdt.h` is required) and the Go application with `-tags transactiontrace`.
Normal builds omit the markers. The `bess_tx` static probes mark the decoded
frame, lock request/acquisition, each transaction's apply entry/return, the
point before final unlock, and response write entry/return. The Go SDK logs
Commit and channel send/decoded-reply boundaries in `runtime/trace`. Both use
the first transaction's 128-bit hex ID and the wire attempt number as the
frame key; apply and Go frame events also identify the slot. Reopened streams
can reuse a key on retries; discard duplicate keys rather than pairing by
time. A BUSY retry can unlock inside the apply interval. These are application
boundaries, not socket timestamps or a public observability API.

Go packing memoization is optional and bounded: at most 4096 names and 1 MiB
of name bytes in the weak packer cache; the URL cache has the same entry bound
and a 1 MiB combined key/value byte bound. Descriptor graphs are not kept alive
by packer memoization. Bypassing a full cache still validates required fields
and packs normally.
Powered ABBA `BenchmarkBuild` checks retained the same bytes/allocations across
1/2/8/11/32-operation shapes; bounded weak memoization cost about 8–9% in the
8/11/32-operation warm protobuf-build shapes. This trades some lookup CPU for
descriptor lifetime safety. It is not an RPC latency or prepared-byte result.

These are count, logical-string and wire-payload bounds, not a heap/RSS/cgroup
guarantee. Caller-owned builders/results, descriptors and gRPC buffers need
separate headroom. C++ pool size and per-message limits bound its outstanding
frames; this Go-client audit does not establish equivalent allocator ownership
bounds for every C++/Python API. See
[benchmarking](benchmarking.md#transaction-stage-floor-ladder) for matched
unary/stream flags and required plain-run controls.

## Resources: maps and singletons (D-129)

A module's state is its init argument and its resources; what it does that
is not state is an action (below). A resource is a map, entries keyed by a
message (ExactMatch's `em/rules`: `ExactMatchRuleKey` -> `ExactMatchRuleValue`),
or a singleton, one value under no key (`em/settings`: `ExactMatchSettings`
with its `default_gate`). Discovery (C++ and Go `Resource`/`Resources`) gives
each its `kind` (`KIND_MAP`, `KIND_SINGLETON`; a daemon before D-129 sends
none: a map) and `requires_paused_workers`.

**A transaction must contain what it references.** A value that names another
resource's key is refused unless that key is written *somewhere* in the same
transaction, or the resource already holds it (`references missing
<resource>/<key>`; a key the transaction erases while something still refers to
it is `... is still referenced`). The order of the operations does not matter -
the engine sorts the commit itself, upserts before erases and resources by rank
- so a client that emits a session's records in one transaction must *include*
every record the others name (a rule, its action, the action's meter, tunnel and
next hop), and may modify an existing action without re-upserting it. Omitting
one is the whole failure mode, and a rejected transaction publishes nothing.

A singleton is set, never upserted or erased: C++ `tx.Set(*settings, value)`,
Go `tx.Set(settings, value)` add an op with a value and no key. `Upsert` or
`Erase` on a singleton, and `Set` on a map, are `InvalidRequest` before
anything is sent.

```cpp
auto settings = client->Resource("em/settings");   // KIND_SINGLETON
bess::pb::ExactMatchSettings value;
value.set_default_gate(3);
auto tx = client->NewTransaction();
tx.Set(*settings, value);
auto applied = tx.Commit();
```

A resource that requires paused workers changes only while no worker runs
its module. A transaction on it while one does is refused before anything is
tried (`FAILED_PRECONDITION`, `RESOURCE_BUSY`): C++ `kBusy`, Go `*BusyError`,
with the daemon's detail, at once and not retried, since no retry helps until
the workers are paused (Admin `PauseWorkers`, then `ResumeWorkers`).

**Whole-scope replacement.** C++ `tx.ReplaceScope(scope, key, value, objects)`
and Go `tx.ReplaceScope(scope, key, value, ScopeObject{...}...)` write a
scope's complete new Version and the entries it names; `EraseScope` is the
deletion form. A replacement is part of the transaction's one apply (D-213):
the plain operations, every replacement's objects and scope switch, and the
erases of the entries an old Version named that nothing names afterwards are
reserved, checked and published together, so the transaction is applied
whole or not at all, and BUSY and CONFLICT still mean nothing was tried. The
upserted objects publish first, the scope switches in one store, and erases
go last; their ids stay retiring for a grace period. An upsert of an object
already referenced is refused (change a shared entry with a plain upsert).

Automatic retirement is **direct only** (D-213). The old Version must
enumerate the objects it owns, or the caller must list explicit erases for
owned indirect dependencies. For example, when a Version lists an action
but not its meter, retiring the action does not automatically retire the
meter, even if its reference count becomes zero. Keep shared or independently
managed dependencies outside that owned list; the engine cannot tell a
shared entry with no current references from an owned entry. The ledger
rejects an explicit erase if any references would remain.

The transaction, including automatic and explicit erases, must fit the
retirement budget (half `--rcu_retire_high_water`, 2,048 objects by default).
An oversized replacement is rejected without switching the scope. BESS
does not split it into smaller publications.

A key appears once in the whole transaction. The scope resource must provide scope-snapshot
consistency whatever the transaction asks; the transaction's consistency
applies to its plain operations. A record lists the plain operations' results,
then each replacement's objects and its scope, in the order the calls were
made: a failure's index is its place in that list. The C++ and Go SDKs also
locate it in the caller's terms (`OpFailure` `replacement`/`object`, Go
`Replacement`/`Object`): the replacement's place among the `ReplaceScope` and
`EraseScope` calls (-1 for a plain operation) and the object's place in it (-1
for its scope, where a refused retirement is reported, naming the key). Both
refuse `ReplaceScope` and `EraseScope` on a singleton before sending.

To get an object's final values, pass an explicit object erase to
`ReplaceScope` or `EraseScope`: set Go `ScopeObject.Erase` or C++
`Transaction::Object::erase` and omit its value. `EraseScope` accepts only
object erases. The erase result's `observed` bytes are in the applied record
at the object's position above; automatic retirements do not return them.

## Desired state

The pipeline (ports, modules, connections, workers, traffic classes, and where
each module's task is scheduled) is desired state: `PipelineBuilder`
assembles a `control_v2.Pipeline`, empty or from a snapshot
(`Client::Pipeline` in C++, `Client.Pipeline` in Go), and the daemon
validates, diffs, plans and applies it. The SDK repeats none of the planner's
logic.

A task placement (`PipelineBuilder::Task(TaskPlacement{module, parent})`, or
`{module, wid}`; Go and C++ `Task`) puts a module's task under a traffic class
or at a worker's root, what `attach_task` did. A task no placement names stays
where it is; a new one goes to any worker. Placements apply together, so tasks
may trade places (D-109).

```cpp
auto snap = client->Pipeline();                // PipelineSnapshot: pipeline, version, workers
auto p = bess::sdk::PipelineBuilder(snap.pipeline)
             .Module("em", "ExactMatch", arg)
             .Chain("rnd", "em")
             .Build();
auto steps = client->PlanPipeline(p);          // what the daemon would do
client->ApplyPipeline(p, snap.version);
```

`PipelineSnapshot.workers` is where the daemon runs the workers it was asked
about (`control_v2.WorkerPlacement`: `wid`, `core`, `shares_core`; D-123):
a worker's `core` is filled for an automatic worker too, so a tool that let
the daemon place its workers can read back which CPUs it got. Empty against a
daemon that predates the field.

Go: `bess.NewPipeline(snap.Pipeline).Module(...).Chain(...).Build()`,
`client.Pipeline`, `ValidatePipeline`, `DiffPipeline`, `PlanPipeline`,
`ApplyPipeline(ctx, p, bess.WithExpectedVersion(snap.Version))`, with
`*PipelineConflictError`.

Validation also answers what each module would promise about its state, by
module name, before anything is created (`ModuleCapabilities`, D-180): who
owns the state its packet path changes (`STATE_NONE`, `_SINGLE_WORKER`,
`_PER_WORKER`, `_SHARED`), whether one flow's packets must reach one worker
(`FLOW_AFFINITY_NONE`, `_PREFERRED`, `_REQUIRED`), how its tables change
(`UPDATES_NONE`, `_LIVE`, `_REBUILD`: the cost follows the table,
`_PAUSED_WORKERS`) and the consistency they provide. A controller's compiler
uses it to refuse a graph before applying it - a module that needs flow
affinity behind a distribution that does not keep flows together, or a
per-change rebuild on a table it updates often. C++ `ValidatePipeline`
returns `PipelineValidation{normalized, capabilities}`, Go
`(normalized, capabilities, err)`, Python `(normalized, capabilities)`.

A version is a generation and the daemon epoch it belongs to
(`PipelineVersion`): generations start again when the daemon restarts, so a
generation alone means nothing across a restart (D-106).

`ApplyPipeline` retries a busy answer within the retry policy and never a
conflict (`PipelineConflict`, a `Conflict`) or a refusal. It carries no request
id, so after no answer the outcome is unknown (`TransportError`): read the
pipeline (`Client::Pipeline`, `Client.Pipeline`) before applying again, or
apply with the expected version so a second application is a conflict. An
answer is told from a loss by the server's `ErrorDetail` (a resource failure
is UNAVAILABLE with a detail: an answer).

### Resource contents (D-129)

A pipeline may list resources' contents (`Pipeline.resources`: each a
`ResourceContents{name, entries}`, an entry a `ResourceEntry{key, value}` of
the resource's types, a singleton's one entry without a key), and the apply
makes them desired state too:

- a listed resource converges to exactly its entries (entries created,
  updated or erased as needed);
- a listed resource with no entries is cleared;
- a resource the pipeline does not list is left as it is.

The resources are converged in one dataplane transaction after the topology
commit (the resources of a module the same apply creates exist only then)
and before what it replaced retires. If that transaction is refused, the
topology is rolled back too: the apply is all or nothing.
`ApplyPipelineResponse.resource_ops` counts the entries created, updated or
erased. A change to resource contents alone leaves the pipeline generation as
it is and moves the resource generation (the dataplane transaction
generation, `ApplyTransaction`'s), reported as `resource_generation`. A diff
lists what each listed resource would change (`PipelineDiff.resources`:
created, updated, removed; `checked` false when the resource does not exist
yet, so its keys are checked only when the apply commits them).

`client.Pipeline` reads only the topology unless asked: C++
`client->Pipeline({.include_resources = true, .resources = {"em/rules"}})`, Go
`client.Pipeline(ctx, bess.WithResources("em/rules"))` (no names: every
resource) lists those resources' contents too, so the snapshot applies back as
a no-op. A response above the 64 MiB message limit is `RESOURCE_EXHAUSTED`:
name fewer resources, or read one large table with `ReadResource` (D-170).
The daemon refuses before reading an entry when the live entry counts alone
cannot fit, and otherwise stops reading at the limit.

`ReadResource` is one resource per server-streamed call, in bounded pages. The
request names the resource (`<module>/<table>`) and `max_entries` (default
4096, capped at 65536); a page is also bounded at 3 MiB of serialized message,
framing included, so an entry larger than that travels alone. Each `ResourcePage`
carries the resource name, the `resource_generation` it was read at and
`daemon_epoch`, and up to that many entries, so no message carries the whole
table. The daemon reads one batch of up to `max_entries` per control-plane
lock hold, from the resource's own cursor, and never holds more than that of
the table. Pages follow Redis SCAN semantics: an entry present for the whole
read is returned at least once; one written or erased meanwhile may be
missed or returned twice, and a table that grows mid-read may return
entries twice (a consumer that needs each once dedupes by key). When the
first and last pages report the same generation, no write happened in
between: the stream is one snapshot, each entry once, and that generation is
the one to send as a later write's expected generation; otherwise re-read
for one. An unknown resource is
`NOT_FOUND`. In Go the generated stub is
`controlv2.NewControlClient(conn).ReadResource(ctx, &controlv2.ReadResourceRequest{...})`,
then `Recv` until `io.EOF`; Python uses the generated `stub.ReadResource`
iterator.

Such a snapshot's version carries the resource generation it was read at
(`PipelineVersion.resource_generation`: C++ `std::optional<uint64_t>`, Go
`ResourceGeneration *uint64`), and so does a diff's or plan's when its
pipeline lists resources. Applying with that version as expected sends
`expected_resource_generation` too: resource contents that moved since are a
conflict (`kPipelineConflict`, `*PipelineConflictError`), nothing changed. A
version without one checks only the pipeline generation.

`ResetResources` empties map resources without reading their keys to the
client: the request names one or more `<module>/<table>` resources, and the
control plane erases each one's entries in batches read from the resource's
cursor (about one retire budget per batch, never every key or operation at
once), taking the control-plane lock per batch and not while it waits out a
busy engine, under the same worker-pause rules as an apply. Batches that
applied stay applied if a later one fails. Names are deduped; a
resource the request does not name is untouched, and a singleton has no
entries to clear and is a no-op. An empty list is `INVALID_ARGUMENT`, an
unknown name is `NOT_FOUND` (nothing is erased), and a stale
`expected_resource_generation` is `ABORTED` before any effect. The response
lists the resources it emptied, `removed` (entries erased; 0 for an already
empty table, which starts no transaction), the new `resource_generation` and
the daemon epoch. This is what a sweeping controller uses for whole session
tables; a table it must empty selectively (an ARP table shared with the
deployment's own entry) is still read with `ReadResource`.

Set `wait_for_readers` when a later control action must not overtake a packet
task that saw pre-reset state. After the last erase (even when no entries
were erased), the daemon starts a dataplane grace period and waits without
holding the control lock. A successful fenced reply sets `readers_drained`;
callers must require it because older daemons can ignore the request field.
The wait respects cancellation and stops at the RPC deadline or after five
seconds of waiting, whichever comes first. The five-second limit does not
apply to the erases, and failure does not roll them back. The fence waits
for a task boundary on each reader, not for packets in queues between tasks
to be processed.

`PacketStore` can acknowledge completion of a clear separately from accepting
it. Invoke `clear_tracked` with the normal clear argument to get a nonzero
ticket (`google.protobuf.UInt64Value`). Invoke `clear_status` with the same
argument to read the last completed ticket (zero before the first completion).
Wait for a value at least as large as the ticket, using a bounded deadline.
Tickets belong to the module instance. Completion means the owner finished the
preceding requests and discarded the held and queued-for-release packets covered
by the clear. An ordinary `clear`, `release`, or `drop` does not return a ticket.

The C++ `PipelineBuilder` lists contents: `Resource(name)` lists a resource
(with no entry so far: the apply clears it), `Entry(name, key, value)` adds a
map entry, `Setting(name, value)` gives a singleton its one value; on a
resource already listed (a snapshot's) they add to its entries. `Remove(name)`
drops a module's resources (`<module>/...`) with it. In Go, set
`Pipeline.Resources` (`pb.ResourceContents`, `pb.ResourceEntry` with `anypb`
key and value).

```cpp
auto snap = client->Pipeline({.include_resources = true, .resources = {"em/rules"}});
auto p = bess::sdk::PipelineBuilder(snap->pipeline)
             .Resource("em/rules")            // read back with its entries
             .Entry("em/rules", key, value)   // and one more
             .Setting("em/settings", settings)
             .Build();
auto applied = client->ApplyPipeline(*p, snap->version);  // resource_ops, resource_generation
```

## Schema discovery

`GetSchema` (C++ `client->Schema()`, Go `client.Schema(ctx)`) names the
argument type of every module class's init and every port driver's init, and
each module class's actions (`ModuleClassSchema.actions`: name, `arg_type`,
`result_type`, `thread_safe`) and resource tables (`resources`: table, kind,
key and value types, `requires_paused_workers`; module `m`'s resource is
`m/<table>`, a singleton's key type `google.protobuf.Empty`), by full protobuf
name. It carries a `FileDescriptorSet` with those types and transaction
resources' key and value types, each file after its imports. A client without
generated code for a type (bessctl, a manifest, a UI) builds a
`DescriptorPool` from it and reads or writes the type as JSON or as a
`DynamicMessage`. Loaded plugins' types are included. A class registered with
`DEF_MODULE`/`ADD_MODULE` or `ADD_DRIVER` declares its init type from
`Init`'s parameter; an action's hand-written `arg_type` resolves in the init
type's package, then `bess.pb` (`""` if neither names a message; a unit test
holds every built-in one to a real type).

## bessctl (C++, G1.7)

bessctl's code is built on the C++ SDK alone and ships inside bessd (D-120):
`bin/bessctl` (in the `bess` .deb; `build/bessctl/bessctl` in a build
directory) is a symlink to `bessd`, and `bessd ctl ARGS` is the same command.
`build/bessctl/bessctl-standalone` is the client alone, on `libbess-sdk`, for
a host without bessd; `meson install` leaves it out, and each release ships it
as `bessctl-<version>-linux-<arch>`, built at the architecture's base ISA with
its libraries linked in (D-136). Pipelines are manifests: a control_v2 `Pipeline` in
protobuf's JSON mapping, written as JSON or YAML, field names as in
`control_v2.proto`. A module's or port's `arg`
may leave out `"@type"`; bessctl takes it from `GetSchema` (the class's or
driver's init type), and `bessctl get` leaves it out where it is that type, so
what `get` prints, `apply` reads back. Numbers are passed through as written:
64-bit values are not rounded.

```sh
bessctl schema ExactMatch         # init type, gates, actions and resource tables
bessctl validate pipeline.json    # the daemon's canonical form; each module's capabilities on stderr
bessctl diff pipeline.json        # what would change
bessctl plan pipeline.json        # the steps, by phase
bessctl apply pipeline.json [--generation G[/R]@E]
bessctl get > pipeline.json       # the active pipeline as a manifest
bessctl get -o yaml > p.yaml      # the same, as YAML (also validate -o yaml)
bessctl status | resources | metrics | events [--from SEQ] [TYPE...]
bessctl metadata                 # metadata by contract, from the last resume
```

A file is YAML if it ends in `.yaml`/`.yml`, JSON if `.json`, else JSON when it
starts with `{` (so `-`, standard input, takes either). YAML reads into the
same tree as JSON (D-108): plain scalars resolve as YAML 1.2's core schema
does (`null`/`~`, `true`/`false`, decimal numbers as written, `0x`/`0o` in
decimal, `.inf`/`.nan` as protobuf's `"Infinity"`/`"NaN"`, else a string);
quoted scalars and `!!str` are strings; anchors and aliases work, within a
bound on what the document expands to (256 MiB, 256 levels). Other tags,
merge keys (`<<`), duplicate keys and more than one document are refused,
with the line and column.

```yaml
modules:
  - {name: src, mclass: Source, arg: {pkt_size: 128}}
  - name: em
    mclass: ExactMatch
    arg:
      fields: [{offset: 23, num_bytes: 1}]
  - {name: sink, mclass: Sink}
connections:
  - {upstream: src, downstream: em}
  - {upstream: em, downstream: sink}
resources:
  em/rules:
    - key: {fields: [{value_bin: "EQ=="}]}
      value: {gate: 0}
```

A manifest is the whole desired state: workers and traffic classes included
(start from `bessctl get`). The daemon validates; bessctl only converts.

A worker's `core` may be left out (D-123): the daemon then picks a free CPU
of its memory node -- one per physical core before any core's second thread,
never the reserved control CPU, never a CPU another worker holds -- and keeps
it for the worker's life. `bessctl get` and `GetPipeline` show the CPU it
runs on (and `GetPipelineResponse.workers` its node, `cross_numa`,
`shares_core`, `on_control_cpu`); applying the same manifest again, core still
left out, moves nothing. No free CPU is `RESOURCE_EXHAUSTED` (ENOSPC, field
`core` in the detail): an answer, refused, never retried as no answer is. An
explicit `core` is honoured anywhere in bessd's CPU set, with a warning when it
is on another node, the control CPU, a CPU another worker uses, or a sibling
of one; outside the set it is refused. In the SDKs: C++
`Worker(wid, std::nullopt)`, Go `AutoWorker(wid, scheduler)`.
`GetCapabilities` carries the daemon's
`memory_node` and its one-line `placement` summary (`bessctl status` prints
both); `GetPortStatus` a port's `numa_node` (-1: unknown) and `cross_numa`.
`GetCapabilities` also carries the SIMD width DPDK and BESS kernels use
(D-126): `simd_width`, BESS kernels' width in bits, `dpdk_simd_width`, DPDK's own limit after EAL init (32768: unlimited; equal on x86, DPDK's default on arm64), and the `simd` summary line (`bessctl status`
prints it; see [placement.md](placement.md#simd-width)).

`GetSystem` returns one coherent snapshot under one control-plane lock (D-225):
the pipeline and placement, `capabilities`, and `status`, with the same
generations and daemon epoch. `include_resources` adds resource contents and
`include_metadata` the metadata report; a snapshot above the message limit is
`RESOURCE_EXHAUSTED` with field `system`.

`GetResourceStatus` answers in one call what the daemon has and has used (D-149)
-- the numbers a controller reads before it grows the graph. Every resource the
RPC can reach is listed with what it holds now (`live`, `Resource::LiveCount`)
and, where the kind states one, its `capacity` in entries. `has_capacity` says
which, and "not stated" is **not** "unbounded": a bounded kind that has not been
taught to state its bound reports false too, so a controller must not read
absence as freedom -- nor a zero capacity as a full table. Slot tables, exact
tables that cannot grow and `l2/macs` state their bound (a module built on the
framework's resources states it with no code); a tuple space, which grows with
the rules' groups, does not. Beside the
resources the reply carries the daemon's `rss_bytes`, the EAL heap's
`heap_total_bytes` and `heap_alloc_bytes` on the daemon's memory node, the
reclamation budget (`rcu_pending`, `rcu_high_water`: the same counters
`bess.rcu_backlog` alerts on, and past half of the high-water mark the engine's
retiring waits), and `workers` by core. `memory` (D-198, D-206) is the memory
policy and where the daemon stands against it: whether the heap is on
hugepages, whether normal pages may be used past them (`fallback`: on unless
`--mem_fallback=false`), the limit (`limit_bytes`, 0 when
none is known, and `limit_source`: cgroup `memory.max`, `--mem_limit_mb` or
`MemTotal`), the `reserve_bytes` kept for unaccounted memory, `used_bytes`,
`available_bytes` (limit less reserve less used, floored at 0), the hugepage
cap (`hugepage_cap_bytes`, 0 for none, and `hugepage_cap_source`:
`--mem_hugepage_mb` or the cgroup's `hugetlb.<size>.max`) and the tables
admitted against it (`hugepage_table_bytes`), whether hugepages are charged
to `memory.max` (`hugetlb_charged`: cgroup2 `memory_hugetlb_accounting`; then
hugepage growth is admitted against the limit too), both heaps (`dpdk_heap_*`,
`fallback_heap_*`: size, allocated and, where a heap is normal pages,
resident by mincore), `refusals` so far, `spilled_bytes` (admitted for
hugepages, landed on normal pages because the heap ran out before the cap),
and `modules`: what each module admitted before it allocated, by resource
(`module`, `resource`, `admitted_bytes`, split by where it landed into
`hugepage_bytes`, `normal_bytes` and `glibc_bytes`, and `current_bytes`, what
the objects hold now; the daemon's packet pool is module `bessd`, resource
`packet_pool`), their sum (`admitted_bytes`), the working set nothing admits
(`baseline_bytes`: binary, libraries, EAL, gRPC, measured when the control
server starts) and what `used_bytes` holds beyond both (`unattributed_bytes`,
D-207). A heap's resident less its allocated bytes is its share of
`unattributed_bytes`: free blocks DPDK's native heap keeps resident count
in it, and allocated bytes not yet touched count against it. A creation or
transaction that needs more than
`available_bytes` of normal pages, or more hugepages than the cap leaves when
normal pages are forbidden, is refused with `RESOURCE_EXHAUSTED` (errno
`ENOMEM`),
which no SDK retries. Every field is a fact the daemon holds now, never a
prediction: what a change will cost depends on the resource's own shape (a
rule's groups, a cascade's removals), so the controller does that arithmetic;
the per-table formulas it needs are in
[limits.md](limits.md#sizing-a-deployment).

A left-out `core` no longer means CPU 0. The field gained presence, so the
bytes are unchanged but their meaning is not: a client built from the proto
before D-123 sends nothing for `core: 0` (proto3's default), which a D-123
daemon reads as automatic. Explicit core 0 needs a client built from the
current proto (every SDK in this repository is).

A manifest's `resources` (`Pipeline.resources`, D-129) lists resources'
contents by name, `<module>/<table>` (see `bessctl schema CLASS` for a class's
tables): a map resource's entries as a list of `key`/`value` objects, a
singleton's value as one object. The kind and the key and value types are the
table's that the class of the manifest's module of that name declares, so a
key or value may leave out `"@type"` as an `arg` may:

```yaml
resources:
  em/rules:                   # a map: exactly these entries
    - key: {fields: [{value_bin: "CgAAAQ=="}]}
      value: {gate: 1}
  em/settings: {default_gate: 0}   # a singleton: its value
  fib/macs: []                # listed with no entries: cleared
```

A listed resource becomes exactly what it lists (entries added, replaced and
removed); one the manifest does not list is left alone. `apply` is one
`ApplyPipeline`: the topology and the listed resources' contents apply all or
nothing, so a bad entry (named by `resource 'em/rules' entry N`) changes
nothing. `validate`, `diff` and `plan` cover resources too: `diff` prints a
resource's change as `+created ~updated -removed`, `(unchecked)` when its
module is created by the same apply (its keys are checked only then), and
`plan` its `RESOURCE` steps. `get` prints every resource's contents, the
implied `"@type"` left out, so its output applies back as a no-op.

Versions are printed and read as `generation@epoch`: a generation alone
would match a restarted daemon that reached the same number (D-106). When a
manifest lists resources (and for `get`, on standard error), the version is
`generation/resource-generation@epoch`: `apply --generation G/R@E` is refused
if the topology moved past G or any resource's contents past R since; `G@E`
guards the topology only.

## Module actions (D-129)

What a module does that is not state -- lookups, statistics, clearing
counters, one-shot operations -- is an action. `InvokeAction` (Control
service; C++ `client->InvokeAction(module, action, arg)`, or
`client->InvokeAction<R>(...)` for the result unpacked as `R`; Go
`client.InvokeAction(ctx, module, action, arg)`) runs one: `arg` is a message
of the type `GetSchema` names for the action (`ModuleClassSchema.actions`),
and the result is a `google.protobuf.Any`, empty when the action answers
nothing. For example L2Forward's `lookup` (`L2ForwardCommandLookupArg` ->
`L2ForwardCommandLookupResponse`) and `populate`, Measure's `get_summary` and
`clear`. An action is not a transaction: it is not retried, recorded or
announced as an event, and the pipeline generation does not change. An action
marked `edits_resources` writes the resource it owns outside a transaction
(L2Forward's `populate`) and advances the resource generation, so a client that
caches it and commits against the old value gets `ABORTED` (CONFLICT) instead
of overwriting what the action wrote. It names the epoch the
client has seen and is refused under another (D-106). An action not marked
thread-safe is refused (EBUSY, `RESOURCE_BUSY`: C++ `kBusy`, Go `*BusyError`)
while a running worker runs the module: pause the workers first. An unknown
module is `NOT_FOUND`; an action's own failure carries its errno in the
`ErrorDetail` (`errno_value`; C++ `kInvalidRequest`, Go
`*InvalidRequestError`).

The commands that used to edit state are gone (D-140): there is no
`BESSControl.ModuleCommand`. What those commands changed is the module's
resources (`em/rules`, `em/settings`), changed by a transaction or a pipeline
apply, and the init argument is shown by `GetPipeline`'s `Module.arg`. An
action that still fills a resource (L2Forward's `populate`) says so with
`edits_resources` and moves the resource generation. `InvokeAction` answers
`INVALID_ARGUMENT` with errno `ENOTSUP` and field `action` for a name a class
does not declare.

```sh
bessctl action fib lookup '{addrs: ["02:00:00:00:00:01"]}'   # JSON or YAML
bessctl action queue get_status -o yaml
bessctl pause && bessctl action br flush && bessctl resume   # not thread-safe
```

`bessctl action MODULE ACTION [ARG] [-o json|yaml]` invokes an action
(`InvokeAction`, D-129): ARG is JSON or YAML text of the argument type
`GetSchema` lists for the class's action (default `{}`), and the result is
printed in its result type. An unknown action is refused with the class's
actions listed; state a class used to change through a command
(`add`, `set_default_gate`, ...) is in the module's resources now (D-140),
changed by applying a manifest. `bessctl schema CLASS` lists the class's
actions (`action NAME ARG_TYPE [-> RESULT_TYPE]`, `(no pause)` when
thread-safe) and resource tables (`resource TABLE map KEY -> VALUE` or
`resource TABLE singleton VALUE`, `(paused)` when changing it pauses the
workers); `bessctl resources` the resources that exist, by name, the same way.

## Administration (the Admin service, D-107)

Beside `Control`, bessd serves `bess.pb.v2.Admin`: what an operator does to a
running daemon besides its pipeline. Both SDKs wrap it (C++ / Go):

| Call | What it does |
|---|---|
| `ImportPlugin(path)` / `UnloadPlugin(path)` | load or unload a plugin (a path on the daemon's host) |
| `Ports(names...)` | link state and rx/tx counters; every port by name, or the named ones in that order |
| `PacketPools()` | the default packet pool (one, on the daemon's memory node, D-123): size, in use, available, its socket |
| `SetCapture(request)` | start or stop a pcap or pcapng capture on a module's input or output gates (one, or all; pcap without a gate needs the module to have only one there, since a pcap stream holds one file header) into a FIFO the caller made; at most one capture of each format per gate (`ALREADY_EXISTS`), all gates or none |
| `PauseWorkers()` / `ResumeWorkers()` | every worker; resuming runs the resume hooks first. A worker a pipeline creates starts paused, and applying a pipeline keeps the workers' state |
| `Shutdown()` | the daemon answers, then stops |

The mutating calls name the epoch the client has seen and are refused under
another, as `kDaemonRestarted` / `*DaemonRestartedError{Refused}`, with
nothing done (D-106); they are not retried.

```sh
bessctl apply pipeline.json && bessctl resume
bessctl ports | pools
bessctl capture em0 out:1 | tcpdump -n -r -     # Ctrl-C stops the capture
bessctl capture em0 in --pcapng > em0-in.pcapng
bessctl plugin import /opt/bess/plugins/my.so
bessctl pause | resume | shutdown
```

`capture` makes the FIFO under `/tmp`, so the daemon must share the host's
`/tmp`; it stops the capture when interrupted, when the stream ends, or when
its reader goes away.

No interactive shell is carried: the Python bessctl and its legacy commands
are gone (D-140, D-226). `bessctl` runs manifests and one-shot commands; an
interactive client would be a new feature, not a missing G1.7 command.

## Transport security (D-214)

bessd's control API accepts plaintext only on a unix socket or a loopback
address. To serve gRPC anywhere else, enable mutual TLS:

```sh
bessd --grpc_url=0.0.0.0:10514 \
  --grpc_tls_cert=server.pem --grpc_tls_key=server.key --grpc_tls_client_ca=clients-ca.pem
```

- **TLS 1.3 only.** The listener rejects TLS 1.2 when bessd is built against
  gRPC 1.61 or later. Ubuntu 24.04 and 26.04 ship gRPC 1.51: the listener
  accepts TLS 1.2 as well and logs a warning at startup. Mutual TLS still
  requires a verified client certificate.
- **Hybrid key exchange.** With an OpenSSL-backed server, use gRPC 1.81 or
  later and OpenSSL 3.5 or later, and verify that the client and listener
  negotiate `X25519MLKEM768`. OpenSSL 3.5 alone is not sufficient: gRPC
  1.51 pins a classical group. A peer without the hybrid group can still
  negotiate a classical group. The hybrid exchange protects session keys
  against harvest-now-decrypt-later collection; certificate signatures
  remain classical.
- **Client certificates.** When `--grpc_tls_client_ca` is set, every client must
  present a certificate that CA signed. Any client with such a certificate has
  full control: there are no per-method roles.
- **Rotation.** bessd checks the three files again every 60 s. New handshakes use
  the last good read; connections that are already open keep their session.
- **Refused at startup.** bessd refuses to start in these cases:
  - a non-loopback gRPC address without a client CA;
  - a non-loopback `--http_addr` (HTTP has neither TLS nor authentication);
  - a certificate without its key;
  - a client CA without a server certificate;
  - a missing or empty file.

  `--allow_insecure_remote_control` accepts the first two cases and logs a
  warning. With it, anyone who can reach the port controls bessd. bessd makes
  these checks before `-k` stops a running bessd, so a refused restart leaves
  the old one serving. A malformed PEM file, or a key that does not match its
  certificate, is not detected at startup: bessd starts, and every handshake
  fails.

To dial a TLS listener, each SDK uses its own gRPC library's credentials:

| Client | TLS dial |
|---|---|
| Go | `bess.Dial(target, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))`, and the same option on `DialTransactionStreams`. Go's `crypto/tls` offers `X25519MLKEM768` by default. |
| C++ | `Client::Dial(target, retry, grpc::SslCredentials(options))`, and the same last argument on `DialTransactionStreams`. |
| Python | `Client(addr, credentials=grpc.ssl_channel_credentials(ca, key, cert))`. |
| bessctl | `BESS_TLS_CA`, plus `BESS_TLS_CERT` and `BESS_TLS_KEY` for mutual TLS. A certificate and key are set together, and need `BESS_TLS_CA`; otherwise bessctl exits 2. |

The server certificate must name the host the client dials. A gRPC client
connecting through a unix socket names the server by the socket path, so TLS on
a unix socket also needs the client's target-name override.

## HTTP (in bessd, D-125)

Off by default. `bessd --http_addr 127.0.0.1:8080` (or `BESSD_HTTP_ADDR`)
serves HTTP on its own threads, none of them a worker. The host is required:
a loopback host keeps it on the machine. Any other (`0.0.0.0`, a routable
address) would serve the network with no authentication and no TLS, so
bessd refuses to start unless `--allow_insecure_remote_control` is also
given, and then logs a warning (D-214). Each request is a call on bessd's
own gRPC server through an in-process channel, so HTTP and gRPC answer
alike, under the same epoch rules (D-106), and there is one authorization
point.

| Route | What |
|---|---|
| `POST /v2/<Method>` | a unary `bess.pb.v2.Control` RPC: the body is the request in protobuf JSON (empty: `{}`) with `Content-Type: application/json`, the answer the response (lowerCamelCase names, 64-bit integers as strings) |
| `GET /v2/events` | `WatchEvents` as server-sent events: one JSON `Event` per `data:` line, `id: EPOCH:SEQUENCE`; `?from_sequence=&daemon_epoch=&types=a,b`, or the `Last-Event-ID` a browser's `EventSource` sends on reconnecting |
| `GET /metrics` | `ListMetrics` in the Prometheus text format 0.0.4: HELP and TYPE before each family, families in name order, `counter`/`gauge` as declared, then `bess_daemon_epoch` |
| `GET /` | a static page, compiled in, listing modules and metrics and following events through the routes above |

A failed call answers the gRPC code's HTTP status (400 for INVALID_ARGUMENT
and FAILED_PRECONDITION, 404, 409 for ALREADY_EXISTS and ABORTED, 503 for
UNAVAILABLE, ...) with `{"code", "status", "message", "detail"}`, `detail`
being the typed `ErrorDetail`; a body that is not the request's JSON is 400.
One request per connection, which must arrive whole within 10 s (408). The
Admin service is not on HTTP.

**Browsers.** A loopback address is not enough by itself: any web page the
operator opens can make the browser send requests to `127.0.0.1`, and a page
that rebinds its own DNS name to `127.0.0.1` makes them same-origin, able to
read `daemonEpoch` and then apply pipelines. bessd therefore refuses, before
any call:

- a `Host` that is not `localhost`, an IP address (`127.0.0.1`, `[::1]`, a pod
  IP: no rebinding produces one, since the page sends its own DNS name), the
  host `--http_addr` named, or one of `--http_allowed_hosts` (comma-separated
  DNS names, e.g. the name a scraper uses; any port): 403, and 400 without
  `Host`;
- an `Origin` whose host and port are not the `Host`'s, and
  `Sec-Fetch-Site: cross-site`: 403;
- a POST that is not `Content-Type: application/json`: 415. Forms and other
  cross-origin "simple" requests cannot send that type without a CORS
  preflight, and bessd never answers one with an `Access-Control-Allow-*`
  header.

The page at `/` passes these checks: its requests are same-origin JSON.
Beyond loopback, these rules keep browsers out; anything else that reaches
the port controls the daemon.

```sh
curl -s localhost:8080/metrics
curl -s -X POST -H 'Content-Type: application/json' localhost:8080/v2/GetPipeline
curl -s -X POST -H 'Content-Type: application/json' localhost:8080/v2/ApplyPipeline \
  -d '{"pipeline": {"modules": [{"name": "s", "mclass": "Sink"}]}, "daemonEpoch": "EPOCH"}'
curl -sN localhost:8080/v2/events
```

## What they guarantee

| Situation | What the SDK does |
|---|---|
| One logical transaction | One `request_id` for its whole life, kept across every retry. |
| Before the first send | Learns the daemon epoch (resource discovery) if this client has not. |
| Every send | Names the epoch it was built under (D-106): a transaction its resources', a pipeline apply its expected version's, else the last one the client saw. |
| The daemon refuses the epoch (`EPOCH_MISMATCH`) | `DaemonRestarted` with `refused` set (C++ `kDaemonRestarted` with the detail; Go `Refused`): the daemon restarted since the request was built and applied nothing of it. An answer: not retried, nothing asked; the client now knows the new epoch. |
| No answer (deadline, unavailable; `INTERNAL`/`UNKNOWN` without BESS's error detail) | Asks `GetTransaction(request_id)`, again if the question goes unanswered too. Known: that outcome (`replayed`). Answered "not known" under the epoch the commit started with: sends the identical request again (the daemon replays or applies it once). Never sends again on a guess. |
| No answer through every attempt | `TransportError`: the outcome is unknown, not failed; ask `get_transaction(request_id)` later. |
| An answer to a question from another daemon epoch | `DaemonRestarted` (not `refused`): a send went unanswered and the old daemon's outcome is lost with it; never reported as applied or as not applied. The running daemon has not applied it (it refuses the old epoch): re-read its state before deciding. |
| `OUTCOME_BUSY` | The daemon has already waited out a short BUSY itself (up to 5 more attempts over about 6 ms, within the request's deadline; nothing is recorded under the id). The SDK then retries with doubling backoff, then `Busy`. Metrics: `bess_transactions_total{outcome="busy"}` counts only BUSY answers; attempts the daemon retried count in `bess_transaction_busy_retries_total`. |
| `RESOURCE_BUSY` on a resource that requires paused workers, while a worker runs its module (C++, Go) | `Busy` at once, with the daemon's detail: nothing was tried, and no retry helps until the workers are paused. Not retried, nothing asked. |
| `OUTCOME_CONFLICT` | `Conflict` (nothing tried); the application decides what a moved generation means. `after_unknown_attempt`: an earlier send of the same commit went unanswered and may have applied. |
| `OUTCOME_REJECTED` | `Rejected`, with each failing operation's index and error; nothing changed. |
| An operation returns bytes with its result | They travel in the same record as its status (`observed`), so the answer, a retry and `GetTransaction` carry the same bytes; an operation that did not apply carries none. |
| A refused call | `InvalidRequest`, with the server's `ErrorDetail` (code, field, object). |
| A key or value of the wrong type | `InvalidRequest` before anything is sent. |
| A singleton upserted or erased, a map set (C++, Go) | `InvalidRequest` before anything is sent. |
| A resource handle from before a restart the client has seen | `StaleResource` before anything is sent. A handle carries the epoch it was discovered under; a transaction is bound to its first handle's epoch. Look the resource up again (`client.resource(name)` after `resources(refresh=True)`, or after any answer from the new epoch) and rebuild the transaction. |

Conflicts and rejections are never retried. Tuning:
`sdk.RetryPolicy(attempt_timeout, attempts, busy_backoff)`. Every RPC counts
against `attempts`, status queries included: `attempts=2` is one send plus one
question. When the attempts run out after any unanswered send, the result is
`TransportError` (unknown), never `Busy`: an unanswered request may still be
waiting for the daemon and apply later; ask `get_transaction(request_id)`.

One limit: the daemon remembers outcomes in a bounded window (4096). A request
that applied and then aged out before the retry asked looks unseen and is sent
again. Where applying twice would matter, set `expected_generation`: the second
application is then a `Conflict`.
Consistency: `client.transaction(snapshot=True)` asks for
`CONSISTENCY_SCOPE_SNAPSHOT` (D-050); the default is referential.

Resource handles and restarts: the client knows of a restart only once the
daemon answers from the new epoch (any call: discovery, a commit, a status
question); that answer drops the resource cache and makes every older handle
stale. A restart the client has not seen yet passes these checks, but not the
daemon's: the request names the old epoch, and the restarted daemon refuses it
before any effect (D-106). An answer from another epoch to a question
(`GetTransaction` after an unanswered send) still raises `DaemonRestarted`
without `refused`, meaning "the outcome on the old daemon is lost": re-read the
state before deciding.

## Shipping the Go SDK (D-145)

`sdk/go` is a module of its own (`github.com/krsna1729/bess/sdk/go`, Go 1.27.2, with
grpc, protobuf and golang.org/x/sys (routebridge's netlink) the only direct
requirements), so another repository can depend on it without this one: its
descriptors are committed beside the client
(`sdk/go/controlv2`), and nothing in it needs the C++ tree, a codegen step or a
running bessd.

A consumer pins a released module tag, or between releases a branch or commit
resolved once and recorded as a pseudo-version:

```sh
go get github.com/krsna1729/bess/sdk/go@v1.2.0
# between releases, a branch or commit; go.mod records the resolved pseudo-version:
go get github.com/krsna1729/bess/sdk/go@develop
```

Besides the client (`sdk/go/bess`), the module ships `sdk/go/router`, a
controller for a router's dynamic routes and neighbor bindings, `sdk/go/routebridge`,
which feeds it from Linux rtnetlink, and `sdk/go/cmd/routebridge`, the program
(D-227, `docs/routing.md`). Each is usable alone: a caller with another route
source drives the controller directly, and a caller that needs other writes
uses the client.

A release pushes two tags on the same commit CI has already run: `vX.Y.Z`, which
matches `[project].version` in `sdk/python/pyproject.toml` and starts the release
workflow, and `sdk/go/vX.Y.Z`, the module tag the Go proxy looks up. The module
tag carries the module's directory because a module in a subdirectory is released
as `git tag sdk/go/vX.Y.Z <commit>`. Remember that a published tag is immutable
for consumers: the proxy caches it, so moving one is not a fix but a different
module.

An unpinned `go get ....@latest` selects the highest `sdk/go/vX.Y.Z` release
tag; it uses the default branch only when no matching version exists. The
default branch is `develop`, where the work lands -- not `master`, the archival
mirror of upstream, which no release path names. A query that names a revision
-- `@v1.2.0`, `@v1.1.0`, `@develop`, `@0fb10e5` -- uses it directly.

Working in two checkouts at once is what a `go.work` is for: it is machine-local
and untracked here, it points the module path at a local directory, and it
overrides what `go.mod` says, so an edit needs no push. It stays a development
shortcut -- CI and every other consumer build from the pin above.

Go callers that must distinguish an original refusal from a later attempt's
refusal can set `WithoutResendAfterUnknown()` on a transaction. `Commit` still
retries BUSY and asks `GetTransaction` after a lost reply, but stops on a
journal miss. On `TransportError`, keep the request ID and ask again rather
than committing again. A miss can mean the record aged out or the send has
not arrived; it does not permit reusing the transaction's resource identities.

## Tests

The Go and C++ clients follow the same contract (`sdk/go/bess/client.go`,
`sdk/cpp/src/client.cc`); their scripted tests cover the same cases against a
fake transport: a lost request, a lost reply after the daemon acted, a busy
answer, and a daemon restart before any RPC. Invariants: at most one
application over all epochs; `Applied` only if applied, in the answering epoch;
`Busy` only if nothing applied; `TransportError` only after an unanswered RPC;
`DaemonRestarted` only after a restart.

`sdk/go/bess/client_test.go` and `sdk/cpp/client_test.cc` script every recovery
path against a fake transport
(the CI job "Go SDK", with the race detector; the `sdk` suite). Against a live
daemon (the `live` suite, `tests/live/`):
`control_sdk_test.cc` (C++) and the conformance suite.

Black-box recovery against the live daemon (`control_sdk_test.cc`, the real
transport with ApplyTransaction's fate scripted): an answer lost after the
daemon applied is recovered through GetTransaction (`replayed`, the daemon's
applied counter moves by one, the rule steers); a request lost before it
arrived is sent again once "not known"; a daemon restarted in place between
the send and the question is `kDaemonRestarted`, the old resource handle is
then `kStaleResource` and never sent, and a pipeline built under the old epoch
is refused. A blind resend after a timeout, or an ignored epoch, fails them.
Whether a rule steers is read from the gate counters (D-116) of a Source ->
Update -> ExactMatch pipeline (`tests/live/steering.h`).

A real controller on the SDK: `tests/perf/live_transaction_bench.cc` (D-027's
live gate, D-139) applies its pipeline as desired state and drives its rules
as SDK transactions; it reads the gate counters and busy answers from the
daemon's metrics.

The three SDKs expose the same resource, pipeline, transaction, event and
administration capabilities. This includes paged `ReadResource`, guarded
`ResetResources`, resource occupancy and memory status, metadata and worker
placement in pipeline snapshots, and desired-state entries and singleton
settings. A lost transaction acknowledgement is resolved by request ID
before resending; resource handles are bound to the daemon epoch.

Parity does not require identical signatures or identical client internals:
Go can coalesce queued transactions into a frame; the C++ and Python SDKs
currently send one transaction per frame. Each transaction retains the same
atomicity and recovery rules regardless of framing.

`TransactionChannel` does guarantee acceptance of explicit multi-transaction
frames (1–64 transactions), in-order individual acknowledgements with their
own outcome and replay status, and no frame-wide rollback on a member's
rejection. This protocol contract is separate from any SDK deciding when to
batch. See [BESS 1.x compatibility](compatibility.md#bess-1x-wire-contract).

### Parity gate

`sdk/conformance/parity.tsv` maps every v2 Control and Admin RPC and every
public facade method on `Client`, `Transaction` and `PipelineBuilder` to
the same capability in all three SDKs. It also tracks Go's exported package
functions. CI rejects unlisted RPCs and methods, missing entry points,
and references to shared cases that no longer exist.

When adding or changing behavior, update all three SDKs and put the
consumer-visible contract in `sdk/conformance/cases.json`. Map the capability
to its shared test step. If an SDK intentionally differs, mark it `-` and
explain why. If the shared fixture cannot exercise the capability, explain
that too. CI requires those justifications and review checks whether they
are sufficient. Method inventory does not prove behavioral equivalence;
the shared live tests are the behavioral check.

See [the SDK comparison benchmark](benchmarking.md#matched-c-go-and-python-sdk-comparison)
for build/pack, unary, single-transaction streams and Go coalescing.

### Conformance suite

All three SDKs run `sdk/conformance/cases.json` against a live daemon.
`tests/live/conformance_test.cc` runs the C++ and Go drivers and checks that
the rule each left behind steers packets (`$BESS_GO` or `go`; `BESS_SKIP_GO=1`
skips Go). The GCC lane runs the Python driver via `sdk/python/tests/live_client.py`
using the standalone wheel. Add a shared case for common behavior rather than
relying on a test in one SDK.

Each conformance daemon loads the R3 `VswitchAppliance` fixture for a real scope
resource. A separate case writes one explicit coalesced frame using each
language's generated RPC client (no timing or auto-batching assumption),
checks each receipt via the SDK, and also commits through the SDK's native
stream transport. Both cases check table contents after the writes.

A driver gets the daemon's address, the resource name (`$resource` in the
cases; `$module` is its module, the part before `/`, and `$module/<table>`
that module's other resources) and the cases. It builds every message from
the daemon's `GetSchema` descriptors and protobuf JSON, as a client without
generated code would.
Cases run in order, each with its own labels. Error kinds are named alike:
`invalid_request`, `conflict`, `rejected`, `busy`, `transport`,
`pipeline_conflict`, `daemon_restarted`, `stale_resource`, `cancelled`.
Every step has `"do"`; a
step with `"want_error"` passes only if it fails with that kind, otherwise only
if it succeeds.

| `do` | Fields | Checks |
|---|---|---|
| `capabilities` | `want_rpcs`, `want_classes`, `want_resources` | a daemon version, at least one module class, a plugin API version and a daemon epoch; these RPCs (full names), module classes and resources among those offered |
| `system` | | `GetSystem` returns an epoch-consistent snapshot with a pipeline, metadata, capabilities and status; its capabilities list `GetSystem` |
| `supports` | `rpc`, `want` | `Supports(rpc) == want` |
| `metrics` | | at least one sample |
| `schema` | `class` | the class's init type is in the schema's descriptors |
| `resource` | `name` | the resource exists (or `want_error`) |
| `watch` | `types`, `as` | opens an event stream from sequence 1 (what the daemon holds, then live), so no event of the case is missed |
| `event` | `watch`, `of`, `want_fields` | within 5 s the stream delivers commit `of`'s event (its `request_id` field), with that commit's generation and these fields |
| `commit` | `ops`, `request_id_of`, `expected_generation_of`, `generation_delta`, `snapshot`, `stream`, `as` | one SDK transaction on `$resource` or named resources; `stream` uses the SDK's persistent transport |
| `transaction_channel` | `name`, `transactions` | one wire frame, one acknowledgement, and an ordered result and matching retained record per member; each member gives `id`, upsert `ops`, and `want_outcome`, or `replay_of` and `want_outcome`; optional `want_generation_delta` is relative to the first result |
| `transaction_status` | `of` or `request_id`, `want_known`, `want_outcome` | `GetTransaction` of commit `of`'s request id, or `request_id` |
| `pipeline` | `base`, `with_resources`, `want_resources`, `add`, `chain`, `remove`, `resources`, `plan`, `want_plan_version_of`, `want_changes`, `at_version_of`, `want_generation_of`, `want_resource_ops`, `want_resource_generation_of`, `as` | below |
| `action` | `module`, `action`, `arg`, `class` or `arg_type`, `want_answer` | `InvokeAction` (D-129) with `arg` (protobuf JSON) in `arg_type`, else in the argument type `class`'s schema gives the action (`ModuleClassSchema.actions`); the result, in protobuf JSON with the .proto field names, has the fields of `want_answer` with those values. A name the schema lists no action for (a command that went with the legacy service, D-140) takes its argument type from `arg_type`, since nothing else gives it |
| `resource_pages` | `name`, `want_entries` | all entries across bounded pages from one epoch and resource generation |
| `resource_reset` | `name`, `at_version_of`, `want_removed` | guard mass erase by the resource snapshot version and check the removed count |
| `resource_status` | `name`, `want_entries` | table occupancy equals the expected number of live entries |

**commit.** Each op is `{"op": "upsert", "key": {...}, "value": {...}}` or
`{"op": "erase", "key": {...}}` in the resource's key and value types;
`"key_as_value": true` builds the key in the value type instead. An op with
`want_error` must fail when added (the client refuses it before sending) and is
not part of the transaction. Options: commit `request_id_of`'s request id;
an expected generation of commit `expected_generation_of`'s plus
`generation_delta`; `snapshot` (scope) consistency. Checks: `want_replayed`,
`want_generation_of` (the same generation as that commit), `want_visibility`
(a `TransactionRecord.Visibility` name) and, for `rejected`,
`want_failed_ops` (the failed operations' indexes among those sent). `as`
labels the commit's request id and generation.

An op can name a `resource` instead of `$resource`. `replace_scope` takes
the scope's `key`, `value` and optional `objects`; `erase_scope` takes the
`key` and optional explicit object erases. An object names its `resource` and
`key`; presence of `value` selects upsert, absence selects erase.

**pipeline.** Without `base`, `add`, `chain`, `remove` or `resources`, reads
the active pipeline and its version (generation and daemon epoch) into `as`;
`with_resources` (resource names; `[]`: every resource) reads those
resources' contents too, and the version then has their resource generation.
`want_resources` checks what was read: each named resource (`{name: [entry,
...]}`) is listed with exactly these entries, in any order, compared as
messages. Otherwise builds on `base`'s pipeline (a label of an earlier
pipeline step; the active one, read as above, if absent): `add` modules
(`[name, class]`, or `[name, class, arg]` with `arg` in protobuf JSON of the
class's init type), `chain` them gate 0 to gate 0, `remove` modules and their
resources (`<module>/...`), then list `resources` (`{name: [entry, ...]}`):
each named resource with exactly these entries, in place of any listing the
base had (`[]`: listed empty, so the apply clears it). An entry is `{"key":
{...}, "value": {...}}`, a singleton's `{"value": {...}}`, in the types the
schema gives the resource's table for the class of its module in the
pipeline (`ModuleClassSchema.resources`). `base` alone: that pipeline again.
Then `plan` (at least one step; with `want_plan_version_of`, made against
that label's version, resource generation included), `want_changes` (the
diff against the active pipeline has that many changes), and the apply,
expecting `at_version_of`'s version if given (with its resource generation,
if it has one); `want_generation_of`: the apply reached that label's
generation (the pipeline did not change); `want_resource_ops`: the apply
created, updated or erased that many resource entries;
`want_resource_generation_of`: the apply reached that label's resource
generation (no resource changed). `as` labels the built pipeline and the
version the apply reached (with the resource generation when it lists
resources).

## Not yet

- Resource capability and binding information in discovery.
- A machine-readable error taxonomy beyond `ErrorDetail`'s codes: schema
  mismatch, unknown resource, unsupported capability, unknown after restart.
