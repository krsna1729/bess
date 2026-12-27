# BESS Python SDK (control_v2)

A thin client for BESS's generic control API (`protobuf/control_v2.proto`),
the Python member of the three first-class SDKs (D-146; the others are
`sdk/cpp` and `sdk/go`).

It adds no semantics of its own: resources are whatever modules registered
(`<module>/<table>`), keys and values their own protobuf messages. What it adds
is the part of the protocol that is easy to get wrong when every controller
writes it again:

* **one request id per logical transaction**, kept across retries, so a retry
  is the same transaction and not a second one;
* **a lost answer is resolved before retry**: the SDK asks `get_transaction`
  for the request ID under the original epoch. If the attempt budget runs
  out without a definite answer, `TransportError` keeps the ID for later recovery;
* **the daemon epoch**, so an outcome lost to a restart is reported as unknown
  rather than as "never ran";
* **typed resources**, checked before anything is sent;
* **typed outcomes**: every failure has its own class (`bess.errors`).

Schemas come from the daemon (`GetSchema`'s `FileDescriptorSet`), so this
package ships generated code for the control protocol only.

## Install

Download and verify `bess_sdk-<version>-py3-none-any.whl` from
[GitHub Releases](https://github.com/krsna1729/bess/releases) using the
[quickstart's verification command](https://github.com/krsna1729/bess/blob/develop/README.md#quickstart-on-ubuntu-2404).
PyPI index publishing is pending trusted-publisher setup
([docs/ci-parity.md](../../docs/ci-parity.md)); use the release wheel.
Then install it in a virtual environment (Python 3.10+):

```sh
python3 -m venv .venv
# Replace X.Y.Z with the version in the wheel's filename.
.venv/bin/python -m pip install ./bess_sdk-X.Y.Z-py3-none-any.whl
```

To install from a source checkout instead, run `python -m pip install ./sdk/python`.

It needs `grpcio` and `protobuf`, and nothing else. It is not part of the
runtime package: `bessd`, `bessctl` and the C++ SDK do not depend on it, and a
machine without Python keeps a working daemon.

## Use

```python
import bess

client = bess.Client("localhost:10514")
rules = client.resource("em0/rules")          # typed: key/value message names
snapshot = client.get_pipeline()               # pipeline + version

tx = client.transaction()                      # one request id, kept across retries
tx.upsert(rules, key, value)                   # any protobuf message
applied = tx.commit()

# desired state, as one call
plan = client.plan_pipeline(snapshot.pipeline)
response = client.apply_pipeline(snapshot.pipeline, expected=snapshot.version)
```

Use `tx.set(resource, value)` for a singleton. A scope replacement stages its
scope version and its objects in one transaction:

```python
retire = bess.ScopeObject(table, old_key, erase=True)
insert = bess.ScopeObject(table, new_key, new_value)
tx.replace_scope(scope, scope_key, version, retire, insert).commit()
# To remove a scope: tx.erase_scope(scope, scope_key, retire).commit()
```

An explicit object erase can return final values in its result's `observed`
field; implicit retirement has no operation result. Use a fresh transaction
for each logical change.

`bess.Encoded(message.SerializeToString())` prepares immutable protobuf
bytes for `upsert_encoded`, `set_encoded`, or `erase_encoded`. The resource
supplies the protobuf type; the daemon rejects malformed or invalid values.

`bess.Client(address, transaction_streams=N)` opts into `TransactionChannel`
with 1–64 persistent streams. Parallel callers lease streams; each frame
carries one transaction. Close the client to cancel its streams. There is
no unary fallback. A lost or mismatched acknowledgement follows the same
request-ID recovery as a unary commit.

Errors: `InvalidRequestError`, `ConflictError`, `RejectedError` (with the
failing operations), `BusyError`, `TransportError` (with the request id to
recover with), `StaleResourceError`, `DaemonRestartedError`. All derive from
`bess.Error`.

## Test

```sh
cd sdk/python && python3 -m unittest discover -s tests -t .
```

The unit tests run against a scripted transport - no daemon, no network - and
they carry the daemon's typed error the way the wire does (the
`bess-error-bin` trailer), so a client that stopped reading the trailer would
fail them.

CI builds and uploads a standalone wheel, then runs the unit tests against
that wheel. The GCC lane also installs it and runs `tests/live_client.py`
against its built `bessd`: a committed reply is dropped, recovered by request
ID, and checked again after a daemon restart. It also checks stream recovery,
parallel callers, and the same `sdk/conformance/cases.json` cases as Go and C++.
To run it locally, install the wheel, set `BESSD` to the absolute path of the
daemon and `BESS_SCOPE_PLUGIN_DIR` to `<build>/tests/live` of a Meson build
configured with `-Dbuild_tests=true` (the shared conformance case loads its
scope fixture from there), and run `python sdk/python/tests/live_client.py -v`.

## Regenerate the wire code

```sh
tools/gen_python_sdk.sh
```

The output under `bess/controlv2/` is committed, and CI regenerates it and
diffs, so the committed code cannot drift from the protos. The generator needs
`grpcio-tools` only (pinned to the version CI installs, since its bundled
`protoc` is what emits the messages, the stubs and the type stubs); the SDK
itself needs neither. The pin alone does not make the bytes: the same
`grpcio-tools` release stamps different protobuf versions depending on which
protobuf its packager built it against, so the generator normalizes that one
stamp to the floor `pyproject.toml` declares.
