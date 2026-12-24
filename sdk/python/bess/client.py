# SPDX-License-Identifier: BSD-3-Clause
"""The control_v2 client (D-146).

The client holds the parts of the protocol that are easy to get wrong when
every controller writes them again:

* one request id per logical transaction, kept across retries, so a retry is
  the same transaction and not a second one;
* a lost answer is a `TransportError`, never a guess: the request id survives
  it, and `get_transaction` reports what the daemon recorded for that id (its
  `known` flag says whether it recorded anything at all);
* the daemon epoch, so an outcome lost to a restart is reported as unknown;
* typed resources, checked before anything is sent;
* typed outcomes: every failure has its own class (`bess.errors`).
"""

import itertools
import threading
import time
import uuid
from typing import NamedTuple

import grpc
from google.protobuf.message import Message

from . import errors
from ._streams import StreamPool
from .controlv2 import control_v2_pb2 as v2
from .controlv2 import control_v2_pb2_grpc as v2grpc
from .pipeline import PipelineSnapshot, PipelineVersion, Resource

# The wire's status codes that mean "ask again": the daemon was busy.
_BUSY_CODES = (v2.ErrorDetail.RESOURCE_BUSY,)
# The wire's codes that mean "your view is stale".
_CONFLICT_CODES = (v2.ErrorDetail.CONFLICT, v2.ErrorDetail.EPOCH_MISMATCH)

_ids = itertools.count(1)

# The event type every counter crossing is reported as, by both producers: a
# module's tick sweeping the totals it keeps, and a worker's own count on the
# packet path (D-150 to D-152).
COUNTER_THRESHOLD = "bess.counter_threshold"

# The `worker` of a crossing a module's tick reported: it read every worker's
# plane, so no single one crossed.
NO_WORKER = -1


class CounterCrossing(NamedTuple):
    """One counter reaching a limit a controller armed.

    Who reports it decides what `value` means. A module's tick reads every
    worker's plane, so its `value` is the key's total and `worker` is
    `NO_WORKER`. A worker reports its own plane: `worker` names it and `value`
    is that worker's share, which can be below the total the controller armed
    on -- a hint to read the total, not the answer.
    """

    source: str
    key: int
    value: int
    limit: int
    worker: int
    sequence: int
    time_ns: int


class Encoded(NamedTuple):
    """An immutable protobuf payload; the resource supplies its type."""

    data: bytes


class ScopeObject(NamedTuple):
    """One keyed upsert or explicit erase in a scope transaction."""

    resource: Resource | str
    key: Message
    value: Message | None = None
    erase: bool = False


# The daemon attaches a failed call's typed ErrorDetail as this binary trailer
# (core/control/api_v2.cc:486); grpc-python's RpcError.details() is the status
# message (a str), never the detail. The Go SDK reads the same trailer
# (sdk/go/bess/client.go:60-61).
_ERROR_DETAIL_TRAILER = "bess-error-bin"


def _version(response, include_resources=False):
    """The PipelineVersion a control answer reports."""
    resources = response.resource_generation if include_resources else None
    return PipelineVersion(response.generation, response.daemon_epoch, resources)


def _new_request_id():
    return f"py-{uuid.uuid4().hex[:16]}-{next(_ids)}"


class RetryPolicy:
    """One attempt's timeout, how many attempts, and the busy pause."""

    __slots__ = ("attempt_timeout", "attempts", "busy_backoff")

    def __init__(self, attempt_timeout=5.0, attempts=3, busy_backoff=0.01):
        self.attempt_timeout = attempt_timeout
        self.attempts = attempts
        self.busy_backoff = busy_backoff


class Applied:
    """A committed transaction's outcome."""

    __slots__ = ("record", "daemon_epoch", "replayed")

    def __init__(self, record, daemon_epoch, replayed):
        self.record = record
        self.daemon_epoch = daemon_epoch
        self.replayed = replayed

    @property
    def generation(self):
        return self.record.generation

    def __repr__(self):
        return (
            f"Applied(request_id={self.record.request_id!r}, "
            f"generation={self.record.generation}, replayed={self.replayed})"
        )


class Transport:
    """A gRPC channel plus the two stubs, behind one `call`."""

    def __init__(self, channel):
        self._channel = channel
        self._control = v2grpc.ControlStub(channel)
        self._admin = v2grpc.AdminStub(channel)

    def close(self):
        self._channel.close()

    def call(self, method, request, timeout=None, admin=False):
        stub = self._admin if admin else self._control
        return getattr(stub, method)(request, timeout=timeout)

    def stream(self, method, request, timeout=None, admin=False):
        stub = self._admin if admin else self._control
        return getattr(stub, method)(request, timeout=timeout)


def _detail(error):
    """The daemon's `ErrorDetail`, from the `bess-error-bin` trailer.

    It is a *trailer*, not a status detail: the daemon serializes the typed
    detail into binary trailing metadata (core/control/api_v2.cc:486) and
    leaves the status message as the human-readable text.
    """
    for key, value in error.trailing_metadata() or ():
        if key == _ERROR_DETAIL_TRAILER:
            detail = v2.ErrorDetail()
            detail.ParseFromString(value)
            return detail
    return None


def _translate(error, request_id=""):
    """Turns a gRPC failure into one of this SDK's typed errors."""
    return _translate_detail(_detail(error), str(error), request_id)


def _translate_detail(detail, message, request_id):
    code = detail.code if detail is not None else None
    message = detail.message if detail is not None and detail.message else message

    if code in _BUSY_CODES:
        return errors.BusyError(message or "the daemon is busy", detail=detail)
    if code == v2.ErrorDetail.EPOCH_MISMATCH:
        return errors.DaemonRestartedError(message or "the daemon restarted", refused=True)
    if code == v2.ErrorDetail.CONFLICT:
        return errors.ConflictError(message or "the generation moved", after_unknown_attempt=False)
    if code in (v2.ErrorDetail.INVALID_ARGUMENT, v2.ErrorDetail.NOT_FOUND,
                v2.ErrorDetail.ALREADY_EXISTS, v2.ErrorDetail.UNSUPPORTED_TRANSACTION,
                v2.ErrorDetail.RESOURCE_FAILURE):
        return errors.InvalidRequestError(message, code=code, detail=detail)
    return errors.TransportError(message, request_id=request_id, code=code)


def _applied(response, request):
    """`Applied` for a response whose record says APPLIED, else a typed error.

    The record's outcome is the authority, not the operations' statuses: a
    CONFLICT or BUSY record reports no applied operation at all, and a
    transaction that was never tried must not read as a success.
    """
    record = response.record
    if record.outcome == v2.TransactionRecord.OUTCOME_REJECTED:
        # Only STATUS_FAILED caused the rejection ("this operation caused the
        # rejection"); a NOT_APPLIED operation was skipped because of another
        # one and stays in record.ops for a caller to read.
        positions = itertools.chain(
            itertools.repeat((-1, -1), len(request.ops)),
            ((i, j if j < len(scope.objects) else -1)
             for i, scope in enumerate(request.replace_scopes)
             for j in range(len(scope.objects) + 1)),
            itertools.repeat((-1, -1)),
        )
        failures = [
            errors.OpFailure(i, op.error, replacement, obj)
            for i, (op, (replacement, obj)) in enumerate(zip(record.ops, positions))
            if op.status == v2.TransactionOpResult.STATUS_FAILED
        ]
        raise errors.RejectedError(
            f"{len(failures)} of {len(record.ops)} operations were not applied",
            record=record,
            failures=failures,
        )
    if record.outcome == v2.TransactionRecord.OUTCOME_CONFLICT:
        raise errors.ConflictError("the dataplane generation moved; nothing was tried", record=record)
    if record.outcome == v2.TransactionRecord.OUTCOME_BUSY:
        raise errors.BusyError("readers did not quiesce; nothing was tried")
    if record.outcome != v2.TransactionRecord.OUTCOME_APPLIED:
        raise errors.Error(
            f"the daemon sent an unspecified transaction outcome ({record.outcome})"
        )
    return Applied(record, response.daemon_epoch, response.replayed)


class Transaction:
    """One logical transaction: a request id and a list of operations.

    The request id is made once and kept across retries, so committing twice
    after a lost answer replays the same transaction instead of running a
    second one.
    """

    def __init__(self, client, snapshot=False, request_id="", expected_generation=None):
        self._client = client
        self._ops = []
        self._scopes = []
        self.request_id = request_id or _new_request_id()
        self._expected_generation = expected_generation
        self._result = None
        if snapshot:
            response = client._call("GetPipeline", v2.GetPipelineRequest())
            if expected_generation is None:
                self._expected_generation = response.resource_generation
        self._epoch = client.daemon_epoch or client.get_pipeline().version.daemon_epoch

    def _resource(self, resource, *, singleton=False):
        if isinstance(resource, str):
            resource = self._client.resource(resource)
        if not isinstance(resource, Resource):
            raise errors.InvalidRequestError("expected a resource or resource name")
        if (resource.kind == v2.TransactionResource.KIND_SINGLETON) != singleton:
            kind = "singleton" if singleton else "map"
            raise errors.InvalidRequestError(f"{resource.name} is not a {kind} resource")
        if resource.daemon_epoch and resource.daemon_epoch != self._epoch:
            raise errors.StaleResourceError(
                f"{resource.name} belongs to daemon epoch {resource.daemon_epoch}, not {self._epoch}")
        return resource

    @staticmethod
    def _pack(dest, resource, field, expected, message, encoded):
        if encoded:
            if not isinstance(message, Encoded) or not isinstance(message.data, bytes):
                raise errors.InvalidRequestError(f"{resource.name} needs Encoded bytes for {field}")
            if not expected:
                raise errors.InvalidRequestError(f"{resource.name} has no declared {field} type")
            dest.type_url = f"type.googleapis.com/{expected}"
            dest.value = message.data
            return
        if not isinstance(message, Message):
            raise errors.InvalidRequestError(f"{resource.name} needs a protobuf {field} message")
        actual = message.DESCRIPTOR.full_name
        if expected and actual != expected:
            raise errors.InvalidRequestError(
                f"{resource.name} takes a {expected} {field}, not {actual}")
        dest.Pack(message)

    def _operation(self, resource, key=None, value=None, *, erase=False,
                   singleton=False, encoded=False):
        resource = self._resource(resource, singleton=singleton)
        op = v2.TransactionOp(resource=resource.name, erase=erase)
        if not singleton:
            self._pack(op.key, resource, "key", resource.key_type, key, encoded)
        if not erase:
            self._pack(op.value, resource, "value", resource.value_type, value, encoded)
        return op

    def upsert(self, resource, key, value):
        """Adds or replaces one keyed entry."""
        self._ops.append(self._operation(resource, key, value))
        return self

    def erase(self, resource, key):
        """Removes one keyed entry."""
        self._ops.append(self._operation(resource, key, erase=True))
        return self

    def set(self, resource, value):
        """Sets a singleton resource without a key."""
        self._ops.append(self._operation(resource, value=value, singleton=True))
        return self

    def upsert_encoded(self, resource, key, value):
        """Upsert with prepared Encoded key and value bytes."""
        self._ops.append(self._operation(resource, key, value, encoded=True))
        return self

    def erase_encoded(self, resource, key):
        """Erase with a prepared Encoded key."""
        self._ops.append(self._operation(resource, key, erase=True, encoded=True))
        return self

    def set_encoded(self, resource, value):
        """Set a singleton with a prepared Encoded value."""
        self._ops.append(self._operation(resource, value=value, singleton=True, encoded=True))
        return self

    def _scope(self, scope, key, value, objects, *, erase):
        block = v2.ScopeReplacement(scope=self._operation(scope, key, value, erase=erase))
        for obj in objects:
            if not isinstance(obj, ScopeObject) or (erase and not obj.erase):
                raise errors.InvalidRequestError(
                    "scope erase accepts only explicit object erases" if erase
                    else "scope replacement needs a ScopeObject")
            block.objects.append(self._operation(obj.resource, obj.key, obj.value, erase=obj.erase))
        self._scopes.append(block)
        return self

    def replace_scope(self, scope, key, value, *objects):
        """Atomically replace a scope and apply its object operations."""
        return self._scope(scope, key, value, objects, erase=False)

    def erase_scope(self, scope, key, *objects):
        """Erase a scope and optionally erase objects for their final values."""
        return self._scope(scope, key, None, objects, erase=True)

    def commit(self, consistency=None):
        """Sends the transaction and returns `Applied`, or raises typed errors."""
        if self._result is not None:
            return self._result
        if self._client.daemon_epoch != self._epoch:
            raise errors.StaleResourceError("transaction belongs to an earlier daemon epoch")
        if not len(self):
            raise errors.InvalidRequestError("a transaction needs at least one operation")
        request = v2.ApplyTransactionRequest()
        request.request_id = self.request_id
        request.ops.extend(self._ops)
        request.replace_scopes.extend(self._scopes)
        request.daemon_epoch = self._epoch
        if self._expected_generation is not None:
            request.expected_generation = self._expected_generation
        if consistency is not None:
            request.consistency = consistency

        self._result = self._client._commit_transaction(request)
        self._ops.clear()
        self._scopes.clear()
        return self._result

    def __len__(self):
        return len(self._ops) + len(self._scopes)


# The requests the daemon requires a daemon_epoch on: zero is INVALID_ARGUMENT
# (control_v2.proto, D-106). WatchEvents is deliberately absent - its epoch
# means "0: any", so sending one would narrow the stream - and so are the
# answers-only requests.
_EPOCH_REQUIRED = frozenset({
    "ApplyPipeline",
    "ApplyTransaction",
    "ImportPlugin",
    "InvokeAction",
    "PauseWorkers",
    "ResumeWorkers",
    "SetCapture",
    "Shutdown",
    "ResetResources",
    "UnloadPlugin",
})


class Client:
    """A control_v2 client.

        client = Client("localhost:10514")
        snapshot = client.get_pipeline()
        tx = client.transaction()
        tx.upsert("em0/rules", key, value)
        applied = tx.commit()
    """

    def __init__(self, addr=None, channel=None, transport=None, retry=None,
                 sleep=time.sleep, *, transaction_streams=0, credentials=None):
        """`credentials` (grpc.ssl_channel_credentials) dials `addr` over TLS
        (D-214); without it, `addr` is plaintext."""
        if type(transaction_streams) is not int or not 0 <= transaction_streams <= 64:
            raise errors.InvalidRequestError("transaction_streams must be an integer from 0 to 64")
        if transport is not None:
            self._transport = transport
        elif channel is not None:
            self._transport = Transport(channel)
        elif addr is not None:
            options = [
                ("grpc.max_send_message_length", 64 << 20),
                ("grpc.max_receive_message_length", 64 << 20),
            ]
            self._transport = Transport(
                grpc.secure_channel(addr, credentials, options=options) if credentials
                else grpc.insecure_channel(addr, options=options))
        else:
            raise ValueError("one of addr, channel or transport is required")
        self.retry = retry or RetryPolicy()
        self._sleep = sleep
        self._resources = None
        self._epoch = 0
        self._lock = threading.RLock()
        self._streams = None
        if transaction_streams:
            try:
                if not self.supports("bess.pb.v2.Control/TransactionChannel"):
                    raise errors.InvalidRequestError("daemon does not advertise TransactionChannel")
                self._streams = StreamPool(self._transport, transaction_streams)
            except Exception:
                self.close()
                raise

    @classmethod
    def dial(cls, addr, **kwargs):
        return cls(addr=addr, **kwargs)

    def close(self):
        if self._streams is not None:
            self._streams.close()
        self._transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @property
    def daemon_epoch(self):
        """The last observed epoch; zero if the daemon has not answered yet."""
        with self._lock:
            return self._epoch

    def _observe_epoch(self, epoch):
        if epoch:
            with self._lock:
                if epoch != self._epoch:
                    self._resources = None
                    self._epoch = epoch

    def _check_epoch(self, answered, expected):
        self._observe_epoch(answered)
        if answered and answered != expected:
            raise errors.DaemonRestartedError(
                f"daemon restarted from epoch {expected} to {answered}; outcome is unknown")

    def _commit_transaction(self, request):
        # Never resend an unanswered transaction until its replay log says
        # it is unknown in the original epoch. A later rejection cannot rule
        # out a prior send whose result could already have aged out.
        unknown = None
        resent_after_unknown = False
        send = True
        backoff = self.retry.busy_backoff
        for attempt in range(1, self.retry.attempts + 1):
            try:
                if send:
                    resent_after_unknown = resent_after_unknown or unknown is not None
                    response = self._apply_transaction(request)
                    self._check_epoch(response.daemon_epoch, request.daemon_epoch)
                    if response.record.outcome == v2.TransactionRecord.OUTCOME_BUSY:
                        if attempt < self.retry.attempts:
                            self._sleep(backoff)
                            backoff *= 2
                            continue
                        if unknown is not None:
                            break
                        raise errors.BusyError("readers did not quiesce", attempts=attempt)
                else:
                    known, record, epoch = self.get_transaction(request.request_id)
                    self._check_epoch(epoch, request.daemon_epoch)
                    if not known:
                        send = True
                        continue
                    if record.request_id != request.request_id:
                        continue
                    response = v2.ApplyTransactionResponse(
                        record=record, daemon_epoch=epoch, replayed=True)
            except errors.TransportError as exc:
                unknown = exc
                send = False
                continue
            except errors.DaemonRestartedError:
                raise
            except errors.Error as exc:
                if unknown is not None:
                    raise unknown from exc
                if isinstance(exc, errors.BusyError):
                    exc.attempts = attempt
                raise
            if resent_after_unknown and response.record.outcome == v2.TransactionRecord.OUTCOME_REJECTED:
                raise unknown
            try:
                return _applied(response, request)
            except errors.ConflictError as exc:
                exc.after_unknown_attempt = unknown is not None
                raise
        if unknown is not None:
            raise unknown
        raise errors.BusyError("no transaction attempt was available", attempts=self.retry.attempts)

    def _apply_transaction(self, request):
        if self._streams is None:
            return self._call("ApplyTransaction", request, request_id=request.request_id,
                              retry_busy=False)
        reply = self._streams.call(request, self.retry.attempt_timeout)
        status = reply if reply.status_code else reply.results[0]
        if status.status_code:
            detail = status.error if status.HasField("error") else None
            if detail is not None:
                self._observe_epoch(detail.daemon_epoch)
            raise _translate_detail(detail, status.status_message, request.request_id)
        return status.transaction

    # -- the one call path: translate failures, retry only busy ------------

    def _call(self, method, request, admin=False, request_id="", retry_busy=False):
        # A request the daemon requires an epoch on must send one, or it is
        # refused with INVALID_ARGUMENT (control_v2.proto, D-106): send the
        # last one any answer reported, reading one first if none has yet.
        if (method in _EPOCH_REQUIRED
                and "daemon_epoch" in request.DESCRIPTOR.fields_by_name
                and not request.daemon_epoch):
            if not self._epoch:
                self.get_pipeline()
            request.daemon_epoch = self._epoch
        attempts = 0
        backoff = self.retry.busy_backoff
        while True:
            attempts += 1
            try:
                response = self._transport.call(
                    method, request, timeout=self.retry.attempt_timeout, admin=admin
                )
            except errors.Error:
                raise
            except grpc.RpcError as rpc_error:
                detail = _detail(rpc_error)
                if detail is not None:
                    self._observe_epoch(detail.daemon_epoch)
                translated = _translate_detail(detail, str(rpc_error), request_id)
                if method in ("ApplyPipeline", "ResetResources") and isinstance(translated, errors.ConflictError):
                    translated = errors.PipelineConflictError(str(translated))
                if isinstance(translated, errors.BusyError) and retry_busy and attempts < self.retry.attempts:
                    self._sleep(backoff)
                    backoff *= 2
                    continue
                if isinstance(translated, errors.BusyError):
                    translated.attempts = attempts
                raise translated from rpc_error
            # Requests that need an epoch (Shutdown, ApplyPipeline) must send
            # the one their resources were built under, so remember the last
            # one any answer reported (control_v2.proto: "from any earlier
            # answer").
            epoch = getattr(response, "daemon_epoch", 0)
            if method in _EPOCH_REQUIRED and method != "ApplyTransaction":
                self._check_epoch(epoch, request.daemon_epoch)
            else:
                self._observe_epoch(epoch)
            return response

    # -- desired state -----------------------------------------------------

    def get_pipeline(self, include_resources=False, resources=None, include_metadata=False):
        """The daemon's pipeline and version.

        With `include_resources`, every resource's live entries come back too;
        `resources` names which ones (none means all of them).
        """
        request = v2.GetPipelineRequest()
        request.include_resources = include_resources
        request.include_metadata = include_metadata
        if resources:
            request.resources.extend(resources)
        response = self._call("GetPipeline", request)
        return PipelineSnapshot(response.pipeline, _version(response, include_resources),
                                response.workers, response.metadata if include_metadata else None)

    def validate_pipeline(self, pipeline):
        """The daemon's canonical form of `pipeline`, and what each of its
        modules would promise about its state, by module name (D-180)."""
        request = v2.ValidatePipelineRequest()
        request.pipeline.CopyFrom(pipeline)
        response = self._call("ValidatePipeline", request)
        return response.normalized, dict(response.capabilities)

    def diff_pipeline(self, pipeline):
        request = v2.DiffPipelineRequest()
        request.pipeline.CopyFrom(pipeline)
        response = self._call("DiffPipeline", request)
        return response.diff, _version(response, bool(pipeline.resources))

    def plan_pipeline(self, pipeline):
        request = v2.PlanPipelineRequest()
        request.pipeline.CopyFrom(pipeline)
        response = self._call("PlanPipeline", request)
        return list(response.steps), _version(response, bool(pipeline.resources))

    def apply_pipeline(self, pipeline, expected=None):
        """Applies a pipeline. `expected` is a PipelineVersion to require."""
        request = v2.ApplyPipelineRequest()
        request.pipeline.CopyFrom(pipeline)
        if expected is not None:
            request.expected_generation = expected.generation
            request.daemon_epoch = expected.daemon_epoch
            if expected.resource_generation is not None:
                request.expected_resource_generation = expected.resource_generation
        else:
            snap = self.get_pipeline()
            request.daemon_epoch = snap.version.daemon_epoch
        response = self._call("ApplyPipeline", request, retry_busy=True)
        # A module the apply added or removed changes the resource listing.
        with self._lock:
            self._resources = None
        return response

    # -- transactions ------------------------------------------------------

    def transaction(self, snapshot=False, request_id="", *, expected_generation=None):
        return Transaction(self, snapshot, request_id, expected_generation)

    def get_transaction(self, request_id):
        """What the daemon recorded for `request_id`: `(known, record, epoch)`.

        `known` is False when it has no outcome for that id - outcomes live in
        a bounded window while the daemon runs, so a restarted daemon knows
        none of them - and then `record` is unset. Returning the record alone
        would let an empty record read as "nothing was applied".
        """
        request = v2.GetTransactionRequest()
        request.request_id = request_id
        response = self._call("GetTransaction", request, request_id=request_id)
        return response.known, response.record, response.daemon_epoch

    def read_resource(self, resource, max_entries=0, timeout=None):
        """Yield pages from one committed snapshot, without retry on failure."""
        req = v2.ReadResourceRequest(resource=resource, max_entries=max_entries)
        stream = None
        try:
            stream = self._transport.stream(
                "ReadResource", req, timeout=self.retry.attempt_timeout if timeout is None else timeout)
            for page in stream:
                self._observe_epoch(page.daemon_epoch)
                yield page
        except grpc.RpcError as exc:
            raise _translate(exc) from exc
        finally:
            if hasattr(stream, "cancel"):
                stream.cancel()

    def reset_resources(self, resources, expected_resource_generation=None, daemon_epoch=0,
                        *, wait_for_readers=False):
        """Clear maps; check readers_drained if requesting a post-reset grace period."""
        request = v2.ResetResourcesRequest(resources=resources, daemon_epoch=daemon_epoch,
                                           wait_for_readers=wait_for_readers)
        if expected_resource_generation is not None:
            request.expected_resource_generation = expected_resource_generation
        return self._call("ResetResources", request)

    def resource_status(self):
        return self._call("GetResourceStatus", v2.GetResourceStatusRequest())

    # -- discovery ---------------------------------------------------------

    def resources(self, refresh=False):
        with self._lock:
            if self._resources is None or refresh:
                response = self._call("ListTransactionResources", v2.ListTransactionResourcesRequest())
                self._resources = {
                    r.name: Resource(
                        r.name, r.key_type, r.value_type, r.kind, r.requires_paused_workers,
                        response.daemon_epoch,
                    )
                    for r in response.resources
                }
            return dict(self._resources)

    def resource(self, name):
        with self._lock:
            if self._resources is not None:
                found = self._resources.get(name)
                if found is not None:
                    return found
        found = self.resources().get(name)
        if found is None:
            # One miss re-reads: a listing read before a module was added would
            # miss it, and a name that does exist must not read as a client-side
            # error.
            found = self.resources(refresh=True).get(name)
        if found is None:
            raise errors.InvalidRequestError(f"no resource named {name!r}")
        return found

    def capabilities(self):
        return self._call("GetCapabilities", v2.GetCapabilitiesRequest())

    def system(self, include_resources=False, include_metadata=False):
        """One coherent snapshot: pipeline and placement, capabilities, and
        current resource and memory status."""
        request = v2.GetSystemRequest()
        request.include_resources = include_resources
        request.include_metadata = include_metadata
        return self._call("GetSystem", request)

    def supports(self, rpc):
        """True if the daemon serves the short or full RPC name."""
        rpcs = self.capabilities().rpcs
        return rpc in rpcs or f"bess.pb.v2.Control/{rpc}" in rpcs or f"bess.pb.v2.Admin/{rpc}" in rpcs

    def schema(self):
        return self._call("GetSchema", v2.GetSchemaRequest())

    def metrics(self):
        return list(self._call("ListMetrics", v2.ListMetricsRequest()).samples)

    def invoke_action(self, module, action, arg=None):
        request = v2.InvokeActionRequest()
        request.module = module
        request.action = action
        if arg is not None:
            request.arg.Pack(arg)
        return self._call("InvokeAction", request).result

    # -- administration (the Admin service, D-107) -------------------------

    def import_plugin(self, path):
        request = v2.ImportPluginRequest()
        request.path = path
        return self._call("ImportPlugin", request, admin=True)

    def unload_plugin(self, path):
        request = v2.UnloadPluginRequest()
        request.path = path
        return self._call("UnloadPlugin", request, admin=True)

    def port_status(self, *names):
        return self._call("GetPortStatus", v2.GetPortStatusRequest(names=names), admin=True)

    def packet_pools(self):
        return self._call("GetPacketPools", v2.GetPacketPoolsRequest(), admin=True)

    def set_capture(self, **kwargs):
        """Starts or stops a capture. See `SetCaptureRequest` for the fields."""
        request = v2.SetCaptureRequest(**kwargs)
        return self._call("SetCapture", request, admin=True)

    def pause_workers(self):
        return self._call("PauseWorkers", v2.PauseWorkersRequest(), admin=True)

    def resume_workers(self):
        return self._call("ResumeWorkers", v2.ResumeWorkersRequest(), admin=True)

    def shutdown(self):
        """Asks the daemon to stop: it stops its workers and exits.

        The epoch comes from the last answer (the request needs one), which
        `_call` fills in.
        """
        return self._call("Shutdown", v2.ShutdownRequest(), admin=True)

    def watch_events(self, types=None, timeout=None, from_sequence=0, daemon_epoch=0):
        """Yield events and resume on transport loss within the same epoch."""
        deadline = None if timeout is None else time.monotonic() + timeout
        backoff = self.retry.busy_backoff
        event_types = tuple(types or ())
        while True:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return
            request = v2.WatchEventsRequest(
                types=event_types, from_sequence=from_sequence, daemon_epoch=daemon_epoch)
            stream = None
            try:
                stream = self._transport.stream("WatchEvents", request, timeout=remaining)
                for event in stream:
                    if event.type == "bess.restart":
                        self._observe_epoch(event.daemon_epoch)
                        raise errors.DaemonRestartedError("daemon restarted during event watch")
                    if daemon_epoch:
                        self._check_epoch(event.daemon_epoch, daemon_epoch)
                    daemon_epoch = event.daemon_epoch or daemon_epoch
                    if event.type == "bess.start":
                        from_sequence = event.sequence
                        continue
                    if event.type == "bess.gap":
                        from_sequence = event.gap_to
                    else:
                        from_sequence = event.sequence + 1
                    if event.type != "bess.progress":
                        yield event
            except grpc.RpcError as exc:
                if timeout is not None and exc.code() == grpc.StatusCode.DEADLINE_EXCEEDED:
                    return
                if exc.code() not in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.INTERNAL,
                                      grpc.StatusCode.UNKNOWN, grpc.StatusCode.CANCELLED,
                                      grpc.StatusCode.RESOURCE_EXHAUSTED):
                    raise _translate(exc) from exc
            finally:
                if hasattr(stream, "cancel"):
                    stream.cancel()
            pause = backoff if deadline is None else min(backoff, deadline - time.monotonic())
            if pause > 0:
                self._sleep(pause)
            backoff = min(backoff * 2, 1)

    def watch_counters(self, module, timeout=None, from_sequence=0, daemon_epoch=0):
        """Yields the counter crossings `module` reports, as `CounterCrossing`s.

        `watch_events` narrowed to `COUNTER_THRESHOLD` and to one source, with
        the event's text fields parsed into numbers. Arming is the module's own
        business: a module that watches counters keeps its quota set as one of
        its resources, so a controller arms it by setting that resource in a
        transaction -- `tx.set(client.resource("<name>/quotas"), quotas)` for a
        module that keeps them as a singleton -- and reads it back the same way.
        Discovery names it: `client.resources()` lists what the module has.
        `timeout` is how a watch ends, exactly as for `watch_events`.

        Three things end the watch besides the deadline, each by raising,
        because a controller that misses a crossing has missed a quota:

        * a crossing whose fields do not parse (`ValueError`): the event type
          is a name any producer may register, so a silent skip could hide the
          watched module's own shape changing;
        * a gap in the log (`errors.GapError`): events the daemon no longer
          holds, which may include one of this module's crossings;
        * a restart (`errors.DaemonRestartedError`): everything built from
          earlier events is void.

        After either of the last two, re-read the counters and watch again. The
        daemon's other control events never reach this helper: the request's
        type filter drops them. A worker's ring refusing an event is reported
        as "bess.events_lost", which names the worker rather than a module, so
        a worker-ring loss can drop this module's own crossings without this
        watch saying so -- a controller that must not miss one watches
        `watch_events` directly instead. The watch starts live unless
        `from_sequence` says otherwise.
        """
        for event in self.watch_events(
            types=[COUNTER_THRESHOLD],
            timeout=timeout,
            from_sequence=from_sequence,
            daemon_epoch=daemon_epoch,
        ):
            if event.type == "bess.gap":
                raise errors.GapError(
                    f"bess: the event log dropped events {event.gap_from} to "
                    f"{event.gap_to}, so a crossing of {module!r} may be "
                    f"missing: re-read its counters",
                    module=module,
                    gap_from=event.gap_from,
                    gap_to=event.gap_to,
                )
            if event.type != COUNTER_THRESHOLD or event.source != module:
                continue
            yield _crossing(event)


def _crossing(event):
    """The `CounterCrossing` an event carries, or `ValueError` if it cannot."""

    def field(name, limit):
        text = event.fields.get(name)
        if text is None:
            raise ValueError(
                f"bess: crossing from {event.source!r} has no {name!r} field "
                f"(fields: {dict(event.fields)})"
            )
        # Go's strconv.ParseUint rule and range, so both SDKs accept and reject
        # the same events: ASCII digits only, no sign, no whitespace, no
        # underscores, and inside the field's width. int() alone would take
        # "1_000", " 7 " and "-5" into a uint64, and would take a magnitude Go
        # refuses.
        if not text.isascii() or not text.isdigit():
            raise ValueError(
                f"bess: crossing from {event.source!r} has {name} {text!r}, "
                f"which is not a number"
            )
        value = int(text)
        if value > limit:
            raise ValueError(
                f"bess: crossing from {event.source!r} has {name} {text!r}, "
                f"which is above {limit}"
            )
        return value

    worker = NO_WORKER
    if "worker" in event.fields:
        # Go's CounterCrossing.Worker is an int, so the same bound applies
        # there: a value above it is refused rather than narrowed.
        worker = field("worker", 2**31 - 1)
    return CounterCrossing(
        source=event.source,
        key=field("key", 2**64 - 1),
        value=field("value", 2**64 - 1),
        limit=field("limit", 2**64 - 1),
        worker=worker,
        sequence=event.sequence,
        time_ns=event.time_ns,
    )
