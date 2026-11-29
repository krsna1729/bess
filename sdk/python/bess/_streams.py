# SPDX-License-Identifier: BSD-3-Clause
"""Lease persistent transaction streams, one outstanding frame per stream."""

import itertools
import queue
import threading
import time

import grpc

from .controlv2 import control_v2_pb2 as v2
from .errors import TransportError


_MAX_GRPC_STATUS = grpc.StatusCode.UNAUTHENTICATED.value[0]


def _valid_error(reply):
    return 0 < reply.status_code <= _MAX_GRPC_STATUS and reply.HasField("error")


class _Stream:
    def __init__(self, transport):
        self._requests = queue.SimpleQueue()
        self._responses = queue.Queue(maxsize=1)
        self._rpc = transport.stream("TransactionChannel", self._frames())
        threading.Thread(target=self._read, daemon=True).start()

    def _frames(self):
        while (frame := self._requests.get()) is not None:
            yield frame

    def _read(self):
        try:
            for reply in self._rpc:
                self._responses.put_nowait(reply)
        except grpc.RpcError:
            pass  # No acknowledgement: the outcome of a sent frame is unknown.
        except queue.Full:
            self._rpc.cancel()  # unsolicited second acknowledgement
        finally:
            try:
                self._responses.put_nowait(None)
            except queue.Full:
                pass

    def call(self, frame, timeout):
        self._requests.put(frame)
        try:
            return self._responses.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        self._rpc.cancel()
        self._requests.put(None)


class StreamPool:
    def __init__(self, transport, count):
        self._transport = transport
        self._available = [None] * count
        self._active = set()
        self._changed = threading.Condition()
        self._attempt_ids = itertools.count(1)
        self._closed = False

    def call(self, tx, timeout):
        deadline = time.monotonic() + timeout
        with self._changed:
            if not self._changed.wait_for(lambda: self._available or self._closed, timeout):
                raise TransportError("timed out waiting for a transaction stream", tx.request_id)
            if self._closed:
                raise TransportError("transaction streams are closed", tx.request_id)
            attempt_id = next(self._attempt_ids)
            stream = self._available.pop()
            if stream is None:
                try:
                    stream = _Stream(self._transport)
                except grpc.RpcError as exc:
                    self._available.append(None)
                    self._changed.notify()
                    raise TransportError(str(exc), tx.request_id) from exc
            self._active.add(stream)
        reusable = False
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError("timed out before sending transaction frame", tx.request_id)
            frame = v2.TransactionChannelRequest(
                attempt_id=attempt_id, transactions=[tx], timeout_ns=max(1, int(remaining * 1e9))
            )
            reply = stream.call(frame, remaining)
            if reply is None or reply.attempt_id != attempt_id:
                raise TransportError("no matching transaction acknowledgement", tx.request_id)
            if reply.status_code:
                if reply.results or not _valid_error(reply):
                    raise TransportError("invalid transaction frame refusal", tx.request_id)
            elif len(reply.results) != 1 or reply.HasField("error"):
                raise TransportError("invalid transaction acknowledgement frame", tx.request_id)
            if reply.results:
                result = reply.results[0]
                if result.status_code:
                    valid = _valid_error(result)
                else:
                    valid = (result.HasField("transaction") and
                             result.transaction.record.request_id == tx.request_id and
                             result.transaction.daemon_epoch == tx.daemon_epoch)
                if not valid:
                    raise TransportError("invalid transaction acknowledgement result", tx.request_id)
            reusable = True
            return reply
        finally:
            with self._changed:
                self._active.remove(stream)
                if not self._closed:
                    if not reusable:
                        stream.close()
                    self._available.append(stream if reusable else None)
                    self._changed.notify()

    def close(self):
        with self._changed:
            if self._closed:
                return
            self._closed = True
            for stream in itertools.chain(self._available, self._active):
                if stream is not None:
                    stream.close()
            self._available.clear()
            self._changed.notify_all()
