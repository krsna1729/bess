# SPDX-License-Identifier: BSD-3-Clause
"""Run against a built daemon from outside the SDK tree, using its wheel."""

import json
import os
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import grpc
from google.protobuf import descriptor_pool, message_factory

from bess import Client, Encoded, PipelineBuilder, RetryPolicy, TransportError
from bess.client import Transport
from bess.controlv2 import control_v2_pb2 as v2
from bess.controlv2 import control_v2_pb2_grpc as v2grpc

from conformance import Driver


class LostReply(grpc.RpcError):
    def trailing_metadata(self):
        return ()


class DropReply(Transport):
    """Send a real request, then discard or corrupt its acknowledgement."""

    def __init__(self, address, corrupt_frame=False):
        super().__init__(grpc.insecure_channel(address))
        self._drop = True
        self._corrupt_frame = corrupt_frame

    def call(self, method, request, timeout=None, admin=False):
        reply = super().call(method, request, timeout=timeout, admin=admin)
        if method == "ApplyTransaction" and self._drop:
            self._drop = False
            if reply.record.outcome != v2.TransactionRecord.OUTCOME_APPLIED:
                raise AssertionError(reply)
            raise LostReply("dropped applied transaction reply")
        return reply

    def stream(self, method, request, timeout=None, admin=False):
        rpc = super().stream(method, request, timeout=timeout, admin=admin)
        if method == "TransactionChannel" and self._drop:
            self._drop = False
            return DropFrame(rpc, self._corrupt_frame)
        return rpc


class DropFrame:
    def __init__(self, rpc, corrupt):
        self._rpc = rpc
        self._corrupt = corrupt

    def __iter__(self):
        reply = next(self._rpc)  # The real daemon completed the frame.
        self.cancel()
        if self._corrupt:
            # RESOURCE_BUSY looks safe to retry only in a valid refusal. This
            # bogus status masks an applied transaction, whose outcome must
            # remain unknown until the caller asks the daemon.
            return iter((v2.TransactionChannelResponse(
                attempt_id=reply.attempt_id, status_code=-1,
                error=v2.ErrorDetail(code=v2.ErrorDetail.RESOURCE_BUSY)),))
        raise LostReply("dropped transaction frame reply")

    def cancel(self):
        self._rpc.cancel()


class LiveClientTest(unittest.TestCase):
    @contextmanager
    def daemon(self, work, *flags):
        address = f"unix:{work / 'control.sock'}"
        log = work / "bessd.log"
        with log.open("w") as out:
            proc = subprocess.Popen([
                os.environ["BESSD"], "-f", "-logtostderr", "-skip_root_check",
                "--mem_backing=normal", "--buffers=32768", f"--grpc_url={address}",
                "-i", str(work / "bessd.pid"), *flags,
            ], stdout=out, stderr=subprocess.STDOUT)
            try:
                with grpc.insecure_channel(address) as channel:
                    ready = grpc.channel_ready_future(channel)
                    deadline = time.monotonic() + 15
                    while proc.poll() is None and time.monotonic() < deadline:
                        try:
                            ready.result(timeout=0.1)
                            break
                        except grpc.FutureTimeoutError:
                            continue
                    else:
                        self.fail(f"bessd did not start:\n{log.read_text()}")
                yield address
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    rc = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    self.fail(f"bessd did not stop:\n{log.read_text()}")
                self.assertEqual(0, rc, log.read_text())

    def source(self, client):
        pool = descriptor_pool.DescriptorPool()
        for file in client.schema().descriptors.file:
            pool.Add(file)
        pipeline = PipelineBuilder().module("src", "Source").module("sink", "Sink")
        pipeline.connect("src", "sink")
        client.apply_pipeline(pipeline.build())
        resource = client.resource("src/settings")
        settings = message_factory.GetMessageClass(pool.FindMessageTypeByName(resource.value_type))
        return resource, settings

    def test_lost_unary_reply_and_restart(self):
        with tempfile.TemporaryDirectory(prefix="bess-py-") as tmp:
            work = Path(tmp)
            with self.daemon(work) as address, Client(transport=DropReply(address)) as client:
                resource, settings = self.source(client)
                tx = client.transaction(snapshot=False).set(resource, settings(pkt_size=96, burst=0))
                replay = tx.commit()
                request_id = tx.request_id
                known, record, epoch = client.get_transaction(request_id)
                self.assertTrue(known)
                self.assertEqual(v2.TransactionRecord.OUTCOME_APPLIED, record.outcome)
                self.assertEqual(request_id, record.request_id)
                self.assertIs(replay, tx.commit())
                self.assertTrue(replay.replayed)
                self.assertEqual(record.generation, replay.generation)
                snapshot = client.get_pipeline(include_resources=True, resources=[resource.name])
                contents, = snapshot.pipeline.resources
                entry, = contents.entries
                self.assertTrue(entry.value.Unpack(value := settings()))
                self.assertEqual(96, value.pkt_size)
            with self.daemon(work) as address, Client(address) as restarted:
                known, record, new_epoch = restarted.get_transaction(request_id)
                self.assertFalse(known)
                self.assertNotEqual(epoch, new_epoch)
                self.assertEqual(v2.TransactionRecord.OUTCOME_UNSPECIFIED, record.outcome)

    def test_stream_recovers_after_lost_frame_and_serves_parallel_callers(self):
        with tempfile.TemporaryDirectory(prefix="bess-py-") as tmp, self.daemon(Path(tmp)) as address:
            with Client(transport=DropReply(address), transaction_streams=2) as client:
                resource, settings = self.source(client)
                tx = client.transaction(snapshot=False).set_encoded(
                    resource, Encoded(settings(pkt_size=96).SerializeToString()))
                replay = tx.commit()
                known, record, _ = client.get_transaction(tx.request_id)
                self.assertTrue(known)
                self.assertEqual(v2.TransactionRecord.OUTCOME_APPLIED, record.outcome)
                self.assertIs(replay, tx.commit())
                self.assertTrue(replay.replayed)
                self.assertEqual(record.generation, replay.generation)

                def commit(size):
                    tx = client.transaction(snapshot=False).set(resource, settings(pkt_size=size))
                    applied = tx.commit()
                    self.assertEqual(tx.request_id, applied.record.request_id)
                    self.assertFalse(applied.replayed)
                    return applied.generation

                with ThreadPoolExecutor(max_workers=2) as workers:
                    generations = list(workers.map(commit, (97, 98, 99, 100)))
                self.assertEqual(list(range(record.generation + 1, record.generation + 5)),
                                 sorted(generations))

    def test_malformed_busy_acknowledgement_is_not_retried(self):
        with tempfile.TemporaryDirectory(prefix="bess-py-") as tmp, self.daemon(Path(tmp)) as address:
            with Client(transport=DropReply(address, corrupt_frame=True),
                        transaction_streams=1, retry=RetryPolicy(attempts=1)) as client:
                resource, settings = self.source(client)
                tx = client.transaction(snapshot=False).set(resource, settings(pkt_size=96))
                with self.assertRaises(TransportError) as err:
                    tx.commit()
                known, record, _ = client.get_transaction(err.exception.request_id)
                self.assertTrue(known)
                self.assertEqual(v2.TransactionRecord.OUTCOME_APPLIED, record.outcome)

    def test_shared_sdk_conformance(self):
        cases = Path(__file__).resolve().parents[2] / "conformance" / "cases.json"
        plugin = f"--modules={os.environ['BESS_SCOPE_PLUGIN_DIR']}"
        with tempfile.TemporaryDirectory(prefix="bess-py-") as tmp, self.daemon(Path(tmp), plugin) as address:
            with (Client(address) as client, Client(address, transaction_streams=1) as streams,
                  grpc.insecure_channel(address) as channel):
                driver = Driver(self, client, streams, v2grpc.ControlStub(channel), "em/rules")
                arg = driver.message("bess.pb.ExactMatchArg", {
                    "fields": [{"offset": 26, "num_bytes": 4}, {"offset": 30, "num_bytes": 4}],
                })
                setting = driver.message("bess.pb.ExactMatchSettings", {"default_gate": 3})
                installed = PipelineBuilder().module("em", "ExactMatch", arg).setting("em/settings", setting)
                client.apply_pipeline(installed.build())
                for case in json.loads(cases.read_text())["cases"]:
                    driver.run(case)


if __name__ == "__main__":
    unittest.main()
