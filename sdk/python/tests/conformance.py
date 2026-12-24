# SPDX-License-Identifier: BSD-3-Clause
"""Run the same live SDK contracts as the Go and C++ drivers."""

from contextlib import closing

from google.protobuf import descriptor_pool, json_format, message_factory

from bess import ConflictError, Error, InvalidRequestError, PipelineBuilder
from bess import PipelineConflictError, PipelineSnapshot, PipelineVersion, RejectedError
from bess import ScopeObject
from bess.controlv2 import control_v2_pb2 as v2


ERRORS = {
    "invalid_request": InvalidRequestError,
    "conflict": ConflictError,
    "pipeline_conflict": PipelineConflictError,
    "rejected": RejectedError,
}


class Driver:
    def __init__(self, test, client, streams, control, resource):
        self.test, self.client, self.streams = test, client, streams
        self.control, self.resource = control, resource
        schema = client.schema()
        self.pool = descriptor_pool.DescriptorPool()
        for file in schema.descriptors.file:
            self.pool.Add(file)
        self.classes = {cls.name: cls for cls in schema.module_classes}

    def message(self, name, fields):
        cls = message_factory.GetMessageClass(self.pool.FindMessageTypeByName(name))
        return json_format.ParseDict(fields, cls(), descriptor_pool=self.pool)

    def vary(self, name):
        if name == "$resource":
            return self.resource
        if name == "$module" or name.startswith("$module/"):
            return self.resource.split("/", 1)[0] + name[len("$module"):]
        return name

    def expect(self, spec, call):
        want = spec.get("want_error")
        try:
            result = call()
        except Error as exc:
            if want is None:
                raise
            self.test.assertIs(type(exc), ERRORS[want], str(exc))
            if "want_failed_ops" in spec:
                self.test.assertEqual(spec["want_failed_ops"], [op.index for op in exc.failures])
            return None
        self.test.assertIsNone(want, f"succeeded, expected {want}")
        return result

    def run(self, case):
        self.commits, self.pipelines, self.watches = {}, {}, {}
        for index, step in enumerate(case["steps"]):
            with self.test.subTest(case=case["name"], step=index, operation=step["do"]):
                self.step(step)

    def step(self, s):
        kind = s["do"]
        if kind == "capabilities":
            caps = self.client.capabilities()
            self.test.assertTrue(caps.daemon_version and caps.plugin_api_version and caps.daemon_epoch)
            for field, actual in (("want_rpcs", caps.rpcs), ("want_classes", caps.module_classes),
                                  ("want_resources", [r.name for r in caps.resources])):
                for name in s.get(field, []):
                    self.test.assertIn(self.vary(name), actual)
        elif kind == "system":
            system = self.client.system(include_resources=True, include_metadata=True)
            self.test.assertTrue(system.daemon_version and system.daemon_epoch)
            self.test.assertIsNotNone(system.pipeline)
            self.test.assertEqual(system.daemon_epoch, system.capabilities.daemon_epoch)
            self.test.assertEqual(system.daemon_epoch, system.status.daemon_epoch)
            self.test.assertTrue(system.HasField("metadata"))
            self.test.assertIn("bess.pb.v2.Control/GetSystem", system.capabilities.rpcs)
        elif kind == "supports":
            self.test.assertEqual(s["want"], self.client.supports(s["rpc"]))
        elif kind == "metrics":
            self.test.assertTrue(self.client.metrics())
        elif kind == "schema":
            self.pool.FindMessageTypeByName(self.classes[s["class"]].init_arg_type)
        elif kind == "resource":
            self.expect(s, lambda: self.client.resource(self.vary(s["name"])))
        elif kind == "watch":
            self.watches[s["as"]] = s["types"]
        elif kind == "event":
            applied = self.commits[s["of"]]
            # Read the retained history, not a racy live subscription.
            with closing(self.client.watch_events(self.watches[s["watch"]], timeout=5,
                                                  from_sequence=1)) as events:
                event = next((e for e in events if e.fields.get("request_id") ==
                              applied.record.request_id), None)
            self.test.assertIsNotNone(event)
            self.test.assertEqual(applied.generation, event.generation)
            for key, value in s.get("want_fields", {}).items():
                self.test.assertEqual(value, event.fields[key])
        elif kind == "commit":
            self.commit(s)
        elif kind == "transaction_channel":
            self.transaction_channel(s)
        elif kind == "transaction_status":
            rid = self.commits[s["of"]].record.request_id if "of" in s else s["request_id"]
            known, record, _ = self.client.get_transaction(rid)
            self.test.assertEqual(s["want_known"], known)
            if "want_outcome" in s:
                self.test.assertEqual(s["want_outcome"], v2.TransactionRecord.Outcome.Name(record.outcome))
        elif kind == "pipeline":
            self.pipeline(s)
        elif kind == "action":
            typ = s.get("arg_type") or next(a.arg_type for a in self.classes[s["class"]].actions
                                           if a.name == s["action"])
            arg = self.message(typ, s["arg"])
            result = self.expect(s, lambda: self.client.invoke_action(
                self.vary(s["module"]), s["action"], arg))
            if "want_answer" in s:
                result_type = result.TypeName()
                want = self.message(result_type, s["want_answer"])
                got = self.message(result_type, {})
                self.test.assertTrue(result.Unpack(got))
                self.test.assertEqual(want, got)
        elif kind == "resource_pages":
            name = self.vary(s["name"])
            pages = list(self.client.read_resource(name, max_entries=1))
            self.test.assertEqual(s["want_entries"], sum(len(p.entries) for p in pages))
            self.test.assertTrue(all(p.resource == name and len(p.entries) <= 1 for p in pages))
            self.test.assertLessEqual(len({(p.daemon_epoch, p.resource_generation) for p in pages}), 1)
        elif kind == "resource_reset":
            snapshot = self.pipelines[s["at_version_of"]].version if "at_version_of" in s else None
            result = self.expect(s, lambda: self.client.reset_resources(
                [self.vary(s["name"])], None if snapshot is None else snapshot.resource_generation))
            if result is not None:
                self.test.assertEqual(s["want_removed"], result.removed)
        elif kind == "resource_status":
            rows = {r.name: r.live for r in self.client.resource_status().resources}
            self.test.assertEqual(s["want_entries"], rows[self.vary(s["name"])])
        else:
            self.test.fail(f"unknown shared operation: {kind}")

    def decode_op(self, client, op, name):
        resource = client.resource(self.vary(op.get("resource", name)))
        key = self.message(resource.value_type if op.get("key_as_value") else resource.key_type,
                           op["key"])
        value = self.message(resource.value_type, op["value"]) if "value" in op else None
        return resource, key, value

    def transaction_channel(self, s):
        epoch = self.client.capabilities().daemon_epoch
        frame = v2.TransactionChannelRequest(attempt_id=37)
        requests = {}
        for tx in s["transactions"]:
            if "replay_of" in tx:
                frame.transactions.append(requests[tx["replay_of"]])
                continue
            req = frame.transactions.add(request_id=tx["id"], daemon_epoch=epoch)
            requests[tx["id"]] = req
            for input_op in tx["ops"]:
                resource, key, value = self.decode_op(self.client, input_op, s["name"])
                op = req.ops.add(resource=resource.name)
                op.key.Pack(key)
                op.value.Pack(value)
        reply, = self.control.TransactionChannel(iter([frame]), timeout=5)
        self.test.assertEqual(frame.attempt_id, reply.attempt_id)
        self.test.assertEqual(0, reply.status_code)
        self.test.assertEqual(len(frame.transactions), len(reply.results))
        for req, want, result in zip(frame.transactions, s["transactions"], reply.results):
            self.test.assertEqual(0, result.status_code)
            self.test.assertTrue(result.HasField("transaction"))
            ack = result.transaction
            self.test.assertEqual(req.request_id, ack.record.request_id)
            self.test.assertEqual(epoch, ack.daemon_epoch)
            self.test.assertEqual(want["want_outcome"], v2.TransactionRecord.Outcome.Name(ack.record.outcome))
            self.test.assertEqual("replay_of" in want, ack.replayed)
            if "want_generation_delta" in want:
                first = reply.results[0].transaction.record.generation
                self.test.assertEqual(first + want["want_generation_delta"], ack.record.generation)
            known, record, _ = self.client.get_transaction(req.request_id)
            self.test.assertTrue(known)
            self.test.assertEqual(ack.record, record)

    def commit(self, s):
        client = self.streams if s.get("stream") else self.client
        rid = self.commits[s["request_id_of"]].record.request_id if "request_id_of" in s else ""
        expected = (self.commits[s["expected_generation_of"]].generation + s.get("generation_delta", 0)
                    if "expected_generation_of" in s else None)
        tx = client.transaction(request_id=rid, expected_generation=expected)
        for op in s["ops"]:
            resource, key, value = self.decode_op(client, op, self.resource)
            objects = [
                ScopeObject(r, k, v, erase=v is None)
                for r, k, v in (self.decode_op(client, entry, self.resource)
                                for entry in op.get("objects", []))
            ]
            if op["op"] == "replace_scope":
                self.expect(op, lambda: tx.replace_scope(resource, key, value, *objects))
            elif op["op"] == "erase_scope":
                self.expect(op, lambda: tx.erase_scope(resource, key, *objects))
            elif op["op"] == "upsert":
                self.expect(op, lambda: tx.upsert(resource, key, value))
            else:
                self.test.assertEqual("erase", op["op"])
                self.expect(op, lambda: tx.erase(resource, key))
        mode = (v2.ApplyTransactionRequest.CONSISTENCY_SCOPE_SNAPSHOT if s.get("snapshot") else None)
        result = self.expect(s, lambda: tx.commit(mode))
        if result is None:
            return
        if "want_visibility" in s:
            self.test.assertEqual(s["want_visibility"],
                                  v2.TransactionRecord.Visibility.Name(result.record.visibility))
        self.test.assertEqual(s.get("want_replayed", False), result.replayed)
        if "want_generation_of" in s:
            self.test.assertEqual(self.commits[s["want_generation_of"]].generation, result.generation)
        if "as" in s:
            self.commits[s["as"]] = result

    def entries(self, pipeline, name, specs):
        module, table = name.split("/", 1)
        cls = self.classes[next(m.mclass for m in pipeline.modules if m.name == module)]
        schema = next(r for r in cls.resources if r.table == table)
        for spec in specs:
            value = self.message(schema.value_type, spec["value"])
            key = self.message(schema.key_type, spec["key"]) if "key" in spec else None
            yield key, value

    def pipeline(self, s):
        names = [self.vary(name) for name in s.get("with_resources", [])]
        snap = (self.pipelines[s["base"]] if "base" in s else
                self.client.get_pipeline(include_resources="with_resources" in s, resources=names))
        for name, entries in s.get("want_resources", {}).items():
            name = self.vary(name)
            want = list(self.entries(snap.pipeline, name, entries))
            actual = next(r.entries for r in snap.pipeline.resources if r.name == name)
            self.test.assertEqual(len(want), len(actual))
            used = set()
            for key, value in want:
                for i, entry in enumerate(actual):
                    if i in used or not entry.value.Unpack(got_value := type(value)()) or value != got_value:
                        continue
                    if key is not None and (not entry.key.Unpack(got_key := type(key)()) or key != got_key):
                        continue
                    used.add(i)
                    break
                else:
                    self.test.fail(f"{name} is missing {key}: {value}")
        if not any(k in s for k in ("base", "add", "chain", "remove", "resources")):
            if "as" in s:
                self.pipelines[s["as"]] = snap
            return
        builder = PipelineBuilder(snap.pipeline)
        for name, cls, *arg in s.get("add", []):
            builder.module(name, cls, self.message(self.classes[cls].init_arg_type, arg[0]) if arg else None)
        builder.chain(*s.get("chain", []))
        for name in s.get("remove", []):
            builder.remove(name)
        p = builder.build()
        if "resources" in s:
            for name, entries in s["resources"].items():
                name = self.vary(name)
                for i in range(len(p.resources) - 1, -1, -1):
                    if p.resources[i].name == name:
                        del p.resources[i]
                planned = PipelineBuilder(p).resource(name)
                for key, value in self.entries(p, name, entries):
                    if key is None:
                        planned.setting(name, value)
                    else:
                        planned.entry(name, key, value)
                p = planned.build()
        if s.get("plan"):
            steps, version = self.client.plan_pipeline(p)
            self.test.assertTrue(steps)
            self.test.assertEqual(self.pipelines[s["want_plan_version_of"]].version, version)
        if "want_changes" in s:
            diff, _ = self.client.diff_pipeline(p)
            self.test.assertEqual(s["want_changes"], len(diff.changes))
        expected = self.pipelines[s["at_version_of"]].version if "at_version_of" in s else None
        result = self.expect(s, lambda: self.client.apply_pipeline(p, expected))
        if result is None:
            return
        if "want_generation_of" in s:
            self.test.assertEqual(self.pipelines[s["want_generation_of"]].version.generation, result.generation)
        if "want_resource_generation_of" in s:
            self.test.assertEqual(self.pipelines[s["want_resource_generation_of"]].version.resource_generation,
                                  result.resource_generation)
        if "want_resource_ops" in s:
            self.test.assertEqual(s["want_resource_ops"], result.resource_ops)
        if "as" in s:
            version = PipelineVersion(result.generation, result.daemon_epoch,
                                      result.resource_generation if p.resources else None)
            self.pipelines[s["as"]] = PipelineSnapshot(p, version)
