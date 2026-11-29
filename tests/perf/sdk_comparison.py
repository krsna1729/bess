# SPDX-License-Identifier: BSD-3-Clause
"""Run matched C++, Go and installed Python SDK workloads on a disposable daemon."""

import argparse
import base64
import itertools
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import grpc
from google.protobuf import descriptor_pool, json_format, message_factory

from bess import Client, PipelineBuilder
from bess.controlv2 import control_v2_pb2 as pb

RESOURCE = "sdk_compare/rules"


def messages(client):
    pool = descriptor_pool.DescriptorPool()
    for file in client.schema().descriptors.file:
        pool.Add(file)

    def make(name, fields):
        cls = message_factory.GetMessageClass(pool.FindMessageTypeByName(name))
        return json_format.ParseDict(fields, cls())

    return make


def key(make, typ, lane):
    wire = base64.b64encode(bytes((11, 0, 0, lane + 1))).decode()
    return make(typ, {"fields": [{"value_bin": wire}]})


def setup(client):
    make = messages(client)
    arg = make("bess.pb.ExactMatchArg", {"fields": [{"offset": 26, "num_bytes": 4}]})
    graph = PipelineBuilder().module("sdk_compare", "ExactMatch", arg)
    graph.module("sink", "Sink").connect("sdk_compare", "sink", ogate=1)
    graph.connect("sdk_compare", "sink", ogate=2)
    for lane in range(8):
        graph.entry(RESOURCE, key(make, "bess.pb.ExactMatchRuleKey", lane),
                    make("bess.pb.ExactMatchRuleValue", {"gate": 2}))
    client.apply_pipeline(graph.build())


def measure(address, mode, count):
    if mode not in ("build", "unary", "stream") or not 2 <= count <= 1_000_000 or count % 2:
        raise ValueError("expected build|unary|stream and an even count in 2..1000000")
    local = mode == "build"
    with Client(address, transaction_streams=int(mode == "stream")) as client:
        resource = client.resource(RESOURCE)
        make = messages(client)
        rule = key(make, resource.key_type, 0)
        values = [make(resource.value_type, {"gate": gate}) for gate in (1, 2)]

        def build(i):
            return client.transaction().upsert(resource, rule, values[i % 2])

        def verify(tx, receipt):
            record = receipt.record
            if (receipt.replayed or receipt.daemon_epoch != resource.daemon_epoch
                    or record.request_id != tx.request_id
                    or record.outcome != pb.TransactionRecord.OUTCOME_APPLIED
                    or len(record.ops) != 1 or record.ops[0].status != pb.TransactionOpResult.STATUS_APPLIED):
                raise RuntimeError(f"unexpected receipt for {tx.request_id}")

        for i in range(32):
            tx = build(i)
            if not local:
                verify(tx, tx.commit())
        latency = [] if local else [0] * count
        clock = time.perf_counter_ns
        start = clock()
        if local:
            for i in range(count):
                build(i)
        else:
            for i in range(count):
                before = clock()
                tx = build(i)
                receipt = tx.commit()
                latency[i] = clock() - before
                verify(tx, receipt)
        wall = clock() - start
        latency.sort()
        return dict(count=count, wall_ns=wall, frames=count if mode == "stream" else 0,
                    p50_ns=0 if local else latency[(count * 50 + 99) // 100 - 1],
                    p99_ns=0 if local else latency[(count * 99 + 99) // 100 - 1])


def run(args):
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOMAXPROCS="1", GOGC="100")
    commands = {
        "cpp": [str(Path(args.cpp).resolve())],
        "go": [str(Path(args.go).resolve()), "-test.run=^TestSDKComparison$"],
        "python": [sys.executable, str(Path(__file__).resolve()), "--measure"],
    }

    def one(language, mode, count):
        cmd = commands[language]
        call_env = env
        if language == "go":
            call_env = dict(env, SDK_COMPARE_ADDR=address, SDK_COMPARE_MODE=mode, SDK_COMPARE_COUNT=str(count))
        else:
            cmd = [*cmd, address, mode, str(count)]
        output = subprocess.run(["taskset", "-c", str(args.client_cpu), *cmd], env=call_env,
                                cwd=work, stdout=subprocess.PIPE, text=True, timeout=100)
        if output.returncode:
            raise RuntimeError(f"{language} {mode}: {output.stdout}")
        prefix = "SDK_COMPARE " if language == "go" else "{"
        line, = (line for line in output.stdout.splitlines() if line.startswith(prefix))
        result = json.loads(line.removeprefix("SDK_COMPARE "))
        if result["count"] != count or result["wall_ns"] <= 0:
            raise RuntimeError(f"invalid result: {result}")
        return dict(language=language, mode=mode, **result)

    rows = []
    with tempfile.TemporaryDirectory(prefix="sdk-", dir=workdir) as scratch:
        work = Path(scratch)
        socket = work / "c.sock"
        if len(os.fsencode(socket)) >= 108:
            raise ValueError("benchmark Unix socket path is too long; use a shorter --workdir")
        address = f"unix:{socket}"
        log = work / "bessd.log"
        with log.open("w") as out:
            daemon = subprocess.Popen([
                "taskset", "-c", str(args.daemon_cpu), str(Path(args.daemon).resolve()),
                "-f", "-logtostderr", "-skip_root_check", "--mem_backing=normal", "--buffers=32768",
                "--mem_limit_mb=512", f"--grpc_url={address}", f"--control_cpus={args.daemon_cpu}",
                "-i", str(work / "bessd.pid"),
            ], cwd=work, stdout=out, stderr=subprocess.STDOUT)
            try:
                with grpc.insecure_channel(address) as channel:
                    grpc.channel_ready_future(channel).result(timeout=10)
                with Client(address) as client:
                    setup(client)
                # Forward and reverse every permutation, including the Go pair.
                orders = list(itertools.permutations(commands))
                for r in range(args.rounds):
                    modes = ("build", "unary", "stream") if r % 2 == 0 else ("stream", "unary", "build")
                    for mode in modes:
                        for language in orders[r % len(orders)]:
                            n = args.build_count if mode == "build" else args.count
                            rows.append(dict(round=r + 1, **one(language, mode, n)))
                    pair = ("parallel-single", "parallel-batch")
                    for mode in pair if r % 2 == 0 else reversed(pair):
                        rows.append(dict(round=r + 1, **one("go", mode, args.count)))
            except Exception:
                print(log.read_text(), file=sys.stderr)
                raise
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                try:
                    rc = daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                    raise
                if rc:
                    raise RuntimeError(f"bessd exited with {rc}:\n{log.read_text()}")
    print(json.dumps(dict(host=platform.platform(), python=platform.python_version(),
                          grpc=grpc.__version__, client_cpu=args.client_cpu, daemon_cpu=args.daemon_cpu,
                          load_average=os.getloadavg(), rows=rows), indent=2))


def main():
    if sys.argv[1:2] == ["--measure"]:
        address, mode, count = sys.argv[2:]
        print(json.dumps(measure(address, mode, int(count))))
        return
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("daemon", "cpp", "go"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--client-cpu", type=int, required=True)
    p.add_argument("--daemon-cpu", type=int, required=True)
    p.add_argument("--workdir", default=os.environ.get("TMPDIR", "build/run"))
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--count", type=int, default=512)
    p.add_argument("--build-count", type=int, default=32768)
    args = p.parse_args()
    if (not 1 <= args.rounds <= 10 or not 16 <= args.count <= 65536 or args.count % 16
            or not 2 <= args.build_count <= 1_000_000 or args.build_count % 2):
        p.error("need 1..10 rounds, count in 16..65536 divisible by 16, and even build count in 2..1000000")
    if args.client_cpu == args.daemon_cpu:
        p.error("use separate physical cores for client and daemon")
    run(args)


if __name__ == "__main__":
    main()
