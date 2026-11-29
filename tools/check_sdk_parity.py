# SPDX-License-Identifier: BSD-3-Clause
"""Fail when a v2 RPC or public SDK facade method has no parity decision."""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LANGUAGES = ("C++", "Go", "Python")
CLASSES = ("Client", "Transaction", "PipelineBuilder")


def rpc_names(proto):
    services = re.findall(r"^service (\w+) \{(.*?)^\}", proto, re.M | re.S)
    return {f"{service}.{rpc}" for service, body in services for rpc in re.findall(r"\brpc (\w+)\(", body)}


def cpp_methods(header):
    # The installed facade uses one public section per class. Strip comments,
    # but retain line structure so inline bodies cannot look like declarations.
    header = re.sub(r"//[^\n]*|/\*.*?\*/", "", header, flags=re.S)
    for cls in CLASSES:
        public, = re.findall(rf"^class {cls} \{{\s*public:(.*?)(?=^ private:|^\}};)", header, re.M | re.S)
        for name in re.findall(r"^  (?=\S)[^\n;={}]*?\b(\w+)\(", public, re.M):
            yield f"{cls}.{name}"


def go_methods(sources):
    for source in sources:
        for cls, name in re.findall(r"^func (?:\(\w+ \*?(\w+)\) )?([A-Z]\w*)\(", source, re.M):
            if not cls or cls in CLASSES:
                yield f"{cls}.{name}" if cls else name


def python_methods(sources):
    methods = set()
    parameters = set()
    for source in sources:
        for cls in ast.parse(source).body:
            if not isinstance(cls, ast.ClassDef) or cls.name not in CLASSES:
                continue
            for node in cls.body:
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if node.name.startswith("_") and node.name != "__init__":
                    continue
                name = f"{cls.name}.{node.name}"
                methods.add(name)
                for param in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                    if param.arg not in ("self", "cls"):
                        parameters.add(f"{name}:{param.arg}")
    return methods, parameters


def violations(manifest, inventory, python_parameters, rpcs, steps):
    covered = [set(), set(), set()]
    assigned = [set(), set(), set()]
    features = set()
    for line_no, line in enumerate(manifest.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        cols = [field.strip() for field in line.split("|")]
        if len(cols) != 6:
            yield f"line {line_no}: expected six columns"
            continue
        feature, cpp, go, python, step, reason = cols
        entries = (cpp, go, python)
        if feature in features or not re.fullmatch(r"(?:Control|Admin|sdk)\.\w+", feature):
            yield f"line {line_no}: duplicate or invalid capability {feature!r}"
        features.add(feature)
        if not all(entries) or all(entry == "-" for entry in entries):
            yield f"{feature}: list an entry point or '-' for each SDK, and implement at least one"
        if ("-" in entries or not step) != bool(reason):
            yield f"{feature}: justify each SDK exemption or absence of a shared step"
        if step and step not in steps:
            yield f"{feature}: no shared conformance step {step!r}"
        for i, (language, entry) in enumerate(zip(LANGUAGES, entries, strict=True)):
            if entry == "-":
                continue
            for name in entry.split(","):
                method = name.partition(":")[0]
                if name in assigned[i]:
                    yield f"{feature}: duplicate {language} entry point {name}"
                assigned[i].add(name)
                if method not in inventory[i] or (method != name and (i != 2 or name not in python_parameters)):
                    yield f"{feature}: missing {language} entry point {name}"
                covered[i].add(method)
    manifest_rpcs = {name for name in features if not name.startswith("sdk.")}
    for rpc in sorted(rpcs - manifest_rpcs):
        yield f"RPC {rpc} has no parity decision"
    for rpc in sorted(manifest_rpcs - rpcs):
        yield f"parity decision names nonexistent RPC {rpc}"
    for language, actual, listed in zip(LANGUAGES, inventory, covered, strict=True):
        for name in sorted(actual - listed):
            yield f"{language} {name} has no parity decision"


def check(root):
    def read(path):
        return (root / path).read_text()

    python, parameters = python_methods(read(f"sdk/python/bess/{file}.py") for file in ("client", "pipeline"))
    go = go_methods(p.read_text() for p in (root / "sdk/go/bess").glob("*.go") if not p.name.endswith("_test.go"))
    cpp = cpp_methods(read("sdk/cpp/include/bess/sdk/client.h"))
    cases = json.loads(read("sdk/conformance/cases.json"))["cases"]
    return list(violations(read("sdk/conformance/parity.tsv"), (set(cpp), set(go), python), parameters,
                           rpc_names(read("protobuf/control_v2.proto")),
                           {step["do"] for case in cases for step in case["steps"]}))


if __name__ == "__main__":
    problems = check(ROOT)
    if problems:
        raise SystemExit("SDK parity gate failed:\n  " + "\n  ".join(problems))
    print("SDK parity inventory matches all three facades and v2 RPCs")
