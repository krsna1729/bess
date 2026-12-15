#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Unit tests for tools/bench_commit.sh with synthetic git commits and stubs."""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools" / "bench_commit.sh"


class BenchCommitTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "bess"
        self.repo.mkdir()
        git_config = self.root / "gitconfig"
        git_config.write_text("")
        self.git_env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.git_env.update({
            "GIT_CONFIG_GLOBAL": str(git_config),
            "GIT_CONFIG_NOSYSTEM": "1",
        })
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        (self.repo / "deps").mkdir()
        (self.repo / "tools").mkdir()
        (self.repo / "deps" / "dpdk-patches").mkdir()
        (self.repo / "deps" / "dpdk-patches" / ".gitkeep").write_text("")
        (self.repo / "tools" / "bootstrap_dpdk.py").write_text("pass\n")
        (self.repo / "deps" / "dpdk.json").write_text('{"version": "old"}\n')
        self.git("add", ".")
        self.git("commit", "-qm", "old pin")
        self.old = self.git("rev-parse", "HEAD").stdout.strip()
        (self.repo / "deps" / "dpdk.json").write_text('{"version": "new"}\n')
        self.git("commit", "-qam", "new pin")
        self.new = self.git("rev-parse", "HEAD").stdout.strip()

        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "commands.log"
        self.log.write_text("")
        self.stub("python3", """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$LOG"
case "$1" in
  *bootstrap_dpdk.py)
    variant=
    while [ $# -gt 0 ]; do
      case "$1" in --variant) variant=$2; shift 2;; *) shift;; esac
    done
    echo "${RUN_DIR}/pc-${variant}/lib/pkgconfig"
    ;;
esac
""")
        self.stub("pkg-config", """#!/usr/bin/env bash
echo "${RUN_DIR}/dpdk-lib"
""")
        self.run_dir = self.root / "run"
        self.run_dir.mkdir()
        self.profile = self.root / "profile.py"
        self.profile.write_text("")
        self.tool = self.root / "bench_trend.py"
        self.tool.write_text("")
        self.env = self.git_env.copy()
        self.env.update({
            "PATH": f"{self.bin}:{self.env['PATH']}",
            "GITHUB_WORKSPACE": str(self.repo),
            "RUN_DIR": str(self.run_dir),
            "BENCH_TOOL": str(self.tool),
            "BENCH_PROFILE": str(self.profile),
            "BENCH_LANE": "--cc gcc-14 --cxx g++-14 --release-semantics",
            "BENCH_TARGETS": "core/ring_bench",
            "BENCH_DRY_RUN": "false",
            "LOG": str(self.log),
            "LD_LIBRARY_PATH": "",
        })

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], check=True,
            text=True, capture_output=True, env=self.git_env)

    def stub(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def run_helper(self, sha, *extra):
        return subprocess.run(
            ["bash", str(HELPER), sha, *extra], check=True, cwd=self.repo,
            env=self.env, text=True, capture_output=True)

    def test_return_to_an_earlier_pin_reuses_its_bootstrap(self):
        for sha in (self.old, self.new, self.old):
            self.run_helper(sha)
        bootstraps = [line for line in self.log.read_text().splitlines()
                      if str(self.profile) in line and " bootstrap " in line]
        self.assertEqual(len(bootstraps), 2, self.log.read_text())

    def test_dry_run_prints_the_planned_build_without_actions(self):
        self.env["BENCH_DRY_RUN"] = "true"
        result = self.run_helper(self.old)
        for text in (f"checkout -q --detach {self.old}", " bootstrap ",
                     "pkg-config --variable=libdir libdpdk", "bench-build"):
            self.assertIn(text, result.stdout)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.new)
        calls = self.log.read_text().splitlines()
        self.assertEqual(len(calls), 1)
        self.assertIn("run-one", calls[0])
        self.assertIn("--dry-run", calls[0])
        self.assertEqual(list(self.run_dir.glob("dpdk-*")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
