#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Unit tests for the DPDK source stamp in tools/bootstrap_dpdk.py."""

import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap_dpdk as bd  # noqa: E402


def make_archive(root: Path, name: str, content: str) -> Path:
    archive = root / f"{name}.tar.xz"
    source = root / f"src-{name}" / "dpdk-test"
    source.mkdir(parents=True)
    (source / "README").write_text(content, encoding="utf-8")
    with tarfile.open(archive, "w:xz") as package:
        package.add(source, arcname="dpdk-test")
    return archive


def metadata(archive: Path) -> dict[str, str]:
    return {
        "directory": "dpdk-test",
        "sha256": bd.sha256(archive),
        "url": archive.as_uri(),
        "version": "test",
    }


class SourceStampTest(unittest.TestCase):
    def test_archive_change_reextracts_source_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_dir = root / "deps" / "dpdk-test"
            source_dir.mkdir(parents=True)
            first = make_archive(root, "first", "first")
            first_meta = metadata(first)
            bd.prepare_source(first_meta, source_dir, first, [],
                              bd.stamp_record(first_meta, []))
            self.assertEqual((source_dir / "README").read_text(), "first")
            # An unchanged stamp leaves the source tree untouched.
            (source_dir / "README").write_text("kept")
            bd.prepare_source(first_meta, source_dir, first, [],
                              bd.stamp_record(first_meta, []))
            self.assertEqual((source_dir / "README").read_text(), "kept")
            (source_dir / "install-bench-pin").mkdir()
            (source_dir / "install-bench-pin" / "sentinel").write_text("installed")
            (source_dir / "build-bench-pin").mkdir()
            (source_dir / "build-bench-pin" / "sentinel").write_text("old build")

            second = make_archive(root, "second", "second")
            second_meta = metadata(second)
            bd.prepare_source(second_meta, source_dir, second, [],
                              bd.stamp_record(second_meta, []))
            self.assertEqual((source_dir / "README").read_text(), "second")
            self.assertEqual(
                (source_dir / "install-bench-pin" / "sentinel").read_text(),
                "installed")
            self.assertFalse((source_dir / "build-bench-pin").exists())

    def test_legacy_stamp_without_archive_digest_is_not_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_dir = root / "deps" / "dpdk-test"
            source_dir.mkdir(parents=True)
            (source_dir / "README").write_text("old")
            (source_dir / bd.STAMP).write_text(json.dumps({
                "patches": [], "series": bd.EMPTY_SERIES,
            }))
            archive = make_archive(root, "new", "new")
            meta = metadata(archive)
            bd.prepare_source(meta, source_dir, archive, [],
                              bd.stamp_record(meta, []))
            self.assertEqual((source_dir / "README").read_text(), "new")

    def test_cached_archive_is_downloaded_again_when_digest_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cached = root / "cached.tar.xz"
            old = make_archive(root, "old", "old")
            cached.write_bytes(old.read_bytes())
            new = make_archive(root, "newer", "newer")
            meta = metadata(new)
            bd.fetch_archive(meta, cached)
            self.assertEqual(bd.sha256(cached), meta["sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
