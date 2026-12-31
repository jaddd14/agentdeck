"""Unit tests for FileService and system telemetry."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from agentdeck.config import Config
from agentdeck.files import FileService, FileServiceError
from agentdeck.security import SecretPathGuard, hash_password
from agentdeck.system import get_system_overview, list_processes


class TestFilesAndSystem(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        self.cfg = Config(
            auth_mode="local",
            password_hash=hash_password("TestPass123!"),
            default_cwd=self.root,
            allowed_roots=(self.root,),
            block_secret_files=True,
        ).validate()
        self.guard = SecretPathGuard(enabled=True, patterns=self.cfg.secret_patterns)
        self.fs = FileService(self.cfg, self.guard)

        Path(self.root, "hello.txt").write_text("line1\nline2\nline3\nneedle here\n", encoding="utf-8")
        Path(self.root, ".env").write_text("SECRET_TOKEN=12345\n", encoding="utf-8")
        Path(self.root, "bin.dat").write_bytes(b"\x00\x01\x02binary")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_list_dir_and_secret_flag(self) -> None:
        listing = self.fs.list_dir(self.root)
        by_name = {e["name"]: e for e in listing["entries"]}
        self.assertIn("hello.txt", by_name)
        self.assertFalse(by_name["hello.txt"]["is_secret"])
        self.assertTrue(by_name[".env"]["is_secret"])

    def test_read_line_range_and_secret_block(self) -> None:
        res = self.fs.read_file(os.path.join(self.root, "hello.txt"), start_line=2, end_line=3)
        self.assertEqual(res["content"], "line2\nline3")
        self.assertEqual(res["total_lines"], 4)
        self.assertTrue(res["has_more"])

        with self.assertRaises(FileServiceError) as ctx:
            self.fs.read_file(os.path.join(self.root, ".env"))
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(FileServiceError) as ctx_bin:
            self.fs.read_file(os.path.join(self.root, "bin.dat"))
        self.assertEqual(ctx_bin.exception.status_code, 415)

    def test_allowed_roots_traversal_blocked(self) -> None:
        with self.assertRaises(FileServiceError) as ctx:
            self.fs.list_dir("/etc")
        self.assertEqual(ctx.exception.status_code, 403)

        escape_link = os.path.join(self.root, "escape_etc")
        os.symlink("/etc/passwd", escape_link)
        with self.assertRaises(FileServiceError) as ctx2:
            self.fs.read_file(escape_link)
        self.assertEqual(ctx2.exception.status_code, 403)

    def test_atomic_write_and_optimistic_lock(self) -> None:
        target = os.path.join(self.root, "hello.txt")
        before = self.fs.read_file(target)

        # Read-only blocks write
        with self.assertRaises(FileServiceError) as ctx_ro:
            self.fs.write_file(target, "new", read_only=True)
        self.assertEqual(ctx_ro.exception.status_code, 403)

        # Wrong sha256 returns 409
        with self.assertRaises(FileServiceError) as ctx_sha:
            self.fs.write_file(target, "new", read_only=False, expected_sha256="0" * 64)
        self.assertEqual(ctx_sha.exception.status_code, 409)

        saved = self.fs.write_file(
            target, "updated\n", read_only=False, expected_sha256=before["sha256"]
        )
        self.assertTrue(saved["saved"])
        self.assertEqual(Path(target).read_text(encoding="utf-8"), "updated\n")

    def test_search_skips_secrets(self) -> None:
        res = self.fs.search(self.root, "SECRET_TOKEN")
        self.assertEqual(res["count"], 0)
        res2 = self.fs.search(self.root, "needle")
        self.assertEqual(res2["count"], 1)
        self.assertEqual(res2["matches"][0]["line"], 4)

    def test_system_telemetry(self) -> None:
        overview = get_system_overview()
        self.assertGreaterEqual(overview["cpu_count"], 1)
        self.assertGreater(overview["disk_root"]["total_bytes"], 0)
        procs = list_processes(limit=5)
        self.assertTrue(procs["available"])
        self.assertGreaterEqual(procs["count"], 1)


if __name__ == "__main__":
    unittest.main()
