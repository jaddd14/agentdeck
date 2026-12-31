"""Unit tests for multi-tab terminal sessions and HTTP background job runner."""

from __future__ import annotations

import os
import tempfile
import unittest

from agentdeck.config import Config
from agentdeck.runner import RunnerError, TerminalManager, strip_ansi
from agentdeck.security import hash_password


class TestRunnerAndSessions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        self.sub = os.path.join(self.root, "sub")
        os.makedirs(self.sub, exist_ok=True)
        self.cfg = Config(
            auth_mode="local",
            password_hash=hash_password("TestPass123!"),
            default_cwd=self.root,
            max_output_bytes=4096,
            default_command_timeout_seconds=10,
            max_command_timeout_seconds=30,
        ).validate()
        self.mgr = TerminalManager(self.cfg)

    def tearDown(self) -> None:
        self.mgr.shutdown()
        self._tmp.cleanup()

    def test_ansi_stripping(self) -> None:
        raw = "\x1b[32mOK\x1b[0m\r\nline2"
        self.assertEqual(strip_ansi(raw), "OK\nline2")

    def test_multi_tab_and_persistent_cwd(self) -> None:
        tabs = self.mgr.list_tabs()
        self.assertEqual(len(tabs), 1)
        tab1 = tabs[0]["tab_id"]

        tab2_info = self.mgr.create_tab(name="Build", cwd=self.root)
        tab2 = tab2_info["tab_id"]
        self.assertEqual(len(self.mgr.list_tabs()), 2)

        # Change directory inside tab2; tab1 must remain unchanged
        j1 = self.mgr.start_job(tab2, "cd sub && pwd")
        self.assertEqual(j1["status"], "completed")
        self.assertEqual(j1["exit_code"], 0)
        self.assertEqual(j1["cwd_after"], self.sub)

        j2 = self.mgr.start_job(tab2, "pwd")
        self.assertEqual(j2["stdout"].strip(), self.sub)

        j_tab1 = self.mgr.start_job(tab1, "pwd")
        self.assertEqual(j_tab1["stdout"].strip(), self.root)

        self.mgr.delete_tab(tab2)
        self.assertEqual(len(self.mgr.list_tabs()), 1)

    def test_background_job_kill(self) -> None:
        tab_id = self.mgr.list_tabs()[0]["tab_id"]
        job = self.mgr.start_job(tab_id, "sleep 30", wait_ms=50)
        self.assertEqual(job["status"], "running")

        killed = self.mgr.kill_job(job["job_id"])
        self.assertEqual(killed["status"], "killed")

    def test_timeout_and_output_truncation(self) -> None:
        tab_id = self.mgr.list_tabs()[0]["tab_id"]
        timed = self.mgr.start_job(tab_id, "sleep 5", timeout_seconds=1, wait_ms=3000)
        self.assertEqual(timed["status"], "timed_out")

        big = self.mgr.start_job(tab_id, "python3 -c \"print('A' * 20000)\"", wait_ms=3000)
        self.assertEqual(big["status"], "completed")
        self.assertTrue(big["truncated"])
        self.assertLessEqual(big["bytes"], self.cfg.max_output_bytes)

    def test_read_only_blocks_exec(self) -> None:
        tab_id = self.mgr.list_tabs()[0]["tab_id"]
        self.mgr.set_read_only(True)
        with self.assertRaises(RunnerError) as ctx:
            self.mgr.start_job(tab_id, "echo nope")
        self.assertEqual(ctx.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
