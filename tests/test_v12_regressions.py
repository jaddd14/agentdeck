"""Regression tests for AgentDeck v1.2.0 security, protocol, and reliability fixes."""

from __future__ import annotations

import http.client
import json
import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from agentdeck.config import Config
from agentdeck.files import FileService, check_posix_acl
from agentdeck.http_app import create_server
from agentdeck.pam import PamAuthenticator, SystemUser
from agentdeck.runner import TerminalManager
from agentdeck.security import SecretPathGuard, hash_password

from test_e2e_http import HttpClient


class TestV12Regressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        os.chmod(self.root, 0o755)
        self.pw_hash = hash_password("TestPass!2026")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _start_server(
        self, cfg: Config, *, pam: PamAuthenticator | None = None
    ) -> tuple[object, int, threading.Thread]:
        srv = create_server(cfg, pam_authenticator=pam)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        return srv, port, th

    def _stop_server(self, srv: object, th: threading.Thread) -> None:
        srv.shutdown()  # type: ignore[attr-defined]
        srv.app.shutdown()  # type: ignore[attr-defined]
        srv.server_close()  # type: ignore[attr-defined]
        th.join(timeout=3)

    def test_xff_spoofing_blocked_by_default_and_uses_rightmost_when_trusted(self) -> None:
        # 1) Default trust_proxy_headers=False ignores X-Forwarded-For completely
        cfg_default = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
            login_max_attempts=2,
            login_lockout_seconds=60,
        ).validate()
        self.assertFalse(cfg_default.trust_proxy_headers)
        srv, port, th = self._start_server(cfg_default)
        try:
            statuses = []
            for idx in range(3):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"username": "admin", "password": "wrong"}),
                    headers={
                        "Content-Type": "application/json",
                        "X-Forwarded-For": f"198.51.100.{idx + 1}",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                statuses.append(resp.status)
                conn.close()
            self.assertEqual(statuses, [401, 429, 429])
        finally:
            self._stop_server(srv, th)

        # 2) When trust_proxy_headers=True, rightmost hop is used (spoofed prefix ignored)
        cfg_proxy = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
            trust_proxy_headers=True,
            login_max_attempts=2,
            login_lockout_seconds=60,
        ).validate()
        srv2, port2, th2 = self._start_server(cfg_proxy)
        try:
            statuses2 = []
            for idx in range(3):
                conn = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"username": "admin", "password": "wrong"}),
                    headers={
                        "Content-Type": "application/json",
                        "X-Forwarded-For": f"203.0.113.{idx + 1}, 10.0.0.42",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                statuses2.append(resp.status)
                conn.close()
            self.assertEqual(statuses2, [401, 429, 429])
        finally:
            self._stop_server(srv2, th2)

    def test_non_ascii_login_and_csrf_do_not_crash(self) -> None:
        cfg = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        srv, port, th = self._start_server(cfg)
        try:
            cli = HttpClient("127.0.0.1", port)
            st, _, data = cli.json("POST", "/api/auth/login", {"username": "админ", "password": "x"})
            self.assertEqual(st, 401)
            self.assertIn("Invalid", data["error"])

            st_ok, _, ok_data = cli.json(
                "POST", "/api/auth/login", {"username": "admin", "password": "TestPass!2026"}
            )
            self.assertEqual(st_ok, 200)

            # Send non-ASCII CSRF token (Latin-1/UTF-8 header value via raw token check)
            self.assertFalse(
                srv.app.sessions.verify_csrf(  # type: ignore[attr-defined]
                    next(iter(srv.app.sessions._sessions.values())),  # type: ignore[attr-defined]
                    "токен-кириллица",
                )
            )
        finally:
            self._stop_server(srv, th)

    def test_json_type_validation_and_413_closes_connection(self) -> None:
        cfg = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
            max_body_bytes=1024,
        ).validate()
        srv, port, th = self._start_server(cfg)
        try:
            cli = HttpClient("127.0.0.1", port)
            st, _, login = cli.json(
                "POST", "/api/auth/login", {"username": "admin", "password": "TestPass!2026"}
            )
            self.assertEqual(st, 200)
            cli.csrf = login["csrf_token"]

            _, _, tabs = cli.json("GET", "/api/tabs")
            tab_id = tabs["tabs"][0]["tab_id"]

            # wait_ms: null -> 400 (not 500/crash)
            st_w, _, _ = cli.json(
                "POST", f"/api/tabs/{tab_id}/exec", {"command": "echo hi", "wait_ms": None}
            )
            self.assertEqual(st_w, 400)

            # PATCH tab with int name -> 400
            st_p, _, _ = cli.json("PATCH", f"/api/tabs/{tab_id}", {"name": 123})
            self.assertEqual(st_p, 400)

            # POST /api/files/write with content: null -> 400 and does NOT corrupt file
            target = Path(self.root) / "keep.txt"
            target.write_text("original", encoding="utf-8")
            st_f, _, _ = cli.json(
                "POST", "/api/files/write", {"path": str(target), "content": None}
            )
            self.assertEqual(st_f, 400)
            self.assertEqual(target.read_text(encoding="utf-8"), "original")

            # Oversized body -> 413 with Connection: close
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            headers = {
                "Content-Type": "application/json",
                "Cookie": f"agentdeck_session={cli.cookie}",
                "X-CSRF-Token": cli.csrf,
            }
            conn.request("POST", "/api/files/write", body="x" * 2048, headers=headers)
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 413)
            self.assertEqual(resp.getheader("Connection", "").lower(), "close")
            conn.close()
        finally:
            self._stop_server(srv, th)

    def test_kill_job_before_popen_does_not_execute_command(self) -> None:
        cfg = Config(
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        tm = TerminalManager(cfg)
        try:
            tab = tm.list_tabs()[0]
            marker = Path(self.root) / "should_not_exist.txt"

            # Pause inside _run_job_thread right before Popen is checked, mark killed early
            job = tm.start_job(
                tab["tab_id"],
                f"sleep 0.4 && touch {marker}",
                wait_ms=0,
            )
            killed = tm.kill_job(job["job_id"])
            self.assertEqual(killed["status"], "killed")
            self.assertNotEqual(killed["exit_code"], 0)
            self.assertFalse(marker.exists())
        finally:
            tm.shutdown()

    def test_prune_evicts_finished_jobs_past_running_and_cleans_tab_job_ids(self) -> None:
        cfg = Config(
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        tm = TerminalManager(cfg)
        tm._max_history_jobs = 3
        try:
            tab1 = tm.list_tabs()[0]["tab_id"]
            tab2 = tm.create_tab(name="second")["tab_id"]

            # Start a running job in tab1 so index 0 in _job_order is "running"
            j_run = tm.start_job(tab1, "sleep 1.5", wait_ms=0)
            # Run 4 quick jobs in tab2
            for i in range(4):
                tm.start_job(tab2, f"echo {i}", wait_ms=2000)

            with tm._lock:
                self.assertLessEqual(len(tm._jobs), 3)
                self.assertIn(j_run["job_id"], tm._jobs)
                self.assertLessEqual(len(tm._tabs[tab2].job_ids), 3)

            tm.kill_job(j_run["job_id"])
        finally:
            tm.shutdown()

    def test_write_file_preserves_existing_owner_under_root(self) -> None:
        cfg = Config(
            auth_mode="pam",
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        fs = FileService(cfg, SecretPathGuard(enabled=True, patterns=cfg.secret_patterns))
        target = Path(self.root) / "shared.txt"
        target.write_text("v1", encoding="utf-8")
        os.chmod(target, 0o666)
        st = os.stat(target)

        bob = SystemUser("bob", st.st_uid + 500, st.st_gid + 500, (st.st_gid + 500,), self.root, "/bin/bash")
        chown_calls: list[tuple[str, int, int]] = []

        with mock.patch("os.geteuid", return_value=0), mock.patch(
            "os.chown", side_effect=lambda p, u, g: chown_calls.append((p, u, g))
        ):
            fs.write_file(str(target), "v2", read_only=False, system_user=bob)

        self.assertEqual(len(chown_calls), 1)
        # Must preserve existing file owner (st.st_uid, st.st_gid), NOT steal to bob
        self.assertEqual(chown_calls[0][1:], (st.st_uid, st.st_gid))

    def test_secret_guard_refinements_and_posix_acl_parser(self) -> None:
        cfg = Config(auth_mode="pam").validate()
        guard = SecretPathGuard(enabled=True, patterns=cfg.secret_patterns)
        self.assertTrue(guard.is_blocked("/etc/shadow"))
        self.assertTrue(guard.is_blocked("/etc/ssh/ssh_host_ed25519_key"))
        # User's own file named "shadow" outside /etc should not be false-positived
        self.assertFalse(guard.is_blocked(Path(self.root) / "shadow"))

        # Test POSIX ACL parser with synthetic xattr granting r-x to uid 1234
        target = Path(self.root) / "acl_test.txt"
        target.write_text("hello", encoding="utf-8")
        os.chmod(target, 0o600)
        st = os.stat(target)
        alice = SystemUser("alice", 1234, 1234, (1234,), self.root, "/bin/bash")

        # Build valid Linux POSIX_ACL_XATTR_VERSION (2) blob:
        # USER_OBJ(rw-), USER(1234, r--), MASK(r--), OTHER(---)
        acl_blob = struct.pack(
            "<I" + "HHI" * 4,
            2,
            0x0001, 6, 0xFFFFFFFF,
            0x0002, 4, 1234,
            0x0010, 4, 0xFFFFFFFF,
            0x0020, 0, 0xFFFFFFFF,
        )
        with mock.patch("os.getxattr", return_value=acl_blob):
            self.assertTrue(check_posix_acl(target, st, alice, read=True))
            self.assertFalse(check_posix_acl(target, st, alice, write=True))

    def test_pam_generic_error_multiuser_audit_and_admin_scoping(self) -> None:
        cur_uid = os.getuid() or 1000
        cur_gid = os.getgid() or 1000
        alice_home = os.path.join(self.root, "alice")
        bob_home = os.path.join(self.root, "bob")
        os.makedirs(alice_home, mode=0o755)
        os.makedirs(bob_home, mode=0o755)
        users = {
            "root": SystemUser("root", 0, 0, (0,), "/root", "/bin/bash"),
            "alice": SystemUser("alice", cur_uid, cur_gid, (cur_gid,), alice_home, "/bin/bash"),
            "bob": SystemUser("bob", cur_uid, cur_gid, (cur_gid,), bob_home, "/bin/bash"),
        }
        pws = {"root": "r", "alice": "a", "bob": "b"}
        pam = PamAuthenticator(
            allow_root=False,
            min_uid=0,
            allowed_users=("alice", "bob"),
            resolve_fn=lambda u: users.get(u),
            verify_fn=lambda _s, u, p: pws.get(u) == p,
        )
        cfg = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="pam",
            allow_root=False,
            allowed_users=("alice", "bob"),
            admin_users=("alice",),
            cookie_path="/ops/shell/",
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        srv, port, th = self._start_server(cfg, pam=pam)
        try:
            alice = HttpClient("127.0.0.1", port)
            bob = HttpClient("127.0.0.1", port)

            # Policy rejection returns generic error (no user enumeration)
            st_r, _, err_r = alice.json("POST", "/api/auth/login", {"username": "root", "password": "r"})
            self.assertEqual(st_r, 401)
            self.assertEqual(err_r["error"], "Invalid username or password")

            st_a, hdr_a, la = alice.json("POST", "/api/auth/login", {"username": "alice", "password": "a"})
            self.assertEqual(st_a, 200)
            self.assertIn("Path=/ops/shell/", hdr_a.get("set-cookie", ""))
            alice.csrf = la["csrf_token"]

            st_b, _, lb = bob.json("POST", "/api/auth/login", {"username": "bob", "password": "b"})
            self.assertEqual(st_b, 200)
            self.assertFalse(lb["allow_read_only_toggle"])
            bob.csrf = lb["csrf_token"]

            # System overview reports session user (alice), not daemon user
            st_sys_a, _, ov_a = alice.json("GET", "/api/system/overview")
            self.assertEqual(st_sys_a, 200)
            self.assertEqual(ov_a["user"], "alice")
            self.assertEqual(ov_a["uid"], cur_uid)

            # Non-admin bob blocked from /api/system/* and /api/settings/read-only
            st_sys_b, _, _ = bob.json("GET", "/api/system/overview")
            self.assertEqual(st_sys_b, 403)
            st_ro_b, _, _ = bob.json("POST", "/api/settings/read-only", {"read_only": True})
            self.assertEqual(st_ro_b, 403)

            # Bob's /api/audit only shows bob's events, not alice's
            _, _, aud_b = bob.json("GET", "/api/audit?limit=50")
            self.assertTrue(aud_b["events"])
            self.assertTrue(all(e["actor"] == "bob" for e in aud_b["events"]))

            # Admin alice sees both alice and bob in /api/audit
            _, _, aud_a = alice.json("GET", "/api/audit?limit=50")
            actors = {e["actor"] for e in aud_a["events"]}
            self.assertIn("alice", actors)
            self.assertIn("bob", actors)
        finally:
            self._stop_server(srv, th)


    def test_binary_file_upload_security_and_limits(self) -> None:
        cfg = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="local",
            username="admin",
            password_hash=self.pw_hash,
            default_cwd=self.root,
            allowed_roots=(self.root,),
            max_upload_bytes=2048,
        ).validate()
        srv, port, th = self._start_server(cfg)
        try:
            cli = HttpClient("127.0.0.1", port)
            st, _, login = cli.json(
                "POST", "/api/auth/login", {"username": "admin", "password": "TestPass!2026"}
            )
            self.assertEqual(st, 200)
            cli.csrf = login["csrf_token"]

            def upload_raw(dir_path: str, fname: str, payload: bytes, overwrite: str = "1") -> tuple[int, dict, dict]:
                from urllib.parse import urlencode
                qs = urlencode({"dir": dir_path, "filename": fname, "overwrite": overwrite})
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    f"/api/files/upload?{qs}",
                    body=payload,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Cookie": f"agentdeck_session={cli.cookie}",
                        "X-CSRF-Token": cli.csrf,
                    },
                )
                resp = conn.getresponse()
                raw = resp.read()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                conn.close()
                return resp.status, hdrs, json.loads(raw.decode("utf-8"))

            # 1) Valid binary upload (including NUL/non-UTF-8 bytes)
            blob = b"PK\x03\x04\x00\xff\xfeagentdeck-binary-test"
            st_ok, _, res_ok = upload_raw(self.root, "archive.zip", blob)
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["uploaded"])
            self.assertEqual(res_ok["size"], len(blob))
            self.assertEqual((Path(self.root) / "archive.zip").read_bytes(), blob)

            # 2) overwrite=0 returns 409 Conflict
            st_dup, _, _ = upload_raw(self.root, "archive.zip", b"new", overwrite="0")
            self.assertEqual(st_dup, 409)

            # 3) Path traversal filename rejected with 400
            st_trav, _, _ = upload_raw(self.root, "../escape.bin", b"bad")
            self.assertEqual(st_trav, 400)

            # 4) Secret file blocked with 403
            st_sec, _, _ = upload_raw(self.root, ".env", b"SECRET=1")
            self.assertEqual(st_sec, 403)

            # 5) Oversized upload returns 413 + Connection: close
            st_big, hdr_big, _ = upload_raw(self.root, "big.bin", b"x" * 3000)
            self.assertEqual(st_big, 413)
            self.assertEqual(hdr_big.get("connection", "").lower(), "close")

            # 6) Read-Only mode blocks upload with 403
            cli.json("POST", "/api/settings/read-only", {"read_only": True})
            st_ro, _, _ = upload_raw(self.root, "ro.bin", b"nope")
            self.assertEqual(st_ro, 403)
        finally:
            self._stop_server(srv, th)


if __name__ == "__main__":
    unittest.main()
