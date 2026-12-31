"""Unit and live HTTP E2E tests for Linux PAM authentication, policy guards, and multi-user isolation."""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from agentdeck.config import Config
from agentdeck.files import FileService, FileServiceError, check_posix_permission
from agentdeck.http_app import create_server
from agentdeck.pam import PamAuthenticator, SystemUser, check_user_policy
from agentdeck.security import SecretPathGuard

from test_e2e_http import HttpClient


class TestPamPolicyAndPosix(unittest.TestCase):
    def test_user_policy_blocks_root_system_and_nologin(self) -> None:
        root_u = SystemUser("root", 0, 0, (0,), "/root", "/bin/bash")
        ok, _ = check_user_policy(root_u, allow_root=False, min_uid=1000, allowed_users=())
        self.assertFalse(ok)
        ok_allow, _ = check_user_policy(root_u, allow_root=True, min_uid=1000, allowed_users=())
        self.assertTrue(ok_allow)

        svc_u = SystemUser("www-data", 33, 33, (33,), "/var/www", "/usr/sbin/nologin")
        ok_svc, _ = check_user_policy(svc_u, allow_root=False, min_uid=1000, allowed_users=())
        self.assertFalse(ok_svc)

        nologin_u = SystemUser("locked", 1005, 1005, (1005,), "/home/locked", "/usr/sbin/nologin")
        ok_nl, _ = check_user_policy(nologin_u, allow_root=False, min_uid=1000, allowed_users=())
        self.assertFalse(ok_nl)

        normal_u = SystemUser("dots", 1000, 1000, (1000, 27), "/home/dots", "/bin/bash")
        ok_norm, _ = check_user_policy(normal_u, allow_root=False, min_uid=1000, allowed_users=("dots",))
        self.assertTrue(ok_norm)
        ok_not_listed, _ = check_user_policy(normal_u, allow_root=False, min_uid=1000, allowed_users=("alice",))
        self.assertFalse(ok_not_listed)

    def test_posix_permission_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            secret_file = Path(tmp) / "owner_only.txt"
            secret_file.write_text("private\n", encoding="utf-8")
            os.chmod(secret_file, 0o600)
            st = os.stat(secret_file)

            owner = SystemUser("owner", st.st_uid, st.st_gid, (st.st_gid,), tmp, "/bin/bash")
            other = SystemUser("other", st.st_uid + 999, st.st_gid + 999, (st.st_gid + 999,), tmp, "/bin/bash")

            self.assertTrue(check_posix_permission(st, owner, read=True, write=True))
            self.assertFalse(check_posix_permission(st, other, read=True))
            self.assertFalse(check_posix_permission(st, other, write=True))

            cfg = Config(auth_mode="pam", default_cwd=tmp, allowed_roots=(tmp,)).validate()
            fs = FileService(cfg, SecretPathGuard(enabled=True, patterns=cfg.secret_patterns))
            self.assertEqual(fs.read_file(str(secret_file), system_user=owner)["content"], "private")
            with self.assertRaises(FileServiceError) as ctx:
                fs.read_file(str(secret_file), system_user=other)
            self.assertEqual(ctx.exception.status_code, 403)


class TestPamE2EMultiUser(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        os.chmod(self.root, 0o755)
        self.alice_home = os.path.join(self.root, "alice")
        self.bob_home = os.path.join(self.root, "bob")
        os.makedirs(self.alice_home, mode=0o755)
        os.makedirs(self.bob_home, mode=0o755)

        cur_uid = os.getuid() or 1000
        cur_gid = os.getgid() or 1000
        self._fake_users = {
            "root": SystemUser("root", 0, 0, (0,), "/root", "/bin/bash"),
            "alice": SystemUser("alice", cur_uid, cur_gid, (cur_gid,), self.alice_home, "/bin/bash"),
            "bob": SystemUser("bob", cur_uid, cur_gid, (cur_gid,), self.bob_home, "/bin/bash"),
        }
        self._fake_passwords = {
            "root": "RootPass!2026",
            "alice": "AlicePass!2026",
            "bob": "BobPass!2026",
        }

        pam = PamAuthenticator(
            service="login",
            allow_root=False,
            min_uid=0,
            allowed_users=("alice", "bob"),
            resolve_fn=lambda u: self._fake_users.get(u),
            verify_fn=lambda _svc, u, p: self._fake_passwords.get(u) == p,
        )
        cfg = Config(
            host="127.0.0.1",
            port=0,
            auth_mode="pam",
            allow_root=False,
            allowed_users=("alice", "bob"),
            default_cwd=self.root,
            allowed_roots=(self.root,),
        ).validate()
        self.server = create_server(cfg, pam_authenticator=pam)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.app.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def test_pam_default_auth_blocks_root_and_isolates_users(self) -> None:
        alice = HttpClient("127.0.0.1", self.port)
        bob = HttpClient("127.0.0.1", self.port)

        # Health reports pam mode
        st, _, h = alice.json("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(h["auth_mode"], "pam")

        # Root login rejected even with valid password when allow_root=False
        st_root, _, _ = alice.json(
            "POST", "/api/auth/login", {"username": "root", "password": "RootPass!2026"}
        )
        self.assertEqual(st_root, 401)

        # Alice & Bob authenticate via PAM
        st_a, _, la = alice.json(
            "POST", "/api/auth/login", {"username": "alice", "password": "AlicePass!2026"}
        )
        self.assertEqual(st_a, 200)
        self.assertEqual(la["auth_mode"], "pam")
        alice.csrf = la["csrf_token"]

        st_b, _, lb = bob.json(
            "POST", "/api/auth/login", {"username": "bob", "password": "BobPass!2026"}
        )
        self.assertEqual(st_b, 200)
        bob.csrf = lb["csrf_token"]

        # Each user starts in their own $HOME
        _, _, tabs_a = alice.json("GET", "/api/tabs")
        _, _, tabs_b = bob.json("GET", "/api/tabs")
        tab_a = tabs_a["tabs"][0]
        tab_b = tabs_b["tabs"][0]
        self.assertEqual(tab_a["cwd"], self.alice_home)
        self.assertEqual(tab_b["cwd"], self.bob_home)
        self.assertNotEqual(tab_a["tab_id"], tab_b["tab_id"])

        # Alice executes a command; Bob cannot read Alice's tab or job (404)
        st_ex, _, job_a = alice.json(
            "POST",
            f"/api/tabs/{tab_a['tab_id']}/exec",
            {"command": "pwd", "wait_ms": 2000},
        )
        self.assertEqual(st_ex, 200)
        self.assertEqual(job_a["stdout"].strip(), self.alice_home)

        st_cross_tab, _, _ = bob.json("GET", f"/api/tabs/{tab_a['tab_id']}/jobs")
        self.assertEqual(st_cross_tab, 404)
        st_cross_job, _, _ = bob.json("GET", f"/api/jobs/{job_a['job_id']}")
        self.assertEqual(st_cross_job, 404)


if __name__ == "__main__":
    unittest.main()
