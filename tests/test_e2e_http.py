"""Full live HTTP End-to-End (E2E) test suite for AgentDeck."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from agentdeck.config import Config
from agentdeck.http_app import create_server
from agentdeck.security import SESSION_COOKIE_NAME, hash_password


class HttpClient:
    """Minimal zero-dependency HTTP client with cookie & CSRF jar for E2E tests."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.cookie: str | None = None
        self.csrf: str | None = None

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        include_csrf: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers: dict[str, str] = {}
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = f"{SESSION_COOKIE_NAME}={self.cookie}"
        if include_csrf and self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        set_cookie = resp_headers.get("set-cookie")
        if set_cookie and f"{SESSION_COOKIE_NAME}=" in set_cookie:
            val = set_cookie.split(f"{SESSION_COOKIE_NAME}=", 1)[1].split(";", 1)[0]
            self.cookie = val or None
        conn.close()
        return resp.status, resp_headers, raw

    def json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        include_csrf: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        status, hdrs, raw = self.request(
            method, path, body, include_csrf=include_csrf, extra_headers=extra_headers
        )
        return status, hdrs, json.loads(raw.decode("utf-8"))


class TestE2EHttp(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        Path(self.root, "demo.txt").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
        Path(self.root, ".env").write_text("API_KEY=topsecret\n", encoding="utf-8")

        self.password = "VdsMaster!2026"
        self.cfg = Config(
            host="127.0.0.1",
            port=0,
            username="dots",
            auth_mode="local",
            password_hash=hash_password(self.password),
            default_cwd=self.root,
            allowed_roots=(self.root,),
            trust_proxy_headers=True,
            login_max_attempts=3,
            login_lockout_seconds=60,
            audit_log_path=os.path.join(self.root, "audit.jsonl"),
        ).validate()
        self.server = create_server(self.cfg)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = HttpClient("127.0.0.1", self.port)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.app.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def test_full_e2e_lifecycle(self) -> None:
        # 1. Health + static UI + security headers
        st, hdrs, data = self.client.json("GET", "/health")
        self.assertEqual(st, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(hdrs["x-frame-options"], "DENY")
        self.assertEqual(hdrs["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'self'", hdrs["content-security-policy"])

        st_html, _, html_bytes = self.client.request("GET", "/")
        self.assertEqual(st_html, 200)
        self.assertIn(b'type="password"', html_bytes)
        self.assertIn(b'autocomplete="current-password"', html_bytes)

        # 2. Unauthenticated API rejected
        st, _, _ = self.client.json("GET", "/api/tabs")
        self.assertEqual(st, 401)

        # 3. Brute-force lockout from a separate forwarded IP
        attacker = HttpClient("127.0.0.1", self.port)
        for idx in range(3):
            st_fail, hdrs_fail, _ = attacker.json(
                "POST",
                "/api/auth/login",
                {"username": "dots", "password": "wrong"},
                extra_headers={"X-Forwarded-For": "203.0.113.99"},
            )
            self.assertEqual(st_fail, 429 if idx == 2 else 401)
            if idx == 2:
                self.assertIn("retry-after", hdrs_fail)

        # 4. Legitimate login succeeds and issues HttpOnly cookie + CSRF token
        st, hdrs, login = self.client.json(
            "POST",
            "/api/auth/login",
            {"username": "dots", "password": self.password},
            extra_headers={"X-Forwarded-For": "198.51.100.10", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(st, 200)
        self.assertTrue(login["authenticated"])
        self.assertIn("httponly", hdrs["set-cookie"].lower())
        self.assertIn("secure", hdrs["set-cookie"].lower())
        self.client.csrf = login["csrf_token"]

        # 5. CSRF enforcement on mutating endpoint
        st_no_csrf, _, _ = self.client.json(
            "POST", "/api/tabs", {"name": "Blocked"}, include_csrf=False
        )
        self.assertEqual(st_no_csrf, 403)

        # 6. Multi-tab terminal + persistent cwd + background kill
        st, _, created = self.client.json("POST", "/api/tabs", {"name": "Ops"})
        self.assertEqual(st, 201)
        tab_id = created["tab"]["tab_id"]

        os.makedirs(os.path.join(self.root, "work"), exist_ok=True)
        st, _, job = self.client.json(
            "POST",
            f"/api/tabs/{tab_id}/exec",
            {"command": "cd work && echo hello-agentdeck", "wait_ms": 2000},
        )
        self.assertEqual(st, 200)
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["stdout"].strip(), "hello-agentdeck")
        self.assertEqual(job["cwd_after"], os.path.join(self.root, "work"))

        st, _, slow = self.client.json(
            "POST",
            f"/api/tabs/{tab_id}/exec",
            {"command": "sleep 20", "wait_ms": 50},
        )
        self.assertEqual(st, 200)
        self.assertEqual(slow["status"], "running")

        st, _, killed = self.client.json("POST", f"/api/jobs/{slow['job_id']}/kill", {})
        self.assertEqual(st, 200)
        self.assertEqual(killed["status"], "killed")

        # 7. Files: browse, read, secret blocked, atomic write, search
        st, _, flist = self.client.json("GET", f"/api/files/list?path={self.root}")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(flist["count"], 2)

        st, _, fread = self.client.json(
            "GET", f"/api/files/read?path={self.root}/demo.txt&start=1&end=2"
        )
        self.assertEqual(st, 200)
        self.assertEqual(fread["content"], "alpha\nbeta")

        st_sec, _, _ = self.client.json("GET", f"/api/files/read?path={self.root}/.env")
        self.assertEqual(st_sec, 403)

        st_wr, _, fwrite = self.client.json(
            "POST",
            "/api/files/write",
            {
                "path": f"{self.root}/demo.txt",
                "content": "alpha\nbeta\ngamma\ndelta\n",
                "expected_sha256": fread["sha256"],
            },
        )
        self.assertEqual(st_wr, 200)
        self.assertTrue(fwrite["saved"])

        st_s, _, search = self.client.json("GET", f"/api/files/search?path={self.root}&q=delta")
        self.assertEqual(st_s, 200)
        self.assertEqual(search["count"], 1)

        # 8. System telemetry + audit log
        st_sys, _, sys_info = self.client.json("GET", "/api/system/overview")
        self.assertEqual(st_sys, 200)
        self.assertGreaterEqual(sys_info["cpu_count"], 1)

        st_aud, _, audit = self.client.json("GET", "/api/audit?limit=50")
        self.assertEqual(st_aud, 200)
        events = [e["event"] for e in audit["events"]]
        self.assertIn("login_ok", events)
        self.assertIn("exec", events)
        self.assertIn("file_write", events)

        # 9. Read-Only toggle blocks exec and write, allows read
        st_ro, _, ro_res = self.client.json("POST", "/api/settings/read-only", {"read_only": True})
        self.assertEqual(st_ro, 200)
        self.assertTrue(ro_res["read_only"])

        st_blk, _, _ = self.client.json(
            "POST", f"/api/tabs/{tab_id}/exec", {"command": "echo blocked"}
        )
        self.assertEqual(st_blk, 403)

        st_still_ok, _, _ = self.client.json("GET", f"/api/files/read?path={self.root}/demo.txt")
        self.assertEqual(st_still_ok, 200)

        # 10. Logout invalidates session
        st_out, _, _ = self.client.json("POST", "/api/auth/logout", {})
        self.assertEqual(st_out, 200)
        st_after, _, _ = self.client.json("GET", "/api/tabs")
        self.assertEqual(st_after, 401)


if __name__ == "__main__":
    unittest.main()
