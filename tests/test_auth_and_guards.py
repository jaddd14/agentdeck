"""Unit tests for password hashing, sessions, rate limiter, path guard, and audit log."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from agentdeck.config import DEFAULT_SECRET_PATTERNS
from agentdeck.security import (
    AuditLogger,
    LoginRateLimiter,
    SecretPathGuard,
    SessionStore,
    build_security_headers,
    hash_password,
    verify_password,
)


class TestAuthAndGuards(unittest.TestCase):
    def test_scrypt_hash_and_verify(self) -> None:
        h1 = hash_password("StrongPass!2026")
        h2 = hash_password("StrongPass!2026")
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_password("StrongPass!2026", h1))
        self.assertFalse(verify_password("WrongPass", h1))
        self.assertFalse(verify_password("StrongPass!2026", "plaintext"))

    def test_session_store_ttl_and_csrf(self) -> None:
        store = SessionStore(idle_ttl_seconds=1, absolute_ttl_seconds=2)
        token, sess = store.create("admin", "127.0.0.1")
        self.assertIsNotNone(store.get(token))
        self.assertTrue(store.verify_csrf(sess, sess.csrf_token))
        self.assertFalse(store.verify_csrf(sess, "invalid"))
        store.revoke(token)
        self.assertIsNone(store.get(token))

        token2, _ = store.create("admin", "127.0.0.1")
        time.sleep(1.1)
        self.assertIsNone(store.get(token2))

    def test_rate_limiter_lockout(self) -> None:
        limiter = LoginRateLimiter(max_attempts=3, window_seconds=60, lockout_seconds=2)
        self.assertEqual(limiter.check("10.0.0.1"), (True, 0))
        self.assertFalse(limiter.record_failure("10.0.0.1")[0])
        self.assertFalse(limiter.record_failure("10.0.0.1")[0])
        locked, retry = limiter.record_failure("10.0.0.1")
        self.assertTrue(locked)
        self.assertGreaterEqual(retry, 1)
        self.assertFalse(limiter.check("10.0.0.1")[0])
        self.assertTrue(limiter.check("10.0.0.2")[0])
        limiter.record_success("10.0.0.1")
        self.assertTrue(limiter.check("10.0.0.1")[0])

    def test_path_guard_and_headers(self) -> None:
        guard = SecretPathGuard(enabled=True, patterns=DEFAULT_SECRET_PATTERNS)
        self.assertTrue(guard.is_blocked("/tmp/demo/.env"))
        self.assertTrue(guard.is_blocked("/tmp/demo/cert.pem"))
        self.assertFalse(guard.is_blocked("/tmp/demo/README.md"))

        hdrs = build_security_headers(is_api=True)
        self.assertEqual(hdrs["X-Frame-Options"], "DENY")
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", hdrs["Content-Security-Policy"])

    def test_audit_logger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.jsonl"
            logger = AuditLogger(log_path=str(log_file))
            logger.log("login_ok", actor="admin", client_ip="127.0.0.1", ok=True)
            logger.log("exec", actor="admin", client_ip="127.0.0.1", detail={"cmd": "id"})
            self.assertEqual(len(logger.recent(10)), 2)
            self.assertEqual(len(log_file.read_text(encoding="utf-8").splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
