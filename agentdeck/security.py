"""Security primitives: scrypt hashing, session store, rate limiting, CSRF, secret guard, audit log."""

from __future__ import annotations

import base64
import collections
import fnmatch
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .pam import SystemUser

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SESSION_COOKIE_NAME = "agentdeck_session"


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a 16-byte cryptographic random salt."""
    if not password:
        raise ValueError("Password must not be empty")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"), validate=True)
        expected = base64.b64decode(parts[5].encode("ascii"), validate=True)
    except (ValueError, TypeError):
        return False
    if n < 1024 or r < 1 or p < 1 or len(expected) < 16:
        return False
    try:
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(derived, expected)


@dataclass(slots=True)
class Session:
    """Authenticated server-side session carrying optional Linux SystemUser identity."""

    token_digest: str
    username: str
    csrf_token: str
    created_at: float
    last_seen_at: float
    client_ip: str
    system_user: SystemUser | None = None


class SessionStore:
    """Thread-safe in-memory session store with idle and absolute TTLs."""

    def __init__(self, idle_ttl_seconds: int = 1800, absolute_ttl_seconds: int = 43200) -> None:
        self._idle_ttl = idle_ttl_seconds
        self._abs_ttl = absolute_ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}

    @staticmethod
    def _digest(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def create(
        self,
        username: str,
        client_ip: str,
        *,
        system_user: SystemUser | None = None,
    ) -> tuple[str, Session]:
        now = time.monotonic()
        raw_token = secrets.token_urlsafe(32)
        digest = self._digest(raw_token)
        session = Session(
            token_digest=digest,
            username=username,
            csrf_token=secrets.token_urlsafe(24),
            created_at=now,
            last_seen_at=now,
            client_ip=client_ip,
            system_user=system_user,
        )
        with self._lock:
            self._prune_locked(now)
            self._sessions[digest] = session
        return raw_token, session

    def get(self, raw_token: str | None) -> Session | None:
        if not raw_token:
            return None
        digest = self._digest(raw_token)
        now = time.monotonic()
        with self._lock:
            session = self._sessions.get(digest)
            if session is None:
                return None
            if (now - session.last_seen_at) > self._idle_ttl or (
                now - session.created_at
            ) > self._abs_ttl:
                self._sessions.pop(digest, None)
                return None
            session.last_seen_at = now
            return session

    def verify_csrf(self, session: Session, header_token: str | None) -> bool:
        if not header_token:
            return False
        return hmac.compare_digest(
            session.csrf_token.encode("utf-8"),
            header_token.encode("utf-8"),
        )

    def revoke(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        digest = self._digest(raw_token)
        with self._lock:
            self._sessions.pop(digest, None)

    def revoke_all(self) -> int:
        with self._lock:
            count = len(self._sessions)
            self._sessions.clear()
            return count

    def active_count(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            return len(self._sessions)

    def _prune_locked(self, now: float) -> None:
        expired = [
            key
            for key, sess in self._sessions.items()
            if (now - sess.last_seen_at) > self._idle_ttl
            or (now - sess.created_at) > self._abs_ttl
        ]
        for key in expired:
            self._sessions.pop(key, None)


class LoginRateLimiter:
    """Thread-safe per-IP sliding-window brute-force limiter with lockout."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        lockout_seconds: int = 300,
        max_tracked_ips: int = 4096,
    ) -> None:
        self._max_attempts = max_attempts
        self._window = window_seconds
        self._lockout = lockout_seconds
        self._max_ips = max_tracked_ips
        self._lock = threading.Lock()
        self._failures: dict[str, collections.deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def check(self, client_ip: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(client_ip)
            if until is not None:
                if now < until:
                    return False, max(1, int(until - now) + 1)
                self._locked_until.pop(client_ip, None)
            return True, 0

    def record_failure(self, client_ip: str) -> tuple[bool, int]:
        """Record a failed login; return (now_locked, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            if len(self._failures) >= self._max_ips and client_ip not in self._failures:
                self._evict_stale_locked(now)
            bucket = self._failures.setdefault(client_ip, collections.deque())
            cutoff = now - self._window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            bucket.append(now)
            if len(bucket) >= self._max_attempts:
                until = now + self._lockout
                self._locked_until[client_ip] = until
                bucket.clear()
                return True, self._lockout
            return False, 0

    def record_success(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)

    def _evict_stale_locked(self, now: float) -> None:
        cutoff = now - self._window
        stale = [ip for ip, dq in self._failures.items() if not dq or dq[-1] < cutoff]
        for ip in stale:
            self._failures.pop(ip, None)
        expired_locks = [ip for ip, until in self._locked_until.items() if now >= until]
        for ip in expired_locks:
            self._locked_until.pop(ip, None)


class SecretPathGuard:
    """Blocks reading or editing sensitive credential/key files by default."""

    def __init__(self, enabled: bool = True, patterns: tuple[str, ...] = ()) -> None:
        self.enabled = enabled
        self._patterns = tuple(p.lower() for p in patterns)

    def is_blocked(self, path: str | Path) -> bool:
        if not self.enabled:
            return False
        resolved = os.path.realpath(str(path))
        name = os.path.basename(resolved).lower()
        lower_full = resolved.lower()
        if lower_full in {"/etc/shadow", "/etc/gshadow", "/etc/sudoers"}:
            return True
        if "/etc/sudoers.d/" in lower_full or "/.ssh/id_" in lower_full:
            return True
        if lower_full.startswith("/etc/ssh/ssh_host_") and lower_full.endswith("_key"):
            return True
        for pattern in self._patterns:
            if fnmatch.fnmatch(name, pattern):
                return True
        return False


class AuditLogger:
    """Thread-safe structured JSONL audit log with in-memory ring buffer."""

    def __init__(self, log_path: str | None = None, max_memory_events: int = 500) -> None:
        self._log_path = Path(log_path) if log_path else None
        self._lock = threading.Lock()
        self._events: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=max_memory_events
        )
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            if not self._log_path.exists():
                self._log_path.touch(mode=0o600, exist_ok=True)

    def log(
        self,
        event: str,
        *,
        actor: str = "anonymous",
        client_ip: str = "",
        ok: bool = True,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "actor": actor,
            "ip": client_ip,
            "ok": ok,
            "detail": detail or {},
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._events.append(entry)
            if self._log_path is not None:
                try:
                    with self._log_path.open("a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass
        return entry

    def recent(self, limit: int = 100, *, actor: str | None = None) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 500))
        with self._lock:
            if actor is not None:
                items = [e for e in self._events if e.get("actor") == actor][-clamped:]
            else:
                items = list(self._events)[-clamped:]
        items.reverse()
        return items


def build_security_headers(*, is_api: bool) -> dict[str, str]:
    """Return strict security headers for every HTTP response."""
    headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        ),
    }
    if is_api:
        headers["Cache-Control"] = "no-store, max-age=0"
        headers["Pragma"] = "no-cache"
    return headers
