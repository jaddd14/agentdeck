"""Pure HTTP/HTTPS server, REST API router, and static asset handler (zero WebSockets)."""

from __future__ import annotations

import hmac
import json
import mimetypes
import re
import sys
import traceback
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .config import Config
from .files import FileService, FileServiceError
from .pam import PamAuthenticator, SystemUser
from .runner import RunnerError, TerminalManager
from .security import (
    SESSION_COOKIE_NAME,
    AuditLogger,
    LoginRateLimiter,
    SecretPathGuard,
    Session,
    SessionStore,
    build_security_headers,
    verify_password,
)
from .system import (
    get_system_overview,
    list_listening_ports,
    list_processes,
    list_systemd_services,
    read_journal,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

TAB_ID_RE = re.compile(r"^/api/tabs/(tab_[a-f0-9]+)$")
TAB_JOBS_RE = re.compile(r"^/api/tabs/(tab_[a-f0-9]+)/jobs$")
TAB_EXEC_RE = re.compile(r"^/api/tabs/(tab_[a-f0-9]+)/exec$")
JOB_GET_RE = re.compile(r"^/api/jobs/(job_[a-f0-9]+)$")
JOB_KILL_RE = re.compile(r"^/api/jobs/(job_[a-f0-9]+)/kill$")


class ValidationError(ValueError):
    """Raised when a JSON request body contains an invalid field type or value."""


def _req_str(body: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if key not in body:
        if allow_empty:
            return ""
        raise ValidationError(f"Field '{key}' is required and must be a string")
    val = body[key]
    if not isinstance(val, str):
        raise ValidationError(f"Field '{key}' must be a string")
    if not allow_empty and not val:
        raise ValidationError(f"Field '{key}' must not be empty")
    return val


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    if key not in body or body[key] is None:
        return None
    val = body[key]
    if not isinstance(val, str):
        raise ValidationError(f"Field '{key}' must be a string or null")
    return val


def _opt_int(body: dict[str, Any], key: str, *, default: int | None = None) -> int | None:
    if key not in body:
        return default
    val = body[key]
    if val is None:
        if default is not None:
            raise ValidationError(f"Field '{key}' must be an integer")
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValidationError(f"Field '{key}' must be an integer")
    return val


def _opt_bool(body: dict[str, Any], key: str, *, default: bool) -> bool:
    if key not in body:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise ValidationError(f"Field '{key}' must be a boolean")
    return val


class AppState:
    """Shared thread-safe application state attached to the HTTP server."""

    def __init__(
        self,
        config: Config,
        *,
        pam_authenticator: PamAuthenticator | None = None,
    ) -> None:
        self.config = config
        self.pam = pam_authenticator or PamAuthenticator(
            service=config.pam_service,
            allow_root=config.allow_root,
            min_uid=config.min_uid,
            allowed_users=config.allowed_users,
        )
        self.sessions = SessionStore(
            idle_ttl_seconds=config.session_idle_ttl_seconds,
            absolute_ttl_seconds=config.session_absolute_ttl_seconds,
        )
        self.rate_limiter = LoginRateLimiter(
            max_attempts=config.login_max_attempts,
            window_seconds=config.login_window_seconds,
            lockout_seconds=config.login_lockout_seconds,
        )
        self.secret_guard = SecretPathGuard(
            enabled=config.block_secret_files,
            patterns=config.secret_patterns,
        )
        self.audit = AuditLogger(log_path=config.audit_log_path)
        self.terminals = TerminalManager(config)
        self.files = FileService(config, self.secret_guard)

    def is_admin(self, session: Session) -> bool:
        if self.config.auth_mode == "local":
            return True
        if self.config.admin_users:
            return session.username in self.config.admin_users
        return True

    def can_view_all_audit(self, session: Session) -> bool:
        if self.config.auth_mode == "local":
            return True
        if self.config.admin_users:
            return session.username in self.config.admin_users
        return False

    def authenticate_credentials(
        self, username: str, password: str
    ) -> tuple[bool, SystemUser | None, str]:
        if self.config.auth_mode == "pam":
            user, reason = self.pam.authenticate(username, password)
            if user is None:
                return False, None, reason or "Invalid username or password"
            return True, user, ""
        user_ok = hmac.compare_digest(
            username.encode("utf-8"),
            self.config.username.encode("utf-8"),
        )
        pass_ok = verify_password(password, self.config.password_hash)
        if not (user_ok and pass_ok):
            return False, None, "Invalid username or password"
        return True, None, ""

    def shutdown(self) -> None:
        self.terminals.shutdown()


class AgentDeckServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server carrying immutable AppState."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], app_state: AppState) -> None:
        self.app = app_state
        super().__init__(server_address, AgentDeckRequestHandler)


class AgentDeckRequestHandler(BaseHTTPRequestHandler):
    """HTTP request dispatcher for AgentDeck static UI and JSON API."""

    protocol_version = "HTTP/1.1"
    timeout = 30
    server: AgentDeckServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @property
    def app(self) -> AppState:
        return self.server.app

    def _client_ip(self) -> str:
        if self.app.config.trust_proxy_headers:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                # Take the rightmost hop appended by the trusted reverse proxy
                parts = [p.strip() for p in xff.split(",") if p.strip()]
                if parts:
                    return parts[-1]
            xri = self.headers.get("X-Real-IP", "").strip()
            if xri:
                return xri
        return self.client_address[0] if self.client_address else "unknown"

    def _is_https_request(self) -> bool:
        if self.app.config.secure_cookies:
            return True
        if self.app.config.trust_proxy_headers:
            proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
            if proto == "https":
                return True
        return False

    def _get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None

    def _require_auth(self, *, require_csrf: bool = False) -> Session | None:
        token = self._get_session_token()
        session = self.app.sessions.get(token)
        if session is None:
            self._send_json(401, {"error": "Authentication required"})
            return None
        if require_csrf:
            csrf_hdr = self.headers.get("X-CSRF-Token")
            if not self.app.sessions.verify_csrf(session, csrf_hdr):
                self._send_json(403, {"error": "Invalid or missing CSRF token"})
                return None
        return session

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            self._send_json(
                400,
                {"error": "Invalid Content-Length header"},
                extra_headers={"Connection": "close"},
            )
            return None
        if length < 0 or length > self.app.config.max_body_bytes:
            self.close_connection = True
            self._send_json(
                413,
                {"error": "Request body exceeds maximum allowed size"},
                extra_headers={"Connection": "close"},
            )
            return None
        if length == 0:
            return {}
        data = self.rfile.read(length)
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return None
        return parsed

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        for k, v in build_security_headers(is_api=True).items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, filename: str) -> None:
        safe_name = Path(filename).name
        target = (STATIC_DIR / safe_name).resolve()
        if target.parent != STATIC_DIR.resolve() or not target.is_file():
            self._send_json(404, {"error": "Asset not found"})
            return
        body = target.read_bytes()
        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type = f"{content_type}; charset=utf-8"
        self.send_response(200)
        for k, v in build_security_headers(is_api=False).items():
            self.send_header(k, v)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session_cookie_header(self, value: str, *, clear: bool = False) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}={value}",
            "HttpOnly",
            "SameSite=Strict",
            f"Path={self.app.config.cookie_path}",
        ]
        if self._is_https_request():
            parts.append("Secure")
        if clear:
            parts.append("Max-Age=0")
        return "; ".join(parts)

    def _auth_payload(self, session: Session) -> dict[str, Any]:
        can_toggle = self.app.config.allow_read_only_toggle and self.app.is_admin(session)
        return {
            "authenticated": True,
            "username": session.username,
            "uid": session.system_user.uid if session.system_user else None,
            "auth_mode": self.app.config.auth_mode,
            "csrf_token": session.csrf_token,
            "read_only": self.app.terminals.read_only,
            "allow_read_only_toggle": can_toggle,
            "block_secret_files": self.app.config.block_secret_files,
            "version": __version__,
        }

    def _handle_unexpected_error(self, exc: Exception) -> None:
        traceback.print_exc(file=sys.stderr)
        try:
            self._send_json(500, {"error": "Internal server error"})
        except OSError:
            pass

    # ------------------------------------------------------------------ Dispatch

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._handle_get()
        except Exception as exc:  # noqa: BLE001
            self._handle_unexpected_error(exc)

    def _handle_get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in {"/", "/index.html"}:
            self._send_static("index.html")
            return
        if path.startswith("/static/"):
            self._send_static(path[len("/static/") :])
            return
        if path == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "auth_mode": self.app.config.auth_mode,
                },
            )
            return

        if path == "/api/auth/me":
            token = self._get_session_token()
            session = self.app.sessions.get(token)
            if session is None:
                self._send_json(
                    200,
                    {
                        "authenticated": False,
                        "auth_mode": self.app.config.auth_mode,
                        "version": __version__,
                    },
                )
                return
            self._send_json(200, self._auth_payload(session))
            return

        session = self._require_auth(require_csrf=False)
        if session is None:
            return

        try:
            if path == "/api/tabs":
                tabs = self.app.terminals.list_tabs(
                    owner=session.username, system_user=session.system_user
                )
                self._send_json(200, {"tabs": tabs})
                return

            m_tab_jobs = TAB_JOBS_RE.match(path)
            if m_tab_jobs:
                limit = int(qs.get("limit", ["30"])[0])
                clean = qs.get("clean_ansi", ["1"])[0] != "0"
                include_output = qs.get("include_output", ["1"])[0] != "0"
                jobs = self.app.terminals.get_tab_jobs(
                    m_tab_jobs.group(1),
                    owner=session.username,
                    limit=limit,
                    clean_ansi=clean,
                    include_output=include_output,
                )
                self._send_json(200, {"jobs": jobs})
                return

            m_job = JOB_GET_RE.match(path)
            if m_job:
                clean = qs.get("clean_ansi", ["1"])[0] != "0"
                self._send_json(
                    200,
                    self.app.terminals.get_job(
                        m_job.group(1), owner=session.username, clean_ansi=clean
                    ),
                )
                return

            if path == "/api/files/list":
                target = qs.get("path", [None])[0]
                show_hidden = qs.get("hidden", ["1"])[0] != "0"
                self._send_json(
                    200,
                    self.app.files.list_dir(
                        target, show_hidden=show_hidden, system_user=session.system_user
                    ),
                )
                return

            if path == "/api/files/read":
                target = qs.get("path", [""])[0]
                start = int(qs.get("start", ["1"])[0])
                end_raw = qs.get("end", [None])[0]
                end = int(end_raw) if end_raw else None
                max_lines = int(qs.get("max_lines", ["300"])[0])
                result = self.app.files.read_file(
                    target,
                    start_line=start,
                    end_line=end,
                    max_lines=max_lines,
                    system_user=session.system_user,
                )
                self.app.audit.log(
                    "file_read",
                    actor=session.username,
                    client_ip=self._client_ip(),
                    detail={
                        "path": result["path"],
                        "lines": f"{result['start_line']}-{result['end_line']}",
                    },
                )
                self._send_json(200, result)
                return

            if path == "/api/files/search":
                root = qs.get("path", [None])[0]
                query = qs.get("q", [""])[0]
                cs = qs.get("case_sensitive", ["0"])[0] == "1"
                self._send_json(
                    200,
                    self.app.files.search(
                        root, query, case_sensitive=cs, system_user=session.system_user
                    ),
                )
                return

            if path.startswith("/api/system/"):
                if not self.app.is_admin(session):
                    self._send_json(403, {"error": "Admin privileges required for system telemetry"})
                    return
                if path == "/api/system/overview":
                    self._send_json(
                        200,
                        get_system_overview(
                            session_user=session.username,
                            session_uid=session.system_user.uid if session.system_user else None,
                        ),
                    )
                    return
                if path == "/api/system/processes":
                    limit = int(qs.get("limit", ["50"])[0])
                    self._send_json(200, list_processes(limit=limit))
                    return
                if path == "/api/system/ports":
                    self._send_json(200, list_listening_ports())
                    return
                if path == "/api/system/services":
                    flt = qs.get("filter", [""])[0]
                    self._send_json(200, list_systemd_services(filter_text=flt))
                    return
                if path == "/api/system/journal":
                    unit = qs.get("unit", [""])[0]
                    lines = int(qs.get("lines", ["100"])[0])
                    self._send_json(200, read_journal(unit=unit, lines=lines))
                    return

            if path == "/api/audit":
                limit = int(qs.get("limit", ["100"])[0])
                actor_filter = None if self.app.can_view_all_audit(session) else session.username
                self._send_json(
                    200,
                    {"events": self.app.audit.recent(limit=limit, actor=actor_filter)},
                )
                return

            self._send_json(404, {"error": "Endpoint not found"})
        except ValueError:
            self._send_json(400, {"error": "Invalid query parameter"})
        except (RunnerError, FileServiceError) as exc:
            self._send_json(exc.status_code, {"error": str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._handle_post()
        except Exception as exc:  # noqa: BLE001
            self._handle_unexpected_error(exc)

    def _read_raw_body(self, max_bytes: int) -> bytes | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(411, {"error": "Content-Length header is required"})
            return None
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            self._send_json(
                400,
                {"error": "Invalid Content-Length header"},
                extra_headers={"Connection": "close"},
            )
            return None
        if length < 0 or length > max_bytes:
            self.close_connection = True
            self._send_json(
                413,
                {"error": "Upload exceeds maximum allowed size"},
                extra_headers={"Connection": "close"},
            )
            return None
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _handle_post(self) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        qs = parse_qs(parsed_url.query)
        client_ip = self._client_ip()

        if path == "/api/auth/login":
            allowed, retry_after = self.app.rate_limiter.check(client_ip)
            if not allowed:
                self.app.audit.log(
                    "login_rate_limited",
                    client_ip=client_ip,
                    ok=False,
                    detail={"retry_after": retry_after},
                )
                self._send_json(
                    429,
                    {"error": f"Too many failed attempts. Try again in {retry_after}s."},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return

            body = self._read_json_body()
            if body is None:
                return
            try:
                username = _req_str(body, "username", allow_empty=True).strip()
                password = _req_str(body, "password", allow_empty=True)
            except ValidationError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            ok, sys_user, reason = self.app.authenticate_credentials(username, password)
            if not ok:
                locked, retry_after = self.app.rate_limiter.record_failure(client_ip)
                self.app.audit.log(
                    "login_failed",
                    actor=username or "unknown",
                    client_ip=client_ip,
                    ok=False,
                    detail={"locked": locked, "auth_mode": self.app.config.auth_mode},
                )
                if locked:
                    self._send_json(
                        429,
                        {"error": f"Too many failed attempts. Locked for {retry_after}s."},
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                else:
                    self._send_json(401, {"error": reason})
                return

            self.app.rate_limiter.record_success(client_ip)
            raw_token, session = self.app.sessions.create(
                username, client_ip, system_user=sys_user
            )
            self.app.audit.log(
                "login_ok",
                actor=username,
                client_ip=client_ip,
                ok=True,
                detail={
                    "auth_mode": self.app.config.auth_mode,
                    "uid": sys_user.uid if sys_user else None,
                },
            )
            self._send_json(
                200,
                self._auth_payload(session),
                extra_headers={"Set-Cookie": self._session_cookie_header(raw_token)},
            )
            return

        session = self._require_auth(require_csrf=True)
        if session is None:
            return

        if path == "/api/files/upload":
            raw_bytes = self._read_raw_body(self.app.config.max_upload_bytes)
            if raw_bytes is None:
                return
            try:
                target_dir = qs.get("dir", [None])[0]
                filename = qs.get("filename", [""])[0]
                overwrite = qs.get("overwrite", ["1"])[0] != "0"
                result = self.app.files.write_binary_file(
                    target_dir,
                    filename,
                    raw_bytes,
                    read_only=self.app.terminals.read_only,
                    overwrite=overwrite,
                    system_user=session.system_user,
                )
                self.app.audit.log(
                    "file_upload",
                    actor=session.username,
                    client_ip=client_ip,
                    detail={"path": result["path"], "size": result["size"]},
                )
                self._send_json(200, result)
            except FileServiceError as exc:
                self._send_json(exc.status_code, {"error": str(exc)})
            return

        body = self._read_json_body()
        if body is None:
            return

        try:
            if path == "/api/auth/logout":
                self.app.sessions.revoke(self._get_session_token())
                self.app.audit.log("logout", actor=session.username, client_ip=client_ip)
                self._send_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": self._session_cookie_header("", clear=True)},
                )
                return

            if path == "/api/settings/read-only":
                if not self.app.is_admin(session):
                    self._send_json(403, {"error": "Admin privileges required to change read-only mode"})
                    return
                enabled = _opt_bool(body, "read_only", default=True)
                new_state = self.app.terminals.set_read_only(enabled)
                self.app.audit.log(
                    "mode_change",
                    actor=session.username,
                    client_ip=client_ip,
                    detail={"read_only": new_state},
                )
                self._send_json(200, {"read_only": new_state})
                return

            if path == "/api/tabs":
                name = _opt_str(body, "name")
                cwd = _opt_str(body, "cwd")
                tab = self.app.terminals.create_tab(
                    owner=session.username,
                    name=name,
                    cwd=cwd,
                    system_user=session.system_user,
                )
                self._send_json(201, {"tab": tab})
                return

            m_exec = TAB_EXEC_RE.match(path)
            if m_exec:
                command = _req_str(body, "command", allow_empty=True)
                timeout_val = _opt_int(body, "timeout_seconds", default=None)
                wait_ms = _opt_int(body, "wait_ms", default=1200)
                assert wait_ms is not None
                clean_ansi = _opt_bool(body, "clean_ansi", default=True)
                job = self.app.terminals.start_job(
                    m_exec.group(1),
                    command,
                    owner=session.username,
                    system_user=session.system_user,
                    timeout_seconds=timeout_val,
                    wait_ms=wait_ms,
                    clean_ansi=clean_ansi,
                )
                self.app.audit.log(
                    "exec",
                    actor=session.username,
                    client_ip=client_ip,
                    detail={
                        "tab_id": m_exec.group(1),
                        "job_id": job["job_id"],
                        "cwd": job["cwd_before"],
                        "command": command[:200],
                    },
                )
                self._send_json(200, job)
                return

            m_kill = JOB_KILL_RE.match(path)
            if m_kill:
                job = self.app.terminals.kill_job(m_kill.group(1), owner=session.username)
                self.app.audit.log(
                    "exec_kill",
                    actor=session.username,
                    client_ip=client_ip,
                    detail={"job_id": m_kill.group(1)},
                )
                self._send_json(200, job)
                return

            if path == "/api/files/write":
                target = _req_str(body, "path", allow_empty=False)
                content = _req_str(body, "content", allow_empty=True)
                expected_sha = _opt_str(body, "expected_sha256")
                result = self.app.files.write_file(
                    target,
                    content,
                    read_only=self.app.terminals.read_only,
                    expected_sha256=expected_sha if expected_sha else None,
                    system_user=session.system_user,
                )
                self.app.audit.log(
                    "file_write",
                    actor=session.username,
                    client_ip=client_ip,
                    detail={"path": result["path"], "size": result["size"]},
                )
                self._send_json(200, result)
                return

            self._send_json(404, {"error": "Endpoint not found"})
        except ValidationError as exc:
            self._send_json(400, {"error": str(exc)})
        except ValueError:
            self._send_json(400, {"error": "Invalid parameter value"})
        except (RunnerError, FileServiceError) as exc:
            self._send_json(exc.status_code, {"error": str(exc)})

    def do_PATCH(self) -> None:  # noqa: N802
        try:
            self._handle_patch()
        except Exception as exc:  # noqa: BLE001
            self._handle_unexpected_error(exc)

    def _handle_patch(self) -> None:
        path = urlparse(self.path).path
        session = self._require_auth(require_csrf=True)
        if session is None:
            return
        body = self._read_json_body()
        if body is None:
            return
        try:
            m_tab = TAB_ID_RE.match(path)
            if m_tab:
                name = _opt_str(body, "name")
                cwd = _opt_str(body, "cwd")
                tab = self.app.terminals.update_tab(
                    m_tab.group(1),
                    owner=session.username,
                    name=name,
                    cwd=cwd,
                )
                self._send_json(200, {"tab": tab})
                return
            self._send_json(404, {"error": "Endpoint not found"})
        except ValidationError as exc:
            self._send_json(400, {"error": str(exc)})
        except RunnerError as exc:
            self._send_json(exc.status_code, {"error": str(exc)})

    def do_DELETE(self) -> None:  # noqa: N802
        try:
            self._handle_delete()
        except Exception as exc:  # noqa: BLE001
            self._handle_unexpected_error(exc)

    def _handle_delete(self) -> None:
        path = urlparse(self.path).path
        session = self._require_auth(require_csrf=True)
        if session is None:
            return
        try:
            m_tab = TAB_ID_RE.match(path)
            if m_tab:
                self.app.terminals.delete_tab(m_tab.group(1), owner=session.username)
                self._send_json(200, {"deleted": True})
                return
            self._send_json(404, {"error": "Endpoint not found"})
        except RunnerError as exc:
            self._send_json(exc.status_code, {"error": str(exc)})


def create_server(
    config: Config, *, pam_authenticator: PamAuthenticator | None = None
) -> AgentDeckServer:
    """Create a configured AgentDeckServer bound to config.host:config.port."""
    state = AppState(config, pam_authenticator=pam_authenticator)
    return AgentDeckServer((config.host, config.port), state)
