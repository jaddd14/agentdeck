"""HTTP-native multi-user, multi-tab terminal session manager and background job runner."""

from __future__ import annotations

import os
import re
import secrets
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .config import Config
from .pam import SystemUser

ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))")


class RunnerError(Exception):
    """Domain error raised by the terminal runner."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences for clean agent-readable output."""
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


@dataclass
class Job:
    """Represents a single command execution with incremental output capture."""

    job_id: str
    tab_id: str
    owner: str
    command: str
    cwd_before: str
    cwd_after: str
    timeout_seconds: int
    started_at: str
    started_mono: float
    status: str = "running"  # running | completed | failed | killed | timed_out
    exit_code: int | None = None
    finished_at: str | None = None
    duration_ms: int = 0
    truncated: bool = False
    _stdout_chunks: list[bytes] = field(default_factory=list, repr=False)
    _stderr_chunks: list[bytes] = field(default_factory=list, repr=False)
    _total_bytes: int = field(default=0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _done_event: threading.Event = field(default_factory=threading.Event, repr=False)
    _proc: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    _killed_by_user: bool = field(default=False, repr=False)
    _timed_out: bool = field(default=False, repr=False)

    def append_output(self, stream: str, chunk: bytes, max_bytes: int) -> None:
        with self._lock:
            remaining = max_bytes - self._total_bytes
            if remaining <= 0:
                self.truncated = True
                return
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
                self.truncated = True
            self._total_bytes += len(chunk)
            if stream == "stdout":
                self._stdout_chunks.append(chunk)
            else:
                self._stderr_chunks.append(chunk)

    def snapshot(self, *, clean_ansi: bool = True, include_output: bool = True) -> dict[str, Any]:
        with self._lock:
            elapsed = (
                self.duration_ms
                if self.status != "running"
                else int((time.monotonic() - self.started_mono) * 1000)
            )
            if include_output:
                raw_out = b"".join(self._stdout_chunks).decode("utf-8", errors="replace")
                raw_err = b"".join(self._stderr_chunks).decode("utf-8", errors="replace")
                out_text = strip_ansi(raw_out) if clean_ansi else raw_out
                err_text = strip_ansi(raw_err) if clean_ansi else raw_err
            else:
                out_text = ""
                err_text = ""
            return {
                "job_id": self.job_id,
                "tab_id": self.tab_id,
                "command": self.command,
                "cwd_before": self.cwd_before,
                "cwd_after": self.cwd_after,
                "status": self.status,
                "exit_code": self.exit_code,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "duration_ms": elapsed,
                "stdout": out_text,
                "stderr": err_text,
                "truncated": self.truncated,
                "bytes": self._total_bytes,
            }


@dataclass
class TerminalTab:
    """Persistent shell workspace tab scoped to an authenticated user."""

    tab_id: str
    owner: str
    name: str
    cwd: str
    created_at: str
    env_overrides: dict[str, str] = field(default_factory=dict)
    job_ids: list[str] = field(default_factory=list)

    def to_dict(self, running_job_id: str | None = None) -> dict[str, Any]:
        return {
            "tab_id": self.tab_id,
            "name": self.name,
            "cwd": self.cwd,
            "created_at": self.created_at,
            "job_count": len(self.job_ids),
            "running_job_id": running_job_id,
        }


class TerminalManager:
    """Manages per-user terminal tabs and executes commands with optional Linux privilege drop."""

    def __init__(self, config: Config) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._tabs: dict[str, TerminalTab] = {}
        self._jobs: dict[str, Job] = {}
        self._job_order: list[str] = []
        self._max_history_jobs = 300
        self._read_only = config.read_only

    @property
    def read_only(self) -> bool:
        with self._lock:
            return self._read_only

    def set_read_only(self, enabled: bool) -> bool:
        if not self._config.allow_read_only_toggle:
            raise RunnerError("Read-only mode is locked by server configuration", 403)
        with self._lock:
            self._read_only = enabled
            return self._read_only

    def _initial_cwd(self, system_user: SystemUser | None = None) -> str:
        candidate = (
            system_user.home
            if system_user and system_user.home and os.path.isdir(system_user.home)
            else self._config.default_cwd
        )
        if self._config.allowed_roots and not self._is_within_allowed_roots(candidate):
            candidate = self._config.allowed_roots[0]
        if os.path.isdir(candidate):
            return os.path.realpath(candidate)
        return "/"

    def _is_within_allowed_roots(self, path: str) -> bool:
        if not self._config.allowed_roots:
            return True
        resolved = os.path.realpath(path)
        for root in self._config.allowed_roots:
            if resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep):
                return True
        return False

    def _ensure_default_tab_locked(self, owner: str, system_user: SystemUser | None = None) -> None:
        if any(t.owner == owner for t in self._tabs.values()):
            return
        tab_id = f"tab_{secrets.token_hex(4)}"
        self._tabs[tab_id] = TerminalTab(
            tab_id=tab_id,
            owner=owner,
            name="Main",
            cwd=self._initial_cwd(system_user),
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )

    def create_tab(
        self,
        owner: str = "default",
        *,
        name: str | None = None,
        cwd: str | None = None,
        system_user: SystemUser | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            owner_tabs = [t for t in self._tabs.values() if t.owner == owner]
            if len(owner_tabs) >= self._config.max_terminal_tabs:
                raise RunnerError(
                    f"Maximum number of terminal tabs ({self._config.max_terminal_tabs}) reached",
                    400,
                )
            tab_num = len(owner_tabs) + 1
            tab_name = (name or f"Tab {tab_num}").strip()[:40] or f"Tab {tab_num}"
            target_cwd = (
                os.path.realpath(os.path.expanduser(cwd))
                if cwd
                else self._initial_cwd(system_user)
            )
            if not os.path.isdir(target_cwd):
                raise RunnerError(f"Directory does not exist: {target_cwd}", 400)
            if not self._is_within_allowed_roots(target_cwd):
                raise RunnerError("Directory is outside allowed_roots", 403)
            tab_id = f"tab_{secrets.token_hex(4)}"
            tab = TerminalTab(
                tab_id=tab_id,
                owner=owner,
                name=tab_name,
                cwd=target_cwd,
                created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )
            self._tabs[tab_id] = tab
            return tab.to_dict()

    def list_tabs(
        self, owner: str = "default", *, system_user: SystemUser | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_default_tab_locked(owner, system_user)
            result: list[dict[str, Any]] = []
            for tab in self._tabs.values():
                if tab.owner != owner:
                    continue
                running_id = self._running_job_for_tab_locked(tab.tab_id)
                result.append(tab.to_dict(running_job_id=running_id))
            return result

    def update_tab(
        self,
        tab_id: str,
        *,
        owner: str = "default",
        name: str | None = None,
        cwd: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            tab = self._tabs.get(tab_id)
            if tab is None or tab.owner != owner:
                raise RunnerError(f"Unknown tab: {tab_id}", 404)
            if name is not None:
                cleaned = name.strip()[:40]
                if not cleaned:
                    raise RunnerError("Tab name must not be empty", 400)
                tab.name = cleaned
            if cwd is not None:
                resolved = os.path.realpath(os.path.expanduser(cwd))
                if not os.path.isdir(resolved):
                    raise RunnerError(f"Directory does not exist: {resolved}", 400)
                if not self._is_within_allowed_roots(resolved):
                    raise RunnerError("Directory is outside allowed_roots", 403)
                tab.cwd = resolved
            return tab.to_dict(running_job_id=self._running_job_for_tab_locked(tab_id))

    def delete_tab(self, tab_id: str, *, owner: str = "default") -> None:
        with self._lock:
            tab = self._tabs.get(tab_id)
            if tab is None or tab.owner != owner:
                raise RunnerError(f"Unknown tab: {tab_id}", 404)
            owner_count = sum(1 for t in self._tabs.values() if t.owner == owner)
            if owner_count <= 1:
                raise RunnerError("Cannot close the last remaining terminal tab", 400)
            running_id = self._running_job_for_tab_locked(tab_id)
            if running_id is not None:
                raise RunnerError(
                    "Tab has a running job; stop the job before closing the tab", 409
                )
            self._tabs.pop(tab_id, None)

    def get_tab_jobs(
        self,
        tab_id: str,
        *,
        owner: str = "default",
        limit: int = 30,
        clean_ansi: bool = True,
        include_output: bool = True,
    ) -> list[dict[str, Any]]:
        with self._lock:
            tab = self._tabs.get(tab_id)
            if tab is None or tab.owner != owner:
                raise RunnerError(f"Unknown tab: {tab_id}", 404)
            ids = tab.job_ids[-max(1, min(limit, 100)) :]
            jobs = [self._jobs[jid] for jid in ids if jid in self._jobs]
        return [
            job.snapshot(clean_ansi=clean_ansi, include_output=include_output)
            for job in jobs
        ]

    def start_job(
        self,
        tab_id: str,
        command: str,
        *,
        owner: str = "default",
        system_user: SystemUser | None = None,
        timeout_seconds: int | None = None,
        wait_ms: int = 1200,
        clean_ansi: bool = True,
    ) -> dict[str, Any]:
        cmd = command.strip()
        if not cmd:
            raise RunnerError("Command must not be empty", 400)
        if len(cmd) > 32768:
            raise RunnerError("Command exceeds maximum length (32 KiB)", 400)

        timeout = (
            self._config.default_command_timeout_seconds
            if timeout_seconds is None
            else int(timeout_seconds)
        )
        if not (1 <= timeout <= self._config.max_command_timeout_seconds):
            raise RunnerError(
                f"timeout_seconds must be in 1..{self._config.max_command_timeout_seconds}",
                400,
            )

        with self._lock:
            if self._read_only:
                raise RunnerError(
                    "Command execution is disabled while Read-Only mode is active", 403
                )
            tab = self._tabs.get(tab_id)
            if tab is None or tab.owner != owner:
                raise RunnerError(f"Unknown tab: {tab_id}", 404)
            if self._running_job_for_tab_locked(tab_id) is not None:
                raise RunnerError("A command is already running in this tab", 409)
            active_total = sum(1 for j in self._jobs.values() if j.status == "running")
            if active_total >= self._config.max_concurrent_jobs:
                raise RunnerError("Maximum concurrent jobs limit reached", 429)

            cwd_before = tab.cwd if os.path.isdir(tab.cwd) else self._initial_cwd(system_user)
            job_id = f"job_{secrets.token_hex(6)}"
            job = Job(
                job_id=job_id,
                tab_id=tab_id,
                owner=owner,
                command=cmd,
                cwd_before=cwd_before,
                cwd_after=cwd_before,
                timeout_seconds=timeout,
                started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                started_mono=time.monotonic(),
            )
            self._jobs[job_id] = job
            self._job_order.append(job_id)
            tab.job_ids.append(job_id)
            self._prune_old_jobs_locked()
            env_overrides = dict(tab.env_overrides)

        worker = threading.Thread(
            target=self._run_job_thread,
            args=(job, env_overrides, system_user),
            daemon=True,
            name=f"agentdeck-{job_id}",
        )
        worker.start()

        clamped_wait = max(0, min(wait_ms, 5000))
        if clamped_wait > 0:
            job._done_event.wait(timeout=clamped_wait / 1000.0)
        return job.snapshot(clean_ansi=clean_ansi)

    def get_job(
        self, job_id: str, *, owner: str = "default", clean_ansi: bool = True
    ) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            raise RunnerError(f"Unknown job: {job_id}", 404)
        return job.snapshot(clean_ansi=clean_ansi)

    def kill_job(self, job_id: str, *, owner: str = "default") -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            raise RunnerError(f"Unknown job: {job_id}", 404)
        self._terminate_job(job, user_requested=True)
        job._done_event.wait(timeout=2.5)
        return job.snapshot()

    def shutdown(self) -> None:
        with self._lock:
            running = [j for j in self._jobs.values() if j.status == "running"]
        for job in running:
            self._terminate_job(job, user_requested=True)

    def _running_job_for_tab_locked(self, tab_id: str) -> str | None:
        tab = self._tabs.get(tab_id)
        if tab is None:
            return None
        for jid in reversed(tab.job_ids):
            job = self._jobs.get(jid)
            if job is not None and job.status == "running":
                return jid
        return None

    def _prune_old_jobs_locked(self) -> None:
        idx = 0
        while len(self._job_order) > self._max_history_jobs and idx < len(self._job_order):
            candidate = self._job_order[idx]
            job = self._jobs.get(candidate)
            if job is not None and job.status == "running":
                idx += 1
                continue
            self._job_order.pop(idx)
            evicted = self._jobs.pop(candidate, None)
            if evicted is not None:
                tab = self._tabs.get(evicted.tab_id)
                if tab is not None:
                    try:
                        tab.job_ids.remove(candidate)
                    except ValueError:
                        pass

    def _terminate_job(self, job: Job, *, user_requested: bool) -> None:
        with job._lock:
            proc = job._proc
            if user_requested:
                job._killed_by_user = True
            else:
                job._timed_out = True
        if proc is None or proc.poll() is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            return
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass

    def _run_job_thread(
        self,
        job: Job,
        env_overrides: dict[str, str],
        system_user: SystemUser | None,
    ) -> None:
        cwd_file_fd, cwd_file_path = tempfile.mkstemp(prefix="agentdeck_cwd_")
        os.close(cwd_file_fd)

        drop_privs = (
            system_user is not None
            and os.geteuid() == 0
            and (system_user.uid != 0 or system_user.gid != 0)
        )
        if drop_privs and system_user is not None:
            try:
                os.chown(cwd_file_path, system_user.uid, system_user.gid)
                os.chmod(cwd_file_path, 0o600)
            except OSError:
                pass

        env = os.environ.copy()
        for unsafe_var in ("BASH_ENV", "ENV", "CDPATH", "PROMPT_COMMAND"):
            env.pop(unsafe_var, None)
        env.update(env_overrides)
        if system_user is not None:
            env["USER"] = system_user.username
            env["LOGNAME"] = system_user.username
            env["HOME"] = system_user.home
            env["SHELL"] = system_user.shell
        env["PWD"] = job.cwd_before
        env["TERM"] = "dumb"
        env["NO_COLOR"] = "1"
        env["PAGER"] = "cat"
        env["GIT_PAGER"] = "cat"
        env["_AGENTDECK_CWD_FILE"] = cwd_file_path

        wrapped_cmd = (
            '__ad_save_cwd() { pwd -P > "$_AGENTDECK_CWD_FILE" 2>/dev/null || true; }; '
            "trap __ad_save_cwd EXIT\n"
            f"{job.command}\n"
        )
        preferred_shell = (
            system_user.shell
            if system_user and system_user.shell and os.path.exists(system_user.shell)
            else self._config.shell_bin
        )
        shell_bin = preferred_shell if os.path.exists(preferred_shell) else "/bin/sh"
        argv = [shell_bin, "-c", wrapped_cmd]

        popen_kwargs: dict[str, Any] = {
            "cwd": job.cwd_before,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "start_new_session": True,
            "close_fds": True,
        }
        if drop_privs and system_user is not None:
            popen_kwargs["user"] = system_user.uid
            popen_kwargs["group"] = system_user.gid
            popen_kwargs["extra_groups"] = list(system_user.groups)

        try:
            with job._lock:
                if job._killed_by_user:
                    job.exit_code = -signal.SIGTERM
                    job.status = "killed"
                    job.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    job.duration_ms = int((time.monotonic() - job.started_mono) * 1000)
                    return
            proc = subprocess.Popen(argv, **popen_kwargs)
            with job._lock:
                job._proc = proc
                killed_before_proc = job._killed_by_user
            if killed_before_proc:
                self._terminate_job(job, user_requested=True)

            t_out = threading.Thread(
                target=self._pump_stream,
                args=(job, proc.stdout, "stdout"),
                daemon=True,
            )
            t_err = threading.Thread(
                target=self._pump_stream,
                args=(job, proc.stderr, "stderr"),
                daemon=True,
            )
            t_out.start()
            t_err.start()

            try:
                exit_code = proc.wait(timeout=job.timeout_seconds)
            except subprocess.TimeoutExpired:
                self._terminate_job(job, user_requested=False)
                exit_code = proc.wait()

            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

            new_cwd = job.cwd_before
            try:
                with open(cwd_file_path, "r", encoding="utf-8", errors="replace") as fh:
                    candidate = fh.read().strip()
                if candidate and os.path.isdir(candidate):
                    resolved = os.path.realpath(candidate)
                    if self._is_within_allowed_roots(resolved):
                        new_cwd = resolved
            except OSError:
                pass

            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            duration_ms = int((time.monotonic() - job.started_mono) * 1000)

            with job._lock:
                job.exit_code = exit_code
                job.cwd_after = new_cwd
                job.finished_at = now_iso
                job.duration_ms = duration_ms
                if job._killed_by_user and exit_code != 0:
                    job.status = "killed"
                elif job._timed_out and exit_code != 0:
                    job.status = "timed_out"
                elif exit_code == 0:
                    job.status = "completed"
                else:
                    job.status = "failed"

            with self._lock:
                tab = self._tabs.get(job.tab_id)
                if tab is not None:
                    tab.cwd = new_cwd
        except OSError as exc:
            job.append_output(
                "stderr",
                f"Failed to start command: {exc}\n".encode("utf-8"),
                self._config.max_output_bytes,
            )
            with job._lock:
                job.exit_code = 127
                job.status = "failed"
                job.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
                job.duration_ms = int((time.monotonic() - job.started_mono) * 1000)
        finally:
            try:
                os.unlink(cwd_file_path)
            except OSError:
                pass
            job._done_event.set()

    def _pump_stream(self, job: Job, pipe: Any, stream_name: str) -> None:
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                job.append_output(stream_name, chunk, self._config.max_output_bytes)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass
