"""Command-line interface for AgentDeck (`serve`, `hash-password`, `init-config`, `doctor`)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import ConfigError, load_config
from .http_app import create_server
from .pam import pam_available
from .security import hash_password


def _cmd_hash_password(args: argparse.Namespace) -> int:
    if args.stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1
    if len(password) < 8:
        print("Error: password must be at least 8 characters.", file=sys.stderr)
        return 1
    print(hash_password(password))
    return 0


def _cmd_init_config(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if output.exists() and not args.force:
        print(f"Error: {output} already exists (use --force to overwrite).", file=sys.stderr)
        return 1

    lines = [
        "# AgentDeck configuration",
        f'host = "{args.host}"',
        f"port = {args.port}",
        f'auth_mode = "{args.auth_mode}"',
    ]

    if args.auth_mode == "pam":
        allowed = [u.strip() for u in (args.allowed_users or "").split(",") if u.strip()]
        allowed_toml = ", ".join(f'"{u}"' for u in allowed)
        lines.extend(
            [
                f'pam_service = "{args.pam_service}"',
                f"allow_root = {'true' if args.allow_root else 'false'}",
                "min_uid = 1000",
                f"allowed_users = [{allowed_toml}]",
            ]
        )
    else:
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = getpass.getpass(f"Set password for local user '{args.username}': ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Error: passwords do not match.", file=sys.stderr)
                return 1
        if len(password) < 8:
            print("Error: password must be at least 8 characters.", file=sys.stderr)
            return 1
        pw_hash = hash_password(password)
        lines.extend(
            [
                f'username = "{args.username}"',
                f'password_hash = "{pw_hash}"',
                f'default_cwd = "{os.path.realpath(os.path.expanduser(args.cwd))}"',
            ]
        )

    lines.extend(
        [
            "read_only = false",
            "allow_read_only_toggle = true",
            "block_secret_files = true",
            "trust_proxy_headers = true",
            "secure_cookies = false",
            "session_idle_ttl_seconds = 1800",
            "session_absolute_ttl_seconds = 43200",
            "login_max_attempts = 5",
            "login_window_seconds = 300",
            "login_lockout_seconds = 300",
            'audit_log_path = "/var/log/agentdeck/audit.jsonl"',
            "",
        ]
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8")
    try:
        os.chmod(output, 0o600)
    except OSError:
        pass
    print(f"Wrote hardened {args.auth_mode} config (0600) to {output}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(config_path=args.config)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    euid = os.geteuid()
    warnings: list[str] = []
    if cfg.auth_mode == "pam":
        if not pam_available():
            warnings.append("libpam.so.0 not found on this system")
        if euid != 0:
            warnings.append(
                "PAM mode needs root (euid=0) to verify /etc/shadow for arbitrary users and drop privileges per user"
            )
    report = {
        "ok": True,
        "version": __version__,
        "bind": f"http://{cfg.host}:{cfg.port}",
        "auth_mode": cfg.auth_mode,
        "pam_available": pam_available(),
        "pam_service": cfg.pam_service if cfg.auth_mode == "pam" else None,
        "allow_root": cfg.allow_root if cfg.auth_mode == "pam" else None,
        "allowed_users": list(cfg.allowed_users) if cfg.auth_mode == "pam" else None,
        "running_euid": euid,
        "read_only": cfg.read_only,
        "block_secret_files": cfg.block_secret_files,
        "allowed_roots": list(cfg.allowed_roots),
        "audit_log_path": cfg.audit_log_path,
        "warnings": warnings,
    }
    print(json.dumps(report, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    overrides = {
        "host": args.host,
        "port": args.port,
        "auth_mode": args.auth_mode,
        "read_only": True if args.read_only else None,
        "secure_cookies": True if args.secure_cookies else None,
    }
    try:
        cfg = load_config(config_path=args.config, overrides=overrides)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    server = create_server(cfg)

    def _handle_signal(signum: int, _frame: object) -> None:
        print(f"\nReceived signal {signum}, shutting down AgentDeck...", file=sys.stderr)
        server.app.shutdown()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    print(
        f"AgentDeck v{__version__} listening on http://{cfg.host}:{cfg.port} "
        f"(auth_mode={cfg.auth_mode}, read_only={cfg.read_only}, secret_guard={cfg.block_secret_files})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.app.shutdown()
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentdeck",
        description="AgentDeck — HTTP-native, AI-agent-first VDS control plane.",
    )
    parser.add_argument("--version", action="version", version=f"agentdeck {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the AgentDeck HTTP server")
    p_serve.add_argument("-c", "--config", help="Path to TOML or JSON config file")
    p_serve.add_argument("--host", help="Bind host override (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, help="Bind port override (default: 8787)")
    p_serve.add_argument("--auth-mode", choices=["pam", "local"], help="Auth backend override")
    p_serve.add_argument("--read-only", action="store_true", help="Start in Read-Only mode")
    p_serve.add_argument(
        "--secure-cookies", action="store_true", help="Always set Secure attribute on session cookie"
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_hash = sub.add_parser("hash-password", help="Generate a scrypt password hash (for local mode)")
    p_hash.add_argument("--stdin", action="store_true", help="Read password from stdin")
    p_hash.set_defaults(func=_cmd_hash_password)

    p_init = sub.add_parser("init-config", help="Generate a hardened agentdeck.toml config")
    p_init.add_argument("-o", "--output", default="agentdeck.toml", help="Output path")
    p_init.add_argument("--auth-mode", choices=["pam", "local"], default="pam")
    p_init.add_argument("--pam-service", default="login")
    p_init.add_argument("--allow-root", action="store_true")
    p_init.add_argument("--allowed-users", default="", help="Comma-separated Linux usernames for PAM")
    p_init.add_argument("--host", default="127.0.0.1")
    p_init.add_argument("--port", type=int, default=8787)
    p_init.add_argument("--username", default="admin", help="Username for local mode")
    p_init.add_argument("--cwd", default="~", help="Default CWD for local mode")
    p_init.add_argument("--password-stdin", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init_config)

    p_doc = sub.add_parser("doctor", help="Validate configuration and environment")
    p_doc.add_argument("-c", "--config", help="Path to TOML or JSON config file")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
