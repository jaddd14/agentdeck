<div align="center">

<img src="assets/banner.jpg" alt="AgentDeck — HTTP-Native VDS Control Plane" width="100%" />

<br />

<p>
  <a href="https://github.com/jaddd14/agentdeck/releases"><img src="https://img.shields.io/badge/version-1.2.1-06b6d4?style=for-the-badge&logo=semanticrelease&logoColor=white" alt="Version 1.2.1" /></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.10%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
  <a href="#why-agentdeck"><img src="https://img.shields.io/badge/dependencies-zero-10b981?style=for-the-badge&logo=checkmarx&logoColor=white" alt="Zero Dependencies" /></a>
  <a href="#why-agentdeck"><img src="https://img.shields.io/badge/transport-pure%20HTTP-6366f1?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Pure HTTP" /></a>
  <a href="#security-model"><img src="https://img.shields.io/badge/auth-Linux%20PAM-f59e0b?style=for-the-badge&logo=linux&logoColor=white" alt="Linux PAM" /></a>
  <a href="https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/tests-29%20passing-22c55e?style=for-the-badge&logo=githubactions&logoColor=white" alt="Tests" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-8b5cf6?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="MIT License" /></a>
</p>

**HTTP-native, AI-agent-first VDS control plane.**  
Linux PAM auth by default. Zero WebSockets. Zero runtime dependencies. Built for browser agents, strict proxies, and engineers who want Cockpit-grade power in ~5.5k lines of pure Python stdlib.

[Quick Start](#quick-start) · [Why AgentDeck](#why-agentdeck) · [Security Model](#security-model) · [REST API](#rest-api) · [Deployment](#reverse-proxy-nginx-subpath) · [Changelog](CHANGELOG.md)

</div>

---

## Why AgentDeck?

Traditional web terminals break in modern cloud-browser and AI-agent workflows: **Cockpit** fails when outbound WebSockets (`wss://`) are blocked or proxied, and **Shell In A Box** breaks browser password autofill and DOM-based output parsing.

| Capability | **AgentDeck** | Cockpit | Shell In A Box |
| :--- | :---: | :---: | :---: |
| **Pure HTTP/HTTPS (Zero WebSockets)** | ✅ | ❌ (`wss://` required) | ⚠️ (long-poll quirks) |
| **Zero Runtime Dependencies** | ✅ (Python stdlib) | ❌ (heavy daemon stack) | ❌ (C/OpenSSL build) |
| **Linux PAM Auth + Per-User Privilege Drop** | ✅ (`libpam` via `ctypes`) | ✅ | ⚠️ |
| **Standard HTML Login (Password Manager & Agent Autofill)** | ✅ | ✅ | ❌ |
| **DOM-First Structured Output (`stdout`/`stderr`, exit code, ms)** | ✅ | ❌ (canvas/xterm) | ❌ (VT100 DOM) |
| **Binary File Upload + Atomic Editor (SHA-256 Lock)** | ✅ | ⚠️ (plugin) | ❌ |
| **SecretPathGuard + One-Click Read-Only Mode** | ✅ | ❌ | ❌ |

---

## Key Features

- **100% Pure HTTP/HTTPS Job Model:** Commands run as isolated background jobs with short-wait fast return (`wait_ms`) and incremental single-job polling (`GET /api/jobs/{id}`). Works cleanly behind Cloudflare, Nginx subpaths, and restricted cloud browsers.
- **Linux System Accounts (PAM) by Default:** Authenticates real Linux users via `libpam.so.0` (`ctypes`, zero `pip` installs). Each user gets isolated terminal tabs starting in their `$HOME`, atomic `setgroups`/`setgid`/`setuid` privilege drop per command, and POSIX + Linux ACL (`system.posix_acl_access`) permission checks in the File Explorer.
- **Optional Zero-Root Local Mode:** Set `auth_mode = "local"` to run completely unprivileged with a `scrypt`-hashed password and systemd `NoNewPrivileges=true`.
- **DOM-First Multi-Tab Terminal:** Multiple independent tabs per user with persistent `cwd`, ANSI-stripped `<pre>` output cards, exit-code pills, duration metrics, timeout controls, and full process-group termination (`SIGTERM` → `SIGKILL`).
- **Built-in File Explorer, Editor & Binary Upload:** Directory browser, 1-indexed line-range reader, recursive text search, atomic UTF-8 editor with optimistic SHA-256 locking (preserving existing file ownership), and raw binary upload (`POST /api/files/upload`, up to 25 MiB default).
- **Live Telemetry & Ops:** CPU/RAM/Swap/Disk overview, top processes, listening ports (`ss`), `systemd` service list, `journalctl` viewer, and per-user JSONL audit trail.

---

## Architecture

```mermaid
flowchart LR
    B["Browser / AI Agent"] -- "Pure HTTPS (Cookie + X-CSRF-Token)" --> P["Nginx / Caddy Subpath"]
    P -- "HTTP/1.1 (X-Forwarded-For: $remote_addr)" --> S["AgentDeck Server (Python stdlib)"]
    S --> A["PAM (libpam) / scrypt Auth"]
    S --> R["TerminalManager (Isolated Jobs + Process Groups)"]
    S --> F["FileService (POSIX + ACL + SecretPathGuard)"]
    S --> T["System Telemetry (procfs / ss / systemd / journald)"]
```

---

## Quick Start

Requires **Python 3.10+** on Linux. No `pip install` or virtual environment required.

### PAM Mode (Recommended Default)

```bash
# 1. Install systemd service (PAM mode, allowed_users=["dots"], allow_root=false)
sudo ./deploy/install.sh dots 8787

# 2. Or configure and run manually
sudo python3 -m agentdeck init-config -o /etc/agentdeck/config.toml --allowed-users dots
sudo python3 -m agentdeck doctor -c /etc/agentdeck/config.toml
sudo python3 -m agentdeck serve -c /etc/agentdeck/config.toml
```

### Non-Root Local Mode

```bash
python3 -m agentdeck init-config -o agentdeck.toml --auth-mode local --username admin
python3 -m agentdeck serve -c agentdeck.toml
```

---

## Security Model

- **PAM Policy Guards:** `allow_root = false` by default, `min_uid = 1000`, optional `allowed_users` & `admin_users` whitelists, blocks `/usr/sbin/nologin` and `/bin/false`, and returns generic auth errors to prevent username enumeration.
- **Hardened Sessions & CSRF:** 256-bit random tokens stored server-side as SHA-256 digests, `HttpOnly; SameSite=Strict` cookies (plus `Secure` behind HTTPS and configurable `cookie_path`), idle TTL (30m) + absolute TTL (12h), and constant-time UTF-8 `X-CSRF-Token` verification.
- **Proxy-Safe Rate Limiting:** `trust_proxy_headers = false` by default; when enabled behind a reverse proxy, uses the rightmost proxy-appended IP in `X-Forwarded-For` to prevent spoofing and lockout bypasses.
- **Strict Content Security Policy:** `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'` with zero inline scripts or inline styles.
- **SecretPathGuard & Read-Only Mode:** Blocks `.env`, `*.pem`, `*.key`, SSH host/user keys, `secrets.*`, `/etc/shadow`, and `/etc/sudoers*` by default; one-click Read-Only toggle blocks all command execution, file edits, and uploads.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and supported versions.

---

## REST API

All mutating endpoints require both the `agentdeck_session` cookie and the `X-CSRF-Token` header.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Health check (`ok`, `version`, `auth_mode`) |
| `POST` | `/api/auth/login` | Authenticate via PAM or local `scrypt` |
| `POST` | `/api/auth/logout` | Revoke active session |
| `GET` | `/api/tabs` | List user's terminal tabs |
| `POST` | `/api/tabs/{id}/exec` | Run command (`wait_ms`, `timeout_seconds`, `clean_ansi`) |
| `GET` | `/api/jobs/{id}` | Poll running/finished job output and status |
| `POST` | `/api/jobs/{id}/kill` | Terminate job process group (`SIGTERM` → `SIGKILL`) |
| `GET` | `/api/files/list` | List directory entries (POSIX + ACL enforced) |
| `GET` | `/api/files/read` | Read 1-indexed line range with SHA-256 |
| `POST` | `/api/files/write` | Atomic UTF-8 write with optimistic SHA-256 lock |
| `POST` | `/api/files/upload` | Atomic raw binary file upload (`?dir=&filename=&overwrite=1`) |
| `GET` | `/api/files/search` | Recursive text search skipping secret paths |
| `GET` | `/api/system/overview` | Host, CPU, RAM, swap, and disk metrics |
| `GET` | `/api/system/services` | `systemd` service list & `journalctl` viewer (`/api/system/journal`) |
| `GET` | `/api/audit` | Structured JSONL audit events (scoped per user unless admin) |

---

## Reverse Proxy (Nginx Subpath)

See [`deploy/nginx-subpath.conf`](deploy/nginx-subpath.conf) and [`deploy/caddy-subpath.Caddyfile`](deploy/caddy-subpath.Caddyfile). Set `trust_proxy_headers = true` in `/etc/agentdeck/config.toml` when running behind Nginx:

```nginx
location = /ops-change-me/shell {
    return 301 /ops-change-me/shell/;
}

location /ops-change-me/shell/ {
    proxy_pass http://127.0.0.1:8787/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 60s;
    proxy_send_timeout 60s;
    client_max_body_size 30m;
}
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Contributing & License

Contributions, bug reports, and security reviews are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).  
Released under the [MIT License](LICENSE).
