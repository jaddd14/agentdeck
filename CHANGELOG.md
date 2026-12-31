# Changelog

All notable changes to **AgentDeck** are documented in this file.

## [1.2.1] - 2026-12-30

### Added
- Raw binary file upload endpoint (`POST /api/files/upload?dir=&filename=&overwrite=1`) with configurable `max_upload_bytes` (25 MiB default), atomic write, POSIX/ACL checks, `SecretPathGuard`, Read-Only enforcement, and `file_upload` audit logging.
- `Upload` button and file picker on the Files tab toolbar.
- Regression tests covering binary upload, traversal rejection, secret blocking, overwrite conflict (`409`), size limit (`413`), and Read-Only blocking.

## [1.2.0] - 2026-12-30

### Security
- Changed `trust_proxy_headers` default to `false` and switched `X-Forwarded-For` parsing to the rightmost proxy-appended IP; updated `deploy/nginx-subpath.conf` to set `X-Forwarded-For $remote_addr`.
- Fixed `hmac.compare_digest` `TypeError` on non-ASCII UTF-8 strings in CSRF verification and local login.
- Added strict JSON input type validation across all POST/PATCH endpoints (preventing `content: null` file corruption and `wait_ms: null` / `name: 123` handler crashes).
- Fixed `write_file` ownership stealing when overwriting existing files under root (preserves `st_uid`, `st_gid`, and `st_mode`).
- Scoped `/api/audit` per user in PAM mode and added `admin_users` gating for `/api/system/*`, `/api/settings/read-only`, and full audit logs.
- Returned generic authentication errors in PAM mode to prevent username enumeration.
- Refined `SecretPathGuard` to block `/etc/ssh/ssh_host_*_key` without false-positiving on user files named `shadow`.

### Fixed
- Eliminated `kill_job` early-kill race condition before `subprocess.Popen` and prevented reporting `killed` when a process exited cleanly with code `0`.
- Added `Connection: close` on HTTP `413` / invalid `Content-Length` responses and a 30-second socket timeout on request handlers.
- Added Linux POSIX.1e extended ACL (`system.posix_acl_access`) evaluation in `FileService`.
- Fixed job eviction to skip running jobs instead of aborting pruning, and cleaned evicted IDs from `tab.job_ids`.
- Replaced inline `style="width:..."` progress bars with CSP-compliant `<progress>` elements.
- Switched UI job polling to update the active job in-place via `GET /api/jobs/{id}` instead of refetching 30 jobs every tick.
- Displayed authenticated session user/UID on the System tab instead of the PAM daemon UID.
- Added top-level JSON `500` error boundary on all HTTP dispatchers.
- Updated `deploy/agentdeck.service` to use `UMask=0022` and omit `PrivateTmp=true` for normal user shell behavior.
- Fixed PAM E2E tests when executed as `root` in containers/CI.

## [1.1.0] - 2026-12-30

### Added
- Native Linux PAM authentication (`libpam.so.0` via `ctypes`) as the default auth mode with per-user privilege drop (`setgroups`/`setgid`/`setuid`) and POSIX permission enforcement.
- Multi-user tab/job isolation and `agentdeck doctor` diagnostic CLI command.

## [1.0.0] - 2026-12-30

### Added
- Initial pure-HTTP, zero-dependency VDS control plane with multi-tab terminal, file explorer/editor, system telemetry, systemd/journald viewer, and local `scrypt` auth.
