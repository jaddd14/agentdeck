# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.2.x` | ✅ |
| `1.1.x` | ⚠️ Upgrade to `1.2.1` (fixes XFF rate-limit bypass & JSON validation) |
| `< 1.1` | ❌ |

## Reporting a Vulnerability

If you discover a security issue in AgentDeck (authentication bypass, privilege escalation, path traversal, CSRF, or session handling):

1. **Do not** open a public GitHub issue with exploit details.
2. Open a private [GitHub Security Advisory](https://github.com/jaddd14/agentdeck/security/advisories/new) on this repository with reproduction steps and affected version.
3. Expect an initial acknowledgement within 72 hours.

## Deployment Hardening Checklist

- Always bind AgentDeck to `127.0.0.1` behind a TLS-terminating reverse proxy (Nginx or Caddy) on a non-guessable subpath.
- Set `trust_proxy_headers = true` **only** when behind a reverse proxy that overwrites `X-Forwarded-For` with `$remote_addr`.
- Keep `allow_root = false` and restrict `allowed_users` (and `admin_users` for multi-user hosts).
- Never commit `/etc/agentdeck/config.toml` or audit logs to version control.
