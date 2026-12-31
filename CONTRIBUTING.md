# Contributing to AgentDeck

Thank you for helping make AgentDeck cleaner, safer, and faster.

## Design Principles

- **Zero runtime dependencies:** Production code under `agentdeck/` must use Python 3.10+ standard library only.
- **Pure HTTP/HTTPS:** No WebSockets; every feature must work over standard HTTP/1.1 requests behind strict proxies.
- **Security by default:** Preserve strict CSP (`style-src 'self'`, `script-src 'self'`), CSRF protection, POSIX/ACL checks, and `SecretPathGuard`.

## Local Development

```bash
# Run the full test suite
python3 -m unittest discover -s tests -v

# Syntax & bytecode check
python3 -m compileall -q agentdeck tests
```

## Branching & Pull Requests

- `main` — stable tagged releases (`v1.x.y`).
- `dev` — active integration branch for upcoming changes.
- Create feature/fix branches from `dev` (e.g., `feat/my-feature` or `fix/my-bug`), add regression tests in `tests/`, and open a PR targeting `dev`.
