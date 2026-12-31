<p align="center">
  <img src="assets/banner.jpg" alt="AgentDeck — Linux operations console" width="100%">
</p>

<h1 align="center">AgentDeck</h1>

<p align="center">
  <strong>Linux operations, made clear.</strong><br>
  A lightweight, self-hosted web console for people and supervised development workflows.
</p>

<p align="center">
  <a href="https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://www.python.org/"><img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white"></a>
  <img alt="Linux" src="https://img.shields.io/badge/Platform-Linux-171717?style=flat-square&logo=linux&logoColor=white">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-blue?style=flat-square"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#features">Features</a> ·
  <a href="#access-and-safety">Access &amp; safety</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Overview

AgentDeck organizes routine Linux operations into a clean browser interface. Instead of making every result look like a stream of terminal characters, it presents structured job cards alongside file tools and system information.

Its lightweight Python backend and browser frontend communicate using ordinary HTTP. The interface does not require WebSockets or third-party Python runtime packages.

## Features

| Workspace | What it offers |
| :--- | :--- |
| **Job cards** | Standard output, errors, exit status, duration and job state presented together. |
| **Files** | Directory browsing, text search and an editor with atomic saves and change detection. |
| **System overview** | CPU, memory, disk, process and service information in one interface. |
| **Accounts** | Linux PAM authentication and an optional local authentication mode. |
| **Audit** | Structured records of activity, scoped according to account privileges. |

## Design principles

- **Clarity:** visible job status and results rather than opaque terminal state.
- **Simplicity:** a small Python standard-library backend and a browser UI.
- **Account boundaries:** authentication and file access checks are part of the application design.
- **Transparency:** activity records and system information help operators understand what happened.

## Access and safety

AgentDeck is an administrative interface; it is not a sandbox or a replacement for operating-system permissions. Use it only on systems you own or are authorized to administer. Prefer private access, HTTPS, dedicated least-privilege accounts and human review of consequential operations. Avoid public exposure of privileged shell access.

The source includes session and CSRF controls, file access checks, read-only mode and audit facilities. These controls are defense in depth, not proof of isolation. In particular, job history is held in memory and running jobs may be stopped by an orderly service shutdown. Reconnect and third-party browser compatibility should be independently tested.

See [SECURITY.md](SECURITY.md) for reporting security issues.

## Platform

- Linux
- Python 3.10 or later (JSON configuration on Python 3.10; TOML requires 3.11 or later)
- System PAM and host utilities as needed by the selected features

## Project resources

| Resource | Purpose |
| :--- | :--- |
| [Changelog](CHANGELOG.md) | Changes between project versions |
| [CI](https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml) | Current automated test status |
| [Contributing](CONTRIBUTING.md) | Contribution guidelines |
| [Security](SECURITY.md) | Security reporting |
| [License](LICENSE) | MIT license |

---

<p align="center">
  <sub>AgentDeck · Open source · MIT</sub>
</p>
