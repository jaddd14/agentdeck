<h1 align="center">AgentDeck</h1>

<p align="center">
  <strong>A modern Linux operations console.</strong><br>
  Structured results, file management and host visibility in one lightweight web interface.
</p>

<p align="center">
  <a href="https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml"><img alt="CI workflow" src="https://github.com/jaddd14/agentdeck/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://www.python.org/"><img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white"></a>
  <img alt="Linux" src="https://img.shields.io/badge/Platform-Linux-171717?style=flat-square&logo=linux&logoColor=white">
  <img alt="HTTP" src="https://img.shields.io/badge/Transport-HTTP-2463EB?style=flat-square">
  <img alt="PAM" src="https://img.shields.io/badge/Authentication-PAM-475569?style=flat-square">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-15803D?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://github.com/jaddd14/agentdeck/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/jaddd14/agentdeck?style=flat-square&logo=github&label=Stars"></a>
  <a href="https://github.com/jaddd14/agentdeck/issues"><img alt="GitHub issues" src="https://img.shields.io/github/issues/jaddd14/agentdeck?style=flat-square&logo=github"></a>
  <a href="https://github.com/jaddd14/agentdeck/releases"><img alt="GitHub releases" src="https://img.shields.io/github/v/release/jaddd14/agentdeck?style=flat-square&logo=github&label=Release"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security">Security</a> ·
  <a href="#status">Status</a> ·
  <a href="#credits">Credits</a>
</p>

---

<a name="overview"></a>

## Overview

AgentDeck brings day-to-day Linux operations into a focused web workspace. It is designed around readable results: job cards, file tools, system information and a record of activity, all accessible behind account boundaries.

The application uses a Python standard-library backend and a browser frontend that communicates over ordinary HTTP. The interface does not require WebSockets. The project is intended for authorized server operators and supervised development workflows; it is not a general-purpose isolation boundary.

### At a glance

| | Area | Purpose |
| :---: | :--- | :--- |
| <img src="assets/readme-icons/jobs.svg" width="22" height="22" alt="Jobs"> | **Jobs** | Inspect status, output and exit results as distinct cards. |
| <img src="assets/readme-icons/workspace.svg" width="22" height="22" alt="Workspace"> | **Workspace** | Browse file structure, search text and review file changes. |
| <img src="assets/readme-icons/system.svg" width="22" height="22" alt="System"> | **System** | See CPU, memory, swap, storage and process information. |
| <img src="assets/readme-icons/accounts.svg" width="22" height="22" alt="Accounts"> | **Accounts** | Linux system-account authentication and optional local mode. |
| <img src="assets/readme-icons/access.svg" width="22" height="22" alt="Access"> | **Access** | Account-scoped guards, session protection and read-only controls. |
| <img src="assets/readme-icons/audit.svg" width="22" height="22" alt="Audit"> | **Audit** | Review structured activity records. |

---

<a name="capabilities"></a>

## Capabilities

### Structured job information

Instead of presenting all activity as one continuous stream, AgentDeck groups each job's information into its own card:

| Field | Meaning |
| :--- | :--- |
| Status | Running, completed or other recorded terminal state |
| Standard output | What the job reported |
| Error output | Diagnostics reported separately |
| Exit status | Outcome reported by the process |
| Duration | Elapsed time recorded for the job |

This presentation makes it easier for an operator to distinguish a completed task from one that is still running.

### File workspace

The file interface includes directory browsing, text reading, search and an editor. The save design uses change detection and atomic replacement to reduce accidental overwrite and incomplete-write risks. Existing file permissions and ownership are part of the application access model.

### System visibility

The system views consolidate host resource information:

- CPU and memory usage
- Swap and disk capacity
- Process and service information
- System journal viewing

### Accounts and activity

AgentDeck supports Linux PAM authentication and an optional local authentication mode. It includes account-scoped activity records, authorization checks and read-only controls. The operating system remains the authority for user privileges.

---

<a name="architecture"></a>

## Architecture

| Layer | Responsibility |
| :--- | :--- |
| Browser | Presentation, input and rendering of job and file information |
| HTTP application | Request handling and application access checks |
| Account layer | Authentication and user context |
| Workspace services | Job, file and system information |
| Operating system | Process, filesystem and account permissions |

The implementation is intentionally lightweight: standard Python libraries and native operating-system facilities where needed, with no third-party Python runtime packages.

### Engineering priorities

- **Readable by design:** distinguish output, errors, state and timing.
- **Small dependency surface:** standard-library-first implementation.
- **Explicit boundaries:** account permissions and application safeguards are complementary.
- **Maintainable interfaces:** separate components for configuration, accounts, job information, file tools and system data.

---

<a name="security"></a>

## Security & operational scope

AgentDeck is an administrative interface, not a sandbox. Use it only with systems you own or have explicit authority to administer. Prefer private network access, HTTPS, dedicated least-privilege accounts and human confirmation for consequential operations.

| Control | Role |
| :--- | :--- |
| Authentication | Establishes an account's identity |
| Session and CSRF controls | Helps protect authenticated browser interactions |
| File access checks | Applies application and operating-system constraints |
| Read-only mode | Restricts state-changing operations |
| Audit records | Supports review of recorded activity |

These controls are defense in depth and do not establish complete isolation. Do not expose privileged shell access publicly. Independent review is recommended before production use.

For security disclosures, see [SECURITY.md](SECURITY.md).

### Operational limits

Job and tab state is held in memory. An orderly service shutdown can stop running jobs. A browser reconnect and a service restart are separate reliability scenarios; third-party browser compatibility should be independently tested.

---

## Platform

| Requirement | Support |
| :--- | :--- |
| Operating system | Linux |
| Python | 3.10 or later |
| Configuration formats | JSON on 3.10; TOML on 3.11+ |
| Transport | HTTP/HTTPS |
| Host components | PAM and system utilities as applicable |

---

<a name="status"></a>

## Project status

| Resource | Link |
| :--- | :--- |
| Releases and tags | [GitHub Releases](https://github.com/jaddd14/agentdeck/releases) |
| Version history | [CHANGELOG.md](CHANGELOG.md) |
| Automated checks | [GitHub Actions](https://github.com/jaddd14/agentdeck/actions) |
| Issue tracker | [GitHub Issues](https://github.com/jaddd14/agentdeck/issues) |
| Contribution guidelines | [CONTRIBUTING.md](CONTRIBUTING.md) |

Live CI and release badges reflect GitHub's published state. Deployment status should be based on verified deployments.

---

<a name="credits"></a>

## Credits

<table>
  <tr>
    <td align="center"><a href="https://github.com/jaddd14"><img src="https://github.com/jaddd14.png?size=80" width="64" alt="jaddd14"><br><strong>jaddd14</strong></a><br><sub>Creator &amp; maintainer</sub></td>
    <td align="center"><img src="https://img.shields.io/badge/OpenAI-GPT-111827?style=for-the-badge" alt="GPT"><br><strong>GPT</strong><br><sub>AI-assisted review &amp; documentation</sub></td>
    <td align="center"><img src="https://img.shields.io/badge/Google-Gemini-4285F4?style=for-the-badge&logo=googlegemini&logoColor=white" alt="Gemini"><br><strong>Gemini</strong><br><sub>AI-assisted development</sub></td>
  </tr>
</table>

AgentDeck is maintained by its author and welcomes contributions. AI assistance is acknowledged here separately from GitHub's commit-based contributor records.

### Related project

[**GitCode Agent**](https://github.com/jaddd14/gitcode-agent) — an open-source terminal coding agent from the same maintainer.

---

<p align="center">
  <strong>AgentDeck</strong><br>
  <sub>Open source · <a href="LICENSE">MIT License</a></sub>
</p>
