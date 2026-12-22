# Changelog

All notable changes to Zerra are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

---

## 0.3.0 - Unreleased

### Added
- A live demo on the website that runs the real scanner on pasted code or a public GitHub repository.
- `zerra-agent scan`, which needs only Python, with table, JSON, SARIF and CycloneDX output and `--fail-on` for builds.
- Pull request reviews through a webhook, with a comment and a commit status. The webhook tests build on work by @kirbx01.
- Dismissing and restoring findings, `.zerraignore`, and rules for command injection, path traversal and other common problems.
- Notifications by Discord, Microsoft Teams and email.
- The average time problems stay open, on the dashboard.

### Changed
- The website and dashboard are new, and show only real data.
- The API pentest sends real requests and gives a request that proves each result. Earlier versions reported some results without testing.
- There is one backend, written in Python. It replaces the Go gateway and the TypeScript backend, so Postgres, Redis and nginx are no longer needed.
- Ports are open to your own machine only.

### Fixed
- Installing with Docker Compose, the installers, and the CI and release workflows.
- The license is Apache 2.0 everywhere. The README named a different one.
- AWS keys and generated secrets in `.env` files were missed when the value had no quotes.
- Files saved as UTF-16 or with a byte order mark, which PowerShell and some editors write, were not read correctly.
- Blocking `CWE-79` in `zerra.yml` also blocked `CWE-798`, and a mistake in the file was ignored. A mistake now fails the check.
- A GitHub token saved on the settings page was not used for scans or pull request reviews.
- A new scan could open a second pull request for the same problem.
- The dashboard showed a fixed trust score instead of the current one.

### Removed
- The waiting list on the website.

## 0.2.0 — 2026-10-03

### Added
- **CLI v0.2** (`@zerra/cli`) — full-featured command line interface:
  - `zerra init` — start the Docker stack and open the dashboard
  - `zerra doctor` — prerequisites and health check
  - `zerra scan <path|url>` — enqueue a scan from the terminal
  - `zerra vault` — credential management (list / set / delete / github-token)
  - `zerra logs` — stream service logs
  - `zerra stop` — stop all services
  - `zerra update` — pull latest images and restart
- **One-line installer** (`install.sh` / `install.ps1`) for macOS, Linux, and Windows
- **Production-ready `compose.yaml`** with:
  - Named volumes for vault and Postgres data
  - `unless-stopped` restart policies
  - JSON structured logging
  - GHCR image references for tagged deployments (`ZERRA_VERSION=x.y.z`)
  - Healthchecks on all services with startup grace periods
- **Async scan queue** (`/v1/queue/*`) — non-blocking scan job submission via API
- **Encrypted credential vault** (`/v1/vault/*`) — OS keychain + AES-256-GCM fallback
- **Policy engine** (`/v1/policy/*`) — evaluates `zerra.yml` against scan results
- **Sandbox API** (`/v1/sandbox/*`) — Docker sandbox status and cleanup
- **LLM fix generation** (`/v1/findings/{id}/llm-fix`) — Ollama → Anthropic → OpenAI priority chain
- **Webhook security** (`/v1/webhooks/github/secure`) — HMAC-SHA256 verified webhooks
- **LLM backend status** (`/v1/llm/backends`) — reports available AI providers
- **GitHub Release workflow** — multi-arch Docker images (amd64 + arm64) + npm publish on git tag
- **INSTALL.md** — comprehensive getting-started and troubleshooting guide
- **Expanded `.env.example`** — full documentation for every configuration variable
- **Security rules** for 8 languages: Python, TypeScript, JavaScript, Go, Java, PHP, Rust, generic
- 31 passing unit tests covering all architecture modules

### Changed
- `compose.yaml` now uses service-specific Docker images and volumes
- `nginx.conf` now proxies dashboard, gateway, and inference on separate paths
- `zerra.yml` default policy updated with blocked CWEs (CWE-89, CWE-798, CWE-502)

### Infrastructure
- Docker images published to `ghcr.io/sjsreehari/zerra-*` on release
- CLI published to npm as `@zerra/cli`

---

## 0.1.0 — 2026-09-15

### Added
- Initial release of the Zerra security platform
- **LangGraph agent** — Python 3.11 AI agent with Ollama integration
- **FastAPI inference service** — REST API for policy evaluation, scan orchestration, and reporting
- **Go gateway** — JWT authentication, subdomain routing, and OWASP API Top 10 scanning
- **Next.js 15 dashboard** — dark-mode web interface with Findings, Repositories, Scans, and Threats views
- **Scanner engine** — SAST (custom YAML rules), SCA (OSV API), and entropy-based secret detection
- **Fix engine** (`@zerra/fix-engine`) — unified diff validation, `git apply --check`, test runner, and Anthropic fallback
- **Credential vault** (`@zerra/cli`) — OS keychain + AES-256-GCM encrypted file fallback
- **Prisma schema** — shared PostgreSQL models for scans, findings, and repositories
- **SARIF export** — OASIS SARIF 2.1.0 compatible output
- **Docker Compose stack** — Postgres 16, Go gateway, Python inference, Next.js dashboard, Nginx
