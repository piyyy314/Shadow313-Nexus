# ⌬ SHADOW313 NEXUS // SECURITY ENGINEERING PLATFORM

**DEFENSIVE INTELLIGENCE · POST-QUANTUM RESEARCH · LOCAL-FIRST OPERATIONS**

[![CI](https://img.shields.io/github/actions/workflow/status/piyyy314/Shadow313-Nexus/shadow313-ci.yml?branch=master&label=CI)](https://github.com/piyyy314/Shadow313-Nexus/actions/workflows/shadow313-ci.yml)
[![Cloudflare Pages target](https://img.shields.io/badge/hosting-target%3A%20Cloudflare%20Pages-F38020?logo=cloudflare)](docs/hosting/CLOUDFLARE_PAGES.md)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

*A modular security-engineering toolkit spanning Python tooling, defensive analysis, APIs, local AI integrations, and a public static project site.*

**Operational boundary:** Cloudflare Pages serves the same public website on `shadow313.com`, `www.shadow313.com`, `shadow313.dev`, and `www.shadow313.dev`. `https://shadow313.dev/` is the canonical URL; the `.com` hostnames are alternate custom domains on the same Pages project. The production deployment from `master` succeeded on 2026-12-22 and Cloudflare reports all four domains active. Direct public HTTP/TLS verification remains incomplete. The Python API and local services are not a hosted production backend.


---

> **Deployment status:** Cloudflare Pages production deployment from `master`
> succeeded on 2026-12-22 (deployment `d3f619b9-1311-4459-b4f8-eecadfba6e35`,
> source commit `35895a806dae519342467cf08dfa54fc1988bec2`). Cloudflare API
> read-back reports `shadow313.com`, `www.shadow313.com`, `shadow313.dev`, and
> `www.shadow313.dev` as **active**, with HTTP domain validation active. A
> separate direct public HTTP/TLS route probe and security-header check remain
> to be recorded. The Python API and local services are **not deployed as a
> hosted production backend**. Cloudflare Pages is the only approved public
> static-site host; the Python API remains
> in the local Docker Compose stack until a remote backend is approved.

## Contents

- [Project overview](#project-overview)
- [Hosting architecture](#hosting-architecture)
- [Quick start](#quick-start)
- [CLI usage](#cli-usage)
- [Optional local services](#optional-local-services)
- [Repository structure](#repository-structure)
- [Configuration](#configuration)
- [Testing](#testing)
- [Security and responsible use](#security-and-responsible-use)
- [Deployment status](#deployment-status)
- [Contributing](#contributing)
- [License](#license)

## Project overview

The codebase includes capability areas for reconnaissance, vulnerability
analysis, defensive hardening, network analysis, post-quantum cryptography,
threat intelligence, automation, reporting, and selected integrations.

Availability varies by module and optional dependency. The CLI help and
command registry are the source of truth for commands and registered handlers.
A feature description or website page is not proof that an external integration
is configured or a hosted service is running.

## Hosting architecture

| Layer | Platform | Responsibility | State |
|---|---|---|---|
| Source control and CI | GitHub | Repository, pull requests, automated checks | In use |
| Public static website | Cloudflare Pages | Allowlisted static-site build and production delivery | Canonical production deployment succeeded; four custom domains active per Cloudflare API; direct public probe pending |
| Delivery artifacts | GitHub Actions artifacts | Versioned manifests and receipts retained per workflow policy | In use |
| DNS for `shadow313.com` | Cloudflare | DNS zone and record management | Zone active; apex and `www` CNAME proxied to Pages; Always Use HTTPS on; Universal SSL active; DNSSEC disabled |
| DNS for `shadow313.dev` | Cloudflare | DNS zone and record management | Zone active; apex and `www` CNAME proxied to Pages; Always Use HTTPS on; Universal SSL active; DNSSEC disabled |
| Legacy GitHub Pages | GitHub Pages | Old repository setting and homepage metadata | Still enabled but redundant; no dedicated Pages workflow found; retire after confirming no external consumers |
| Backend infrastructure | Not selected | Hosted API, database, and worker services | Not deployed |

GitHub repository metadata still reports GitHub Pages enabled and retains the legacy `piyyy314.github.io/Shadow313-Nexus` homepage. No dedicated Pages workflow was found. Cloudflare production and all four custom-domain validations are now active, so GitHub Pages is no longer needed as the production fallback. Cloudflare Pages is the public production host for both `.com` and `.dev`; `https://shadow313.dev` is canonical and the `.com` hostnames are alternate custom domains on the same Pages project. Retire the redundant GitHub Pages setting and legacy homepage metadata only after checking external consumers of the old `piyyy314.github.io` URL.

Delivery artifacts are retained as GitHub Actions artifacts. The
`.github/workflows/deliver.yml` workflow only builds versioned delivery files
and preserves them as GitHub Actions artifacts; it is not the Cloudflare Pages publisher. The Cloudflare Pages project is configured against this repository,
and the canonical production deployment has succeeded. Cloudflare reports all four custom domains active; direct public HTTP/TLS checks and security-header verification remain pending. All repository
changes are validated through pull-request checks before integration.

**Render, Netlify, and Railway are not part of the intended hosting
architecture.** Do not add a second frontend host or temporary backend provider
without an explicit architecture decision.

### Static website build

Cloudflare Pages runs the allowlisted static-site build:

```bash
node scripts/build-public-site.cjs --cloudflare-pages
```

The build publishes the files allowlisted by `site/public-files.json` into
`public-site/`. The repository is not served as a raw web root. Do not expose
Python source, private configuration, credentials, or internal assets by
loosening the publishing allowlist without review.

### Backend boundary

The repository includes Python API code and local Docker Compose services.
The Cloudflare Pages website is not the Python backend. Backend-dependent routes
must report an explicit unavailable state until a real backend has been
deployed, configured, authenticated, and health-checked.

Cloudflare Pages is the sole public website deployment target. Its Function
is deliberately static-only: it reports that the hosted Python backend
is not connected rather than pretending that local Docker services are public.
The Python API runs in the local Compose stack; no remote backend provider has
been selected. Never expose a backend key in browser code or public build variables.

## Quick start

### Requirements

- Python 3.11 or newer
- Git
- A Python virtual environment (recommended)
- Optional: Docker Engine and Docker Compose plugin for local services

### Install from source

```bash
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus

python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

For the broader optional dependency set:

```bash
python -m pip install -e ".[full]"
```

The package metadata defines two console entry points: `shadow313` and
`s313-cli`. PyPI publication is not implied by the repository name. Until an
official release is published, install from a reviewed source checkout.

For exact reproduction of the source baseline audited on 2026-11-22
(without relying on an unpublished PyPI package):

```bash
python -m pip install git+https://github.com/piyyy314/Shadow313-Nexus.git@f95c99b24613d781527f19550360987bedd362b1
```

This pin identifies the audited source baseline; it is intentionally not a
floating `master` reference. Review a newer commit before updating it.

## CLI usage

Start with the built-in help and command registry:

```bash
shadow313 --help
shadow313 commands
shadow313 commands --all
```

Explore available module options with the CLI help:

```bash
shadow313 recon --help
shadow313 vuln --help
shadow313 defense --help
shadow313 quantum --help
shadow313 nexus --help
```

Optional modules may require additional extras, system packages, permissions,
or external credentials. Use only targets and environments for which you have
explicit authorization. Prefer passive or lab modes when evaluating unfamiliar
capabilities.

## Optional local services

### Docker Compose

The Compose configuration starts Ollama, the NEXUS API, Open WebUI, a
Cloudflare-compatible static-site build, and local Nginx. It preserves named
volumes and does not start optional Telegram or RAG profiles by default.

The supported launcher creates missing local API/WebUI secrets without
overwriting non-empty values, validates Compose, starts the stack, waits for
the local static-site health endpoint, reports API/AI health separately, and opens a dashboard:

```powershell
.\scripts\open-dashboard.ps1 -Dashboard shiatoali
```

Bash / WSL / Git Bash:

```bash
bash scripts/open-dashboard.sh shiatoali
```

To start the stack without opening a browser:

```bash
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 shadow313-api ollama nginx
```

Do not run `docker compose down -v` as a troubleshooting shortcut; it deletes
persistent data volumes.

Do not commit a populated `.env` file. Keep API keys, tokens, signing material,
and database credentials in an appropriate secret store.

### Local dashboards and AI

The local dashboard server is available at `http://127.0.0.1:8080/docs/`.
The ShiatoAli SOC console defaults to that local API origin when opened through
the launcher. Enter the `SHADOW313_API_KEY` from your local `.env` in the
console; the key is held only in page memory and is not stored in localStorage.

The generated runtime badge checks `/api/status` every 15 seconds. On the
Cloudflare-hosted static site it reports that no remote backend is connected;
on the local Nginx site it reports the actual API and AI-backend state. Static
sample dashboards remain labelled as samples; their demo events are not live
security telemetry.

Ollama is the default local model provider. An external OpenAI-compatible
gateway requires an explicit `SHADOW313_AI_ENDPOINT` and `AI_GATEWAY_API_KEY`; no external gateway
is selected by default.

## Repository structure

| Path | Purpose |
|---|---|
| `shadow313/` | Primary Python package, CLI, API, core services, and modules |
| `shadow313_sdk/` | Python SDK |
| `shadow313_platform/` | Platform-level Python components |
| `nexus_toolkit/` | NEXUS toolkit components |
| `tests/` | Unit, integration, and regression tests |
| `functions/api/[[path]].js` | Cloudflare Pages Function; static-only until a separately hosted backend is approved |
| `shadow313/api/` | Local FastAPI backend served by Docker Compose |
| `site/` | Public-site allowlist and metadata |
| `index.html`, `assets/`, `about/`, `blog/`, `marketplace/`, `platform/`, `pricing/`, `tools/` | Public website source pages and assets |
| `docs/` | Technical documentation, runbooks, reports, and dashboards |
| `infra/hetzner/` | Legacy host-preparation material; not the approved deployment target |
| `docker/`, `Dockerfile`, `docker-compose*.yml`, `nginx.conf` | Container and local service configuration |
| `.github/workflows/` | CI, validation, security, release, and deployment workflows |
| `scripts/` | Build, validation, maintenance, and repository automation |
| `migrations/` | Database migration assets |
| `skills/` | Project engineering skills and workflow definitions |
| `cyber_lab/` | Lab materials and learning resources |

Supporting areas also include `ci/`, `ghost-watch-terminal/`, `local_bundle/`,
`ollama/`, `policies/`, `sentinelos/`, and `sigma/`. These are separate lab,
legacy, offline, or policy assets; they are not interchangeable with the main
Python package or public website. See [Repository Structure and Ownership](docs/REPOSITORY_STRUCTURE.md)
for the expanded map and organization rules. The current cross-repository
ownership and integration decisions are in
[Platform Integration Status](docs/PLATFORM_INTEGRATION_STATUS.md) and the
[Repository Relationship Audit](docs/REPOSITORY_RELATIONSHIP_AUDIT_2026-11-22.md).

## Configuration

Start with `.env.example` and the relevant service documentation. Common
configuration groups include:

- `SHADOW313_AI_*` — optional AI backend, model, and endpoint.
- `OPENAI_API_KEY` or `AI_GATEWAY_API_KEY` — provider credentials when that
  provider is deliberately enabled.
- Database settings — required only for optional database-backed services.
- Integration credentials — configure only integrations you intend to use.

Never place production credentials in example files, documentation, screenshots,
test fixtures, or commits.

## Testing

Install development dependencies, then run:

```bash
python -m pytest tests/ -q --tb=short
```

Useful local checks include:

```bash
python -m compileall -q shadow313 shadow313_sdk shadow313_platform nexus_toolkit
python -m ruff check .
python -m black --check .
```

Some checks require optional dependencies or system tools. GitHub Actions is
the authoritative record for a specific commit; inspect workflow runs and job
conclusions rather than relying only on the status badge.

## Security and responsible use

Shadow313 NEXUS is intended for defensive security work, authorized assessments,
research, and isolated labs.

- Obtain written authorization before scanning or testing third-party systems.
- Use lab-only modes for exploit demonstrations and controlled malware execution.
- Treat detections as analyst signals, not proof of compromise.
- Review generated commands and remediation before execution.
- Protect API credentials, signing keys, session data, and collected evidence.
- Do not expose a development API directly to the public internet.
- Review [SECURITY.md](SECURITY.md) before reporting a vulnerability.

The presence of cryptographic, AI, or audit-related code does not by itself
establish certification, legal admissibility, tamper-proof retention, or
compliance with a security framework. Validate those properties independently.

## Deployment status

The public static site and hosted backend are separate systems.

Before a hosted backend is considered operational, the project must complete:

1. Server selection based on API, database, worker, and storage requirements.
2. SSH-key access, firewall policy, OS updates, and host hardening.
3. Runtime and database deployment with persistent storage and backups.
4. Backend configuration, secret management, TLS, and restricted network access.
5. Health checks, logs, monitoring, restore testing, and incident procedures.
6. Cloudflare Pages route validation and backend integration tests using production-safe credentials.

Legacy host-specific scripts are documented in
[`infra/hetzner/README.md`](infra/hetzner/README.md). They are not an approved
provider decision; do not run them as a production deployment plan.

For release and integration decisions, see
[`docs/PLATFORM_INTEGRATION_STATUS.md`](docs/PLATFORM_INTEGRATION_STATUS.md)
and the [GitHub Actions history](https://github.com/piyyy314/Shadow313-Nexus/actions).

### Quantum Thought Engine CLI

After installing `pip install -e ".[quantum]"`, the local-first QTE commands are available:

```bash
shadow313 qte status
shadow313 qte plan "prepare an entangled Bell pair"
shadow313 agent "generate 8 quantum random bits" --shots 512
shadow313 run "prepare an entangled Bell pair" --shots 1024
shadow313 chat
shadow313 bind payload.json --output binding.json
shadow313 verify binding.json --trusted-public-key trusted-public-key.txt
shadow313 history --limit 50
shadow313 config
```

The positional `shadow313 agent "goal"` form invokes the quantum agent; the existing cybersecurity agent remains available through `shadow313 agent --plan quick_vuln`. Unsupported algorithms such as Shor are rejected rather than simulated with fabricated results. See the [Quantum Platform implementation plan](docs/architecture/quantum-platform-implementation-plan.md).

## Quantum platform subsystem

NEXUS now contains an isolated, opt-in quantum-computing subsystem under `shadow313/quantum_platform/`. It does not replace the security engineering toolkit.

Install its local simulator and post-quantum signature dependencies with:

```bash
pip install -e ".[quantum]"
shadow313-quantum status
shadow313-quantum plan "prepare an entangled Bell pair"
shadow313-quantum run "prepare an entangled Bell pair"
```

The initial implementation supports Bell-state preparation and simulator-based QRNG circuits on Qiskit Aer, plus SHA3-256 / ML-DSA-65 provenance and optional local IPFS anchoring. Aer output is simulated, not physical quantum hardware output or certified randomness. Shor, Grover, VQE, QAOA, remote providers and the broader algorithm catalogue remain explicitly staged until their implementations and validation gates are complete. Telemetry is disabled by default.

See [Quantum Platform implementation plan](docs/architecture/quantum-platform-implementation-plan.md) and [313 Temporal Binding specification](docs/quantum/313-temporal-binding.md).

## Contributing

1. Open an issue for substantial changes or architectural decisions.
2. Create a focused feature or fix branch.
3. Add or update tests for behavior changes.
4. Run relevant local checks.
5. Open a pull request with scope, validation evidence, and deployment impact.

Do not bypass required checks or review by pushing directly to the production
branch.

## License

Shadow313 NEXUS is distributed under the [MIT License](LICENSE).

## OmniSkill CLI

Shadow313 NEXUS includes repository-local skill discovery and structural validation. These commands use the Python standard library and do not start the NEXUS kernel or external AI services:

```bash
shadow313 skill list
shadow313 skill show shadow313-nexus-engineer
shadow313 skill validate
shadow313 skill validate shadow313-nexus-engineer
```

Use `--root /path/to/Shadow313-Nexus` to inspect another checkout. Validation checks skill metadata and local Markdown references; it does not claim to execute or certify the skill's behavior.


## Legacy automation

Historical workstation scripts that pushed directly to `master` or embedded personal access tokens in Git remote URLs are being retired. Use GitHub CLI authentication and the branch-based workflow documented in [docs/LEGACY_AUTOMATION.md](docs/LEGACY_AUTOMATION.md).


## Architecture and governance

See the [architecture audit](docs/ARCHITECTURE_AUDIT_2026-11-22.md), [architecture decision records](docs/adr/), and [legacy automation policy](docs/LEGACY_AUTOMATION.md) for system boundaries, security gaps, and supported contributor workflows.
