<div align="center">

# ⌬ SHADOW313 NEXUS //

**Local-First AI-Powered Security Intelligence CLI — NEXUS Edition**

```
  ███████╗██╗  ██╗ █████╗ ██████╗  ██████╗ ██╗██████╗
  ██╔════╝██║  ██║██╔══██╗██╔══██╗██╔═══██╗██║╚════██╗
  ███████╗███████║███████║██║  ██║██║   ██║██║  ▄███╔╝
  ╚════██║██╔══██║██╔══██║██║  ██║██║   ██║██║ ▄██╔╝
  ███████║██║  ██║██║  ██║██████╔╝╚██████╔╝██║ ██████╗
  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═╝╚═════╝
  v4.0.0-NEXUS  |  Post-Quantum Security Intelligence
```

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg?style=for-the-badge&logo=python)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![Local-First](https://img.shields.io/badge/Local--First-Offline_Capable-2ea44f.svg?style=for-the-badge)](.)
[![Authorized Use Only](https://img.shields.io/badge/Authorized_Use-Only-grey.svg?style=for-the-badge)](#responsible-use)

**Recon · Vulnerability Intelligence · Defensive Hardening · Network Intelligence · Post-Quantum Research**

*Four generations of security tooling — v1 core, v2 intelligence, v3 enterprise/lab, v4 NEXUS — from one CLI: `shadow313 <command>`.*

</div>

> **Authorized use only.** Use this toolkit only on systems you own or have
> explicit written permission to test, in labs, or in CTF/scope-bound
> programs. Active modes send traffic. You are responsible for staying
> inside your authorization and the law.

## Features

- **One CLI, four generations of tools** — from core recon/vuln/defense
  through agentic chaining, SIEM forwarding, and post-quantum provenance.
- **Local-first by design** — analysis runs on your machine; a local AI
  model provider is optional, and telemetry is disabled by default in the
  quantum tooling.
- **Analyst-grade enrichment** — CVE/CVSS triage enriched with EPSS scores
  and the CISA Known Exploited Vulnerabilities (KEV) catalog, plus MITRE
  ATT&CK mapping of findings.
- **Defensive depth** — CIS benchmark auditing, cloud/Kubernetes/Terraform
  hardening checks, container and Active Directory auditing.
- **Post-quantum research built in** — ML-DSA-65 signing for provenance,
  PQC migration scanning, and simulator-based quantum circuits with signed
  result bindings.
- **Reports and integrations** — HTML/PDF reports, SARIF/JSON/JUnit CI
  output, STIX 2.1 import/export, and SIEM forwarding.

## Installation

Requirements: Python 3.11 or newer and Git. A virtual environment is
recommended.

There is **no PyPI release** — install from a reviewed source checkout:

```bash
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus

python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e .
shadow313 --help
```

The core install is deliberately small. Optional extras enable the heavier
tool groups — install only what you need:

```bash
python -m pip install -e ".[recon]"     # DNS / WHOIS recon helpers
python -m pip install -e ".[network]"   # packet capture / PCAP analysis
python -m pip install -e ".[browser]"   # browser-based recon
python -m pip install -e ".[cloud]"     # cloud hardening checks
python -m pip install -e ".[rag]"       # RAG knowledge base
python -m pip install -e ".[ml]"        # ML anomaly detection
python -m pip install -e ".[quantum]"   # quantum simulator + PQC signing
python -m pip install -e ".[reports]"   # PDF report generation
python -m pip install -e ".[full]"      # broad optional set
python -m pip install -e ".[dev]"       # test / development tooling
```

For contributors, run the test suite after installing the development extra:

```bash
pytest -q
```

Entry points: `shadow313` and `s313-cli` (main CLI), and
`shadow313-quantum` (quantum platform CLI, with the `quantum` extra).

## Usage

Start with the built-in help and command registry — they are the source of
truth for what is installed and which handlers are available in your
checkout:

```bash
shadow313 --help
shadow313 commands
shadow313 commands --all
shadow313 status
```

Typical authorized workflows:

```bash
# Passive-first reconnaissance of a target you are authorized to test
shadow313 recon --target example.com --mode passive

# Vulnerability analysis enriched with EPSS + CISA KEV
shadow313 vuln --target example-service --epss --kev

# Defensive audit against a CIS profile (review before applying anything)
shadow313 defense --audit --profile cis-level1

# Post-quantum audit of a TLS endpoint or a codebase
shadow313 quantum --scan-host example.com:443
shadow313 quantum --scan-code ./my-project --lang python

# CI gate with SARIF output for code-scanning dashboards
shadow313 cicd --scan --output sarif --threshold high

# Quantum Thought Engine (simulator-based; needs the quantum extra)
shadow313 qte status
shadow313 qte plan "prepare an entangled Bell pair"
shadow313 run "prepare an entangled Bell pair" --shots 1024
```

Every command has its own help: `shadow313 <command> --help`. Optional
modules may require the matching extra above, system packages, elevated
permissions (for example packet capture), or credentials for external
feeds you deliberately enable.

## Tools by generation

### v1 — Core modules (the original toolkit)

| Command | What it does |
|---|---|
| `shadow313 recon` | Reconnaissance — DNS, ports, OSINT, AI-assisted profiling (`--mode passive/active/full`) |
| `shadow313 vuln` | Vulnerability analysis — CVE lookup, CVSS, AI triage, dependency auditing |
| `shadow313 exploit` | Exploitation assistance — **advisory / lab mode only**, scope confirmation required |
| `shadow313 network` | Network intelligence — capture, PCAP analysis, anomaly detection, topology |
| `shadow313 defense` | Defensive hardening — CIS Level 1/2 audit, firewall review, remediation output (bash/Ansible) |
| `shadow313 quantum` | Post-quantum crypto audit — TLS endpoints, certificates, source code, migration reporting |
| `shadow313 plugin` | Plugin lifecycle — list, install, enable/disable, create, sign, verify |
| `shadow313 cicd` | CI/CD integration — SARIF/JSON/JUnit output, secret scanning, GitHub Actions / GitLab CI / pre-commit templates |
| `shadow313 docs` | Documentation, module reference, man pages |
| `shadow313 ask` / `learn` | AI-assisted security Q&A and interactive module tutorials |
| `shadow313 session` / `update` | UUID-scoped session management; local CVE/ExploitDB/KEV/EPSS database updates |

Also from v1: SARIF 2.1.0 output, secret scanning, CIS benchmark checks, a
plugin system with lifecycle hooks, and Ollama/OpenAI-compatible AI
backends (local-first; cloud providers only if you enable them).

### v2 — Intelligence, automation, and reporting

| Command | What it does |
|---|---|
| `shadow313 agent` | Agentic auto-chain execution with built-in plans (full pentest, quick vuln, defense audit, crypto audit) and approval gates |
| `shadow313 vuln --epss --kev` | EPSS exploit-probability scoring and CISA KEV enrichment with automatic critical promotion |
| `shadow313 attack-map` | Map session findings to MITRE ATT&CK; Navigator-compatible export |
| `shadow313 network --ml-anomaly` | ML anomaly detection over network features, with statistical fallback |
| `shadow313 network --ja3` | JA3/JA3S TLS fingerprinting against known-malicious signatures |
| `shadow313 network --dns-covert` | DNS covert-channel and DNS-over-HTTPS detection heuristics |
| `shadow313 campaign` | Parallel multi-target scanning campaigns with configurable concurrency |
| `shadow313 graph` | Intelligence graph queries, risk ranking, GraphML/GEXF export |
| `shadow313 serve` | Local web dashboard for findings and AI chat |
| `shadow313 report` | HTML/PDF security reports with executive summaries and embedded provenance receipts |
| `shadow313 threat-intel` | Threat-intelligence feed management and IOC enrichment |
| `shadow313 sandbox` | CVE reproduction in an isolated lab sandbox |
| `shadow313 cloud` | AWS, Kubernetes, and Terraform hardening audits |
| `shadow313 crypto-agility` | PQC migration scanning, planning snippets, and hybrid-TLS testing |
| `shadow313 rag` | Retrieval-augmented knowledge base over CVE/MITRE/OWASP/session material |
| `shadow313 plugin --sign` | Plugin code signing and trust-registry verification |

### v3 — Enterprise surface and lab analysis

| Command | What it does |
|---|---|
| `shadow313 browser-recon` | Browser-based SPA fingerprinting, CSP and security-header audit, API endpoint discovery |
| `shadow313 container-scan` | Container/Dockerfile linting, image CVE scanning, base-image risk scoring |
| `shadow313 ad-audit` | Active Directory auditing — Kerberoastable accounts, AS-REP roasting, delegation and password-policy review |
| `shadow313 siem` | Forward findings to Splunk, Elasticsearch, or Wazuh |
| `shadow313 collab` | Collaborative analyst sessions — shared findings, notes, and event timeline |
| `shadow313 malware` | Malware analysis sandbox — pattern matching, static binary analysis, lab-mode behavioral execution |

### v4 — NEXUS platform (current)

| Command | What it does |
|---|---|
| `shadow313 nexus` | NEXUS platform orchestration and security-posture reporting |
| `shadow313 temporal` | 313 Temporal Binding — signed cryptographic receipts for computations and handoffs, with optional anchoring |
| `shadow313 bind` / `verify` | Create and verify signed 313 provenance bindings for payloads and results |
| `shadow313 stix` | STIX 2.1 bundle import/export, IOC extraction, threat-intel ingestion |
| `shadow313 qte` / `run` / `chat` | Quantum Thought Engine — plan and run simulator-based circuits, interactive local quantum chat |
| `shadow313 mobile-api` | REST API server for a mobile companion app |
| `shadow313 finetune` | LoRA fine-tuning configuration and dataset generation from session findings |
| `shadow313 ledger` | Inspect and manage the append-only audit ledger |
| `shadow313 workflow` / `orchestrate` | Register and execute analyst workflows; run the AI agent orchestrator |
| `shadow313 skill` | Discover, inspect, and structurally validate repository-local skills |

Also in the current v4 CLI: `vanguard` (vulnerability-chain planning),
`aegis` and `cadl` (active-defense escalation control), `ghost-watch` and
`acts` (deception tooling), `quantum-nexus` (advanced quantum-security
research), `satellite` (VSAT ground-segment security), `threat-actor`
(profiling), `pe-analyze` (PE forensic reports), `dns-intercept` (OT/ICS
DNS exposure), `tools` (advanced tool suite), `simulate`, `benchmark`,
and `health` / `doctor` diagnostics. Run `shadow313 commands` for the
full, live list — availability depends on installed extras.

## Output and integrations

- **Reports:** HTML/PDF security reports; SARIF, JSON, and JUnit for CI.
- **Threat intel:** STIX 2.1 import/export; ATT&CK mapping with Navigator
  export; EPSS and CISA KEV enrichment.
- **SIEM:** Splunk, Elasticsearch, and Wazuh forwarding.
- **AI:** local model provider by default; OpenAI-compatible cloud
  backends only when deliberately configured — review data handling
  before enabling them.

## Honest status

Claims in security tooling should be checkable. Here is where this project
stands, stated plainly:

| Area | Status today |
|---|---|
| ML-DSA-65 signatures | **Implemented and real** — used for provenance signing and verification. No external cryptographic certification (for example CMVP) is claimed. |
| ML-KEM hybrid key exchange | **In review, not merged** — an ML-KEM-768 + X25519 hybrid for session encryption is proposed in pull request #329. It is not part of the released code until reviewed and merged. |
| MITRE ATT&CK coverage | **Computed from a hand-authored map** — of 50 curated technique records, 40 are labelled detected-or-blocked and 49 detected-or-monitored. Arithmetic over our own labels, not a MITRE evaluation and not the full ATT&CK Enterprise matrix. |
| Quantum results | **Simulator output** — circuits run on a local simulator (Qiskit Aer). Not physical quantum hardware output or certified randomness. Unsupported algorithms are rejected rather than faked. |
| Certifications & compliance | **None claimed** — no FedRAMP authorization, SOC 2, CMMC, or similar approval. Roadmap material on those topics is future readiness work, not current status. |
| Availability | **Source repository, no PyPI release** — install from a reviewed source checkout. A feature description is not proof an external integration is configured or a hosted service is running. |

Where a number appears in project material, it should be traceable to
source data or a saved test report. If you find a claim that is not,
please open an issue — correcting it is a priority, not an embarrassment.

## Roadmap

Plans are direction, not commitments or dates. Items move to "today" only
when merged and evidenced.

**Now — prove what exists**

- Saved, reproducible test evidence so headline figures can be checked by
  anyone with access.
- Review and land, or revise, the ML-KEM-768 + X25519 hybrid session
  encryption work (pull request #329).
- Keep documentation claims aligned with merged code; retire stale figures.

**Next — deepen the toolkit**

- Stronger key management for signing material, and hybrid transport
  security where a network service is offered.
- ATT&CK coverage backed by executed detection tests, not labels alone.
- A versioned, packaged release with release notes and a changelog.

**Later — earn external trust**

- Independent security review and, if pursued, formal evaluation paths.
- Compliance readiness work, described as readiness until an external
  assessor says otherwise.
- A decision on whether any hosted offering should exist alongside the
  local-first toolkit.

## Responsible use

- Obtain written authorization before scanning or testing third-party
  systems; stay inside the agreed scope.
- Prefer passive or lab modes when evaluating unfamiliar capabilities.
  Exploit and malware tooling is for isolated labs and CTFs.
- Treat detections as analyst signals, not proof of compromise, and
  review generated commands and remediation before execution.
- Protect credentials, signing keys, session data, and collected
  evidence. Never commit secrets.
- Do not expose a development API or dashboard directly to the public
  internet.

The presence of cryptographic, AI, or audit-related code does not by
itself establish certification, legal admissibility, tamper-proof
retention, or compliance with a security framework. Validate those
properties independently.

## Contributing

1. Open an issue for substantial changes or architectural decisions.
2. Create a focused feature or fix branch.
3. Add or update tests for behavior changes, and save the test evidence.
4. Run the relevant local checks.
5. Open a pull request describing scope, validation evidence, and impact.

Changes are reviewed before merging; nothing lands on the main branch
without review. See [CHANGELOG.md](CHANGELOG.md) for release history.

## Security

Please review [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## License

Shadow313 NEXUS is distributed under the [MIT License](LICENSE).
