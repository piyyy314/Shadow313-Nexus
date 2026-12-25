# Shadow313 NEXUS

**Defensive security engineering, post-quantum research, and local-first analysis — in one toolkit.**

Shadow313 NEXUS is a Python security-engineering platform for authorized
defensive work: reconnaissance, vulnerability analysis, defensive hardening,
network analysis, threat intelligence, automation, and reporting, with
post-quantum cryptography research built in. It is designed to run locally
first, so analysis can stay on your own machine instead of depending on a
hosted service.

> **Status:** Private, actively developed research platform. This README
> describes what the toolkit provides today and labels planned work as
> planned. It does not claim certification, compliance approval, or
> independent evaluation — see [Honest status](#honest-status).

## What you can do with it

- **Assess authorized targets** — run reconnaissance and vulnerability
  analysis workflows against systems you own or are explicitly authorized
  to test.
- **Harden defenses** — apply defensive checks and review hardening guidance
  for hosts and networks you operate.
- **Map detection coverage** — review coverage against a curated set of
  MITRE ATT&CK techniques and see where detection, blocking, or monitoring
  is claimed, and where the gaps are.
- **Sign and verify provenance** — create and verify ML-DSA-65 signatures
  and SHA3-256 digests so artifacts and handoffs can be checked for
  tampering.
- **Experiment with quantum tooling** — plan and run simulator-based
  quantum circuits (for example Bell-state preparation and QRNG circuits)
  and bind results to signed provenance records.
- **Automate and report** — script repeatable checks through the CLI and
  Python package, and produce reports an analyst can review.
- **Use local AI, optionally** — connect a local model provider for
  analysis assistance without sending data to a cloud service by default.

## Tools provided

Availability varies by module and optional dependency. The CLI help and
command registry are the source of truth for what is installed in your
checkout:

```bash
shadow313 --help
shadow313 commands
shadow313 commands --all
```

| Tool | What it provides |
|---|---|
| `shadow313 recon` | Reconnaissance workflows for authorized targets |
| `shadow313 vuln` | Vulnerability analysis workflows |
| `shadow313 defense` | Defensive hardening checks and guidance |
| `shadow313 quantum` / `shadow313-quantum` | Post-quantum and quantum-platform tooling (opt-in extra) |
| `shadow313 qte` | Quantum Thought Engine: plan and run simulator-based circuits, check status and history |
| `shadow313 agent` | Agent-assisted planning for security and quantum tasks |
| `shadow313 bind` / `shadow313 verify` | Create and verify signed provenance bindings for payloads and results |
| `shadow313 nexus` | Platform-level commands tying the toolkit together |
| `shadow313 skill` | Discover and structurally validate repository-local skills |
| Python package & SDK | Importable library surface for automation and integration |

Optional capabilities include a local AI model provider and optional local
IPFS anchoring of provenance records. Cloud AI providers, if deliberately
enabled, may transmit prompts or analysis data outside the local machine —
review provider terms and data handling before enabling them.

## Quick start

Requirements: Python 3.11 or newer and Git. A virtual environment is
recommended.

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
shadow313 --help
```

For the broader optional dependency set, install `".[full]"`; for the
quantum subsystem, install `".[quantum]"`. The package defines two console
entry points, `shadow313` and `s313-cli`. There is no implied PyPI release:
until an official release is published, install from a reviewed source
checkout.

A first look at the quantum tooling (simulator-based, not physical quantum
hardware):

```bash
shadow313 qte status
shadow313 qte plan "prepare an entangled Bell pair"
shadow313 run "prepare an entangled Bell pair" --shots 1024
```

Unsupported algorithms are rejected rather than simulated with fabricated
results, and telemetry is disabled by default.

## Honest status

Claims in security tooling should be checkable. Here is where this project
stands, stated plainly:

| Area | Status today |
|---|---|
| ML-DSA-65 signatures | **Implemented and real** — used for provenance signing and verification. No external cryptographic certification (for example CMVP) is claimed. |
| ML-KEM hybrid key exchange | **In review, not merged** — an ML-KEM-768 + X25519 hybrid for session encryption is proposed in pull request #329. It is not part of the released code until that work is reviewed and merged. |
| MITRE ATT&CK coverage | **Computed from a hand-authored map** — of 50 curated technique records, 40 are labelled detected-or-blocked and 49 detected-or-monitored. These figures are arithmetic over our own labels, not a MITRE evaluation and not the full ATT&CK Enterprise matrix. |
| Quantum results | **Simulator output** — circuits run on a local simulator (Qiskit Aer). Results are not physical quantum hardware output or certified randomness. |
| Certifications & compliance | **None claimed** — no FedRAMP authorization, SOC 2, CMMC, or similar approval. Any roadmap material on those topics describes future readiness work, not current status. |
| Availability | **Private repository** — access is limited to authorized collaborators. A feature description is not proof that an external integration is configured or a hosted service is running. |

Where a number appears in project material, it should be traceable to
source data or a saved test report. If you find a claim that is not,
please open an issue — correcting it is a priority, not an embarrassment.

## Roadmap

Plans are direction, not commitments or dates. Items move to "today" only
when merged and evidenced.

**Now — prove what exists**

- Saved, reproducible test evidence (reports committed or attached to
  releases) so headline figures can be checked by anyone with access.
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

Shadow313 NEXUS is intended for defensive security work, authorized
assessments, research, and isolated labs.

- Obtain written authorization before scanning or testing third-party
  systems.
- Prefer passive or lab modes when evaluating unfamiliar capabilities, and
  use lab-only modes for exploit demonstrations or controlled malware
  execution.
- Treat detections as analyst signals, not proof of compromise.
- Review generated commands and remediation before execution.
- Protect API credentials, signing keys, session data, and collected
  evidence. Never commit secrets or populated environment files.
- Do not expose a development API directly to the public internet.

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
without review.

## Security

Please review [SECURITY.md](SECURITY.md) before reporting a vulnerability.

## License

Shadow313 NEXUS is distributed under the [MIT License](LICENSE).
