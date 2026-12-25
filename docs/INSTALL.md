# Shadow313 NEXUS — Installation Guide

Shadow313 NEXUS is a Python security-engineering toolkit with a command-line interface and optional modules for defensive analysis, automation, post-quantum research, and related workflows.

## Requirements

- Python 3.11 or newer
- Git
- A virtual environment (recommended)

## Install from source

```bash
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus

python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\\Scripts\\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e .
```

For development and tests:

```bash
python -m pip install -e ".[dev]"
pytest -q
```

For the broader optional dependency set:

```bash
python -m pip install -e ".[full]"
```

## Optional capabilities

The project defines optional extras for selected AI, machine-learning, dashboard, database, reporting, reconnaissance, network, browser, cloud, post-quantum, and quantum workflows. Install only the extras required by the commands you plan to use. Some features may also require external tools, local services, or provider credentials.

## Discover commands

```bash
shadow313 --help
shadow313 commands
shadow313 commands --all
shadow313-quantum --help
```

Use command-specific help before running a tool:

```bash
shadow313 recon --help
shadow313 vuln --help
shadow313 defense --help
shadow313 quantum --help
shadow313 nexus --help
```

The installed CLI help is the authoritative source for available commands and options. Availability varies by version and installed dependencies.

## Responsible use

Use the toolkit only on systems and data you own or are explicitly authorized to assess. Prefer isolated labs and synthetic data when learning. Treat unavailable, skipped, failed, or rate-limited checks as incomplete rather than clean results. Review generated commands and high-impact actions before execution.

Do not place API keys, passwords, private keys, tokens, or confidential data in source code, examples, issue reports, or public documentation.
