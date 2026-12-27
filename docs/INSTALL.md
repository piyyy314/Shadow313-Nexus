# Shadow313 NEXUS — Install & Activation Guide
**Version:** v4.0.0  
**Local-first security toolkit · optional quantum simulation · post-quantum signing research**

---

## Quick Start (3 commands)

```bash
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus
pip install -e . && shadow313
```

---

## 1. Check if Shadow313 is already installed

**Linux / macOS:**
```bash
ls ~/shadow313
# Look for: shadow313/, pyproject.toml, README.md
```

**Windows (PowerShell):**
```powershell
ls $HOME\shadow313
```

If you see project files → already cloned. If "No such file or directory" → proceed to Step 2.

---

## 2. Download Shadow313

```bash
# Linux / macOS
cd ~
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus

# Windows (PowerShell)
cd $HOME
git clone https://github.com/piyyy314/Shadow313-Nexus.git
cd Shadow313-Nexus
```

---

## 3. Create and activate a virtual environment

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Your prompt will show `(.venv)` when active.

---

## 4. Install Shadow313

```bash
pip install --upgrade pip
pip install -e ".[full,pqc]"
```

This installs:
- Shadow313 CLI (`shadow313` command)
- The packaged V1–V4 Python modules and core runtime dependencies
- The full optional runtime set. `pyspx` is only used by the experimental SLH-DSA path; its presence does not make SLH-DSA the production signing algorithm.
- Additional integrations can be installed with the declared extras in `pyproject.toml` (for example, `.[ai]`, `.[dashboard]`, `.[postgres]`, or `.[rag]`).

---

## 5. Verify kernel activation

```bash
python3 - << 'EOF'
from shadow313.temporal313 import Temporal313Protocol
from shadow313.quantum_middleware import QuantumMiddleware
from shadow313.thought_engine import QuantumThoughtEngine

print("Shadow313 kernel imports OK")
EOF
```

**Expected output:**
```
Shadow313 kernel imports OK
```

**What these map to in v4:**

| v1 Import | v4 Module | Purpose |
|-----------|-----------|---------|
| `temporal313.Temporal313Protocol` | `TemporalBindingEngine` | 313-BIND receipt chain |
| `quantum_middleware.QuantumMiddleware` | `QuantumNEXUSModule` | QKD + HNDL analysis |
| `thought_engine.QuantumThoughtEngine` | `AgentOrchestrator` | Agentic auto-chain |

---

## 6. Run the Shadow313 CLI

```bash
shadow313
```

**Expected output:**
```
============================================================
 SHADOW313 NEXUS v4 — Local-First Security Intelligence CLI
============================================================
Commands:
  recon    - Reconnaissance (DNS, ports, subdomains)
  vuln     - Vulnerability analysis (CVE, EPSS, KEV)
  network  - Network forensics (PCAP, flows, anomalies)
  defense  - CIS benchmark audit + hardening
  quantum  - Post-quantum cryptography audit
  temporal - 313-BIND temporal binding receipts
  plugins  - Plugin management (ML-DSA-65 signed)
  exit     - Quit
============================================================
(shadow313) #>
```

---

## 7. Verify post-quantum signing (optional)

The current DW-1 signing path uses real ML-DSA-65 through `pqcrypto`. This is an implementation status, not a claim that the package is a FIPS-validated cryptographic module. SLH-DSA and ML-KEM remain simulated; HSM-backed key storage is not deployed, and IPFS anchoring is not active in production.

Run the focused regression tests:

```bash
python -m pytest tests/unit/quantum_platform/test_binding.py tests/unit/v4/test_dw1_ml_dsa.py -q
```

Check the exact GitHub Actions run for the commit being released. Do not infer production readiness from a local import or simulator output.

---

## 8. Run the test suite (optional — verifies full installation)

```bash
python -m pytest tests/ -q --tb=short
# Use the current GitHub Actions run for the verified pass count.
```

---

## 9. Run the security posture scanner (optional)

```bash
python scripts/shadow313_posture_scanner.py
# Expected: Overall Posture: GREEN (CRIT=0 HIGH=0)
```

---

## 10. Reactivating Shadow313 later

```bash
# Linux / macOS
cd ~/Shadow313-Nexus
source .venv/bin/activate
shadow313

# Windows (PowerShell)
cd $HOME\Shadow313-Nexus
.\.venv\Scripts\Activate.ps1
shadow313
```

---

## Optional Dependencies

| Feature | Install Command | Purpose |
|---------|----------------|---------|
| Quantum circuits | `pip install qiskit qiskit-aer` | Qiskit classifier |
| ML-DSA-65 | `pip install pqcrypto` | Real DW-1 signing implementation used by the current signing path |

| HSM adapter (future) | `pip install python-pkcs11` | Optional integration dependency; HSM-backed key storage is not deployed |
| PDF reports | `pip install weasyprint` | PDF export |
| ChromaDB RAG | `pip install chromadb` | Vector knowledge base |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `No module named 'shadow313'` | Run `pip install -e .` inside the project directory |
| `No module named 'pytest'` | Run `pip install pytest pytest-asyncio` |
| `pyspx not found` | Only experimental SLH-DSA code paths are affected; ML-DSA-65 DW-1 tests use `pqcrypto`. |
| `Posture: RED — pytest not importable` | Run `pip install pytest` |
| `shadow313: command not found` | Activate venv: `source .venv/bin/activate` |
| Signing status reports `simulated` | Do not treat the HMAC-based development mode as a production signature; verify the ML-DSA-65 DW-1 path and its tests. |

---

## Architecture Overview

```
shadow313/
├── cli/main.py              ← Entry point: shadow313 command
├── core/                    ← Kernel: session, config, AI engine, crypto
│   ├── crypto_store.py      ← AES-256-GCM + Argon2id
│   ├── binding_sdk/         ← 313-BIND SDK (Binder313, BindReceipt)
│   └── intelligence_graph.py
├── v4/                      ← NEXUS v4 built-in modules (latest audit inventory: 54 across V1–V4; count definitions may differ)
│   ├── temporal_binding/    ← 313-BIND receipts; ML-DSA-65 path; optional IPFS anchoring (not active in production)
│   ├── ghost_watch/         ← ACTS/WE-FORGE + CADL + TARTARUS + VALKYRIE
│   ├── aegis/               ← CADL engine + PE analyzer + DNS intercept
│   ├── detection/           ← NEXUS ML + LIF + enforcement + zero-evasion
│   ├── quantum_nexus/       ← QKD + HNDL + Qiskit classifier
│   └── satellite/           ← VSAT + ground segment sweep + CWMP hardening
├── temporal313.py           ← v1 shim → TemporalBindingEngine
├── quantum_middleware.py    ← v1 shim → QuantumNEXUSModule
└── thought_engine.py        ← v1 shim → AgentOrchestrator
```

---

*Shadow313 NEXUS v4 · 2026*  
*PQC status: ML-DSA-65 implementation present; SLH-DSA and ML-KEM simulated; HSM integration pending. No FIPS validation or CMMC certification claim.*