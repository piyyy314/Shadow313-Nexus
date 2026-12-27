# Memory SOC

This package provides persistent, tenant-scoped event memory and explainable
memory-aware agent scoring. It is an additive module; it does not silently
replace the existing V4 orchestrator or threat predictor.

## Minimal integration

```python
from shadow313.v4.memory_soc import MemorySOCService

soc = MemorySOCService(database="var/memory_soc.sqlite3")
result = soc.process(
    {
        "event_id": "sensor-event-0001",
        "tenant_id": "tenant-01",
        "event_type": "authentication_failure",
        "src_ip": "192.0.2.10",
        "severity": 0.7,
        "tactic": "credential_access",
    },
    embedding=feature_extractor(event),
)
```

The embedding must come from a real, versioned feature extractor or model.
The service deliberately does not generate placeholder embeddings.

## Operational properties

- SQLite persistence with WAL and explicit transaction/connection handling.
- Tenant-scoped retrieval and composite event identity.
- Cosine similarity over caller-supplied vectors; this is a small-installation
  baseline, not a distributed vector database.
- Entity identifiers are SHA-256 pseudonymized for graph keys. This is not
  encryption or a substitute for access controls.
- Stored event payloads use an explicit allowlist.
- Agent findings are explainable heuristic risk signals, not calibrated
  probabilities and not LLM-generated analysis.
- Consensus recommends investigation or monitoring only. It never isolates
  hosts, blocks traffic, or executes response actions.
- Agent weights change only through explicit analyst-labelled feedback and
  remain bounded.

## Before production

Add authenticated tenant identity at the API boundary, encryption at rest,
retention/deletion policies, migration/versioning, backup/restore tests,
rate limits, audit logging, and a measured embedding model. Run the focused
tests and full repository CI before promotion.
