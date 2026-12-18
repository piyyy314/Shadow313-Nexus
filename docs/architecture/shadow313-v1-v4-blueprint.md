# Shadow313 NEXUS v1-v4 architecture blueprint

## Evidence status

This blueprint describes repository boundaries visible at the PR base commit and does not claim that every optional integration is configured, hosted, or production-ready.

- **v1 foundation:** local-first Python package, CLI, core services, analysis modules, plugins, tools, API boundary, tests, and static website.
- **v2 compatibility layer:** `shadow313/v2/` adapters and versioned behavior layered on the shared core.
- **v3 integration layer:** `shadow313/v3/` plus optional integrations, local AI/Ollama, API adapters, SDK, platform components, and NEXUS toolkit boundaries.
- **v4 orchestration layer:** `shadow313/v4/` coordinating current modular capabilities while retaining explicit unavailable states for unconfigured services.
- **quantum subsystem:** opt-in `shadow313/quantum_platform/`, quantum middleware, thought engine, and temporal binding. Simulator output is not physical quantum hardware output or certified randomness.
- **delivery boundary:** Vercel hosts the allowlisted static website. The Python backend is not currently a hosted production service. Hetzner remains planned infrastructure.
- **validation boundary:** tests, scripts, packaging checks, GitHub Actions, security scans, and evidence reports gate integration.

## MSM status

No source-grounded Medical Stimulation Module implementation was found during the PR review. MSM is therefore **not represented as an implemented capability**. Any future MSM proposal must remain synthetic, non-diagnostic, non-treatment, incapable of controlling physical stimulation or medical devices, and subject to a separate architecture decision, safety review, and tests.

## Diagram

![Shadow313 NEXUS v1-v4 blueprint](shadow313-v1-v4-blueprint.svg)

## Interpretation

The version directories are shown as compatibility and orchestration layers around shared runtime components, not as four independent products. The command registry and executable tests remain the source of truth for available behavior. Documentation, website copy, or an architecture box alone is not implementation evidence.
