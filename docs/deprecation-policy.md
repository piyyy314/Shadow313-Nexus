# Deprecation and lifecycle policy

Last reviewed: 2026-12-01

## Lifecycle states

- Supported: documented interfaces with direct tests and an owner.
- Maintenance: security and compatibility fixes only; no new features.
- Experimental: opt-in, may change without compatibility guarantees, and must be labelled as such.
- Deprecated: replacement identified; migration guidance and removal window published.
- Retired: no longer shipped or supported; consumers and documentation removed or redirected.

## Requirements before deprecation

1. Identify all imports, CLI commands, API routes, plugins and package consumers.
2. Publish a replacement or state that no replacement exists.
3. Add a migration note and target release/window.
4. Preserve security fixes during the announced support period.
5. Remove only after tests prove no supported consumer depends on the component.

## Version-generation guidance

The repository contains v2/v3/v4 generations and standalone project trees. A directory name does not imply current support. The canonical package version in pyproject.toml is authoritative; avoid independently maintained version constants where generated metadata can be used.

## Legacy v3 bridge

The v3 bridge references four modules absent from the audited checkout: lstm_detector, incident_response, ztas.tpm_sealed_attestation, and ztas.hypervisor_attestation_bridge. Until these implementations are restored and tested, affected bridge features must report unavailable/degraded status. Do not add success-shaped placeholder modules or claim those capabilities are operational.

## Removal rule

No lab, legacy or standalone directory is removed solely for cosmetic cleanup. First establish ownership, migrate active consumers, preserve useful history, update documentation and run the full regression suite.
