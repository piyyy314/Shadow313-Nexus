# Legacy infrastructure notes — not an approved deployment target

**Status: archived reference material. No Hetzner server is purchased, provisioned, or approved for production.**

The public static website is served by the Cloudflare Pages project `shadow313-nexus`.
Cloudflare DNS is authoritative for `shadow313.com` and `shadow313.dev`.
The authenticated Python API, worker services, and persistent production database
are **not deployed**. The backend provider and deployment topology remain
undecided.

This directory contains historical provisioning scripts retained for audit
and reference only. **Do not execute them** or create infrastructure from them
without a separately reviewed architecture decision, budget approval, threat
model, and deployment plan.

## Current hosting boundary

| Component | Current state |
|---|---|
| Public static site | Cloudflare Pages production deployment succeeded; four custom domains report active in Cloudflare API; direct public HTTP/TLS probe pending |
| DNS | Both Cloudflare zones active; apex and `www` CNAME records point to Pages; wildcard records absent; DNSSEC disabled |
| Registrar | External registration; transfer to Cloudflare Registrar not yet completed |
| Python API | Not hosted |
| Database / persistent receipts | Local implementation only; no production service volume |
| Background workers | Not hosted |
| Backend provider | Not selected |

## Legacy files

| File | Historical purpose | Current instruction |
|---|---|---|
| `create_vps.sh` | Creates a Hetzner Cloud server | Do not run |
| `bootstrap.sh` | Broad host bootstrap | Do not run |
| `provision.sh` | SSH and WireGuard provisioning | Do not run |
| `setup_wireguard_client.sh` | Workstation tunnel setup | Do not run |

These scripts have not been approved as a production deployment path. Their
package choices, network exposure, service assumptions, firewall rules,
secrets handling, storage layout, and recovery procedures require a fresh
review before reuse.

## Backend acceptance requirements

A future backend must not be declared operational until all of the following
are verified:

1. Provider and region selected against measured workload, data residency,
   latency, and budget.
2. Host identity, SSH access, default-deny firewall, patching, and hardening
   validated.
3. API authentication, authorization, rate limits, request bounds, and TLS
   verified end to end.
4. Database persistence, encryption, backup, restore, and retention tested.
5. Signing-key custody, trusted public-key pinning, rotation, and recovery
   procedures reviewed.
6. Monitoring, structured logs, alerting, incident response, and recovery
   drills validated.
7. Public DNS is added only after the service is deployed and health-checked.

Do not create or point `api.shadow313.com` at an unprovisioned service.
The public static site must continue to report backend-dependent functions as
unavailable until a real, authenticated backend is deployed and independently
tested.
