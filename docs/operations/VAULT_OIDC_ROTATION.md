# Vault OIDC federation and automatic rotation

## Security model

Shadow313 Actions authenticate to HashiCorp Vault with the GitHub Actions OIDC JWT
provider. No Vault token, AppRole secret ID, cloud access key, or fallback
GitHub Actions secret is stored in the repository. The workflow receives a
short-lived Vault token and reads database credentials from a Vault database
secrets engine. Vault issues leased credentials and revokes them at lease
expiry. A scheduled workflow can request rotation of a configured database
root or static role credential.

OIDC authentication is not itself a secret-rotation mechanism. The issuing
system must support rotation, and the new credential must be distributed to
its consumers before the old credential is revoked. The included rotation
workflow implements HashiCorp Vault database engine rotation only; it does not
claim to rotate arbitrary third-party API keys (Vercel, threat-intelligence
providers, JWT signing keys, etc.). Those require provider-specific rotation
integrations, consumer reload/overlap, health verification, and revocation.

## Required GitHub repository variables

Configure these under **Settings → Secrets and variables → Actions → Variables**:

| Variable | Purpose |
|---|---|
| `VAULT_ADDR` | HTTPS address of the Vault cluster |
| `VAULT_ROLE` | Vault JWT auth role bound to this repository and permitted GitHub ref/environment |
| `VAULT_DB_ROLE` | Vault database secrets-engine role used for short-lived CI credentials |
| `VAULT_ROTATION_PATH` | Approved `database/rotate-root/<connection>` or `database/rotate-role/<role>` endpoint |

No static Vault token should be configured as a GitHub secret.

## Vault-side configuration

1. Enable the JWT auth method and configure its issuer as `https://token.actions.githubusercontent.com`.
2. Bind the role to audience `https://github.com/piyyy314` (or the audience configured for your Vault JWT auth method).
3. Bind the subject narrowly to `repo:piyyy314/Shadow313-Nexus:ref:refs/heads/master` for protected-branch jobs. If release or environment jobs are needed, create separate narrowly scoped roles rather than wildcard subjects.
4. Grant only read access to `database/creds/<VAULT_DB_ROLE>` and update access to the single configured database rotation endpoint. Do not grant broad `sys/*` or unrestricted secret access.
5. Configure the Vault database secrets engine, connection, role, TTL, maximum TTL, and rotation policy. Prefer a separate Vault cluster/HA failure domain for production.
6. Configure Vault audit devices and alert on failed logins, denied paths, rotation failures, and lease-expiry anomalies.
7. Test credential issuance, consumer connectivity, rotation, and revocation in a non-production database before enabling production use.

## Runtime application secrets

Production services should authenticate to Vault using their own workload identity
(Kubernetes auth, cloud workload identity, or an appropriately scoped JWT role).
They should fetch secrets at runtime, cache only for the lease duration, renew
leases when supported, reload clients after rotation, and fail closed when renewal
or re-authentication fails. GitHub Actions OIDC is for GitHub-hosted workflow
jobs; it is not a substitute for the runtime workload's identity.

For static API keys, implement one rotation adapter per issuer. Each adapter must
create a replacement key, deploy it to Vault, verify all consumers with the new
key, then revoke the old key. Keep a bounded overlap period and emit an audit
receipt containing identifiers and timestamps only—never secret values.

## Operational controls

- The scheduled workflow runs daily and can also be dispatched manually.
- Rotation requests are restricted to Vault database rotation endpoints.
- Values and Vault tokens are not printed or uploaded as artifacts.
- A failed Vault login, credential read, or rotation request fails the job.
- Keep branch protection requiring the Vault and security workflows where
  applicable. Do not mark skipped or quota-blocked scans as passing.
- The existing local OS-keychain vault remains for developer workstation use;
  it is not a replacement for central production secret management.
