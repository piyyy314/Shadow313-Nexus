# Vault OIDC federation and automatic rotation

## Security model

Shadow313 Actions authenticate to HashiCorp Vault with the GitHub Actions OIDC JWT
provider. No Vault token, AppRole secret ID, cloud access key, or fallback
GitHub Actions secret is stored in the repository. The workflow receives a
short-lived Vault token and reads database credentials from a Vault database
secrets engine. Vault issues leased credentials and revokes them at lease
expiry. A scheduled workflow can rotate configured database credentials and
Shadow313-owned API keys stored in Vault KV v2.

OIDC authentication is not itself a secret-rotation mechanism. The issuing
system must support rotation, and the new credential must be distributed to
its consumers before the old credential is revoked. The included workflow
implements Vault database-engine rotation and Shadow313-owned API-key rotation.
It does not claim to rotate arbitrary third-party API keys (former hosting provider, Cloudflare,
threat-intelligence providers, external JWT issuers, etc.). Those require
provider-specific rotation integrations, consumer reload/overlap, health
verification, and revocation.

## Required GitHub repository variables

Configure these under **Settings → Secrets and variables → Actions → Variables**:

| Variable | Purpose |
|---|---|
| `VAULT_ADDR` | HTTPS address of the Vault cluster |
| `VAULT_ROLE` | Vault JWT auth role bound to this repository and permitted GitHub ref/environment |
| `VAULT_DB_ROLE` | Vault database secrets-engine role used for short-lived CI credentials |
| `VAULT_ROTATION_PATH` | Optional `database/rotate-root/<connection>` or `database/rotate-role/<role>` endpoint |
| `VAULT_API_KEYS_PATH` | Optional KV v2 path under `secret/data/shadow313/`; required to enable app API-key rotation |
| `VAULT_API_KEYS_FIELD` | API-key ring field; defaults to `API_KEYS_JSON` |
| `VAULT_API_KEY_OVERLAP_SECONDS` | Old/new key overlap; defaults to 86400 seconds |

No static Vault token should be configured as a GitHub secret.

## Vault-side configuration

1. Enable the JWT auth method and configure its issuer as `https://token.actions.githubusercontent.com`.
2. Set the Vault role's `bound_audiences` to exactly `https://github.com/piyyy313`. The workflow pins this value with `jwtGithubAudience` on all three Vault action invocations. If a custom audience is required, change `jwtGithubAudience` in all three invocations and set `bound_audiences` to the exact same value.
3. Bind the subject narrowly to `repo:piyyy314/Shadow313-Nexus:ref:refs/heads/master` for protected-branch jobs. If release or environment jobs are needed, create separate narrowly scoped roles rather than wildcard subjects.
4. Grant read access only to `database/creds/<VAULT_DB_ROLE>`, update access to the configured database rotation endpoint, and create/read/update access only to the configured `secret/data/shadow313/<app>` KV v2 API-key path. Do not grant broad `sys/*` or unrestricted secret access.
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

- The scheduled workflow runs daily and can also be dispatched manually. Configure `VAULT_ADDR` and `VAULT_ROLE`, plus at least one of `VAULT_ROTATION_PATH` or `VAULT_API_KEYS_PATH`. Set `VAULT_DB_ROLE` when database credential validation or database rotation is enabled. Until OIDC and a rotation target are configured, the validation/rotation jobs are skipped rather than failing every scheduled run.
- Database rotation requests are restricted to Vault database rotation endpoints; API-key writes are restricted to the configured `secret/data/shadow313/` KV v2 prefix.
- Values and Vault tokens are not printed or uploaded as artifacts.
- A failed Vault login, credential read, or rotation request fails the job.
- Keep branch protection requiring the Vault and security workflows where
  applicable. Do not mark skipped or quota-blocked scans as passing.
- The existing local OS-keychain vault remains for developer workstation use;
  it is not a replacement for central production secret management.


## Automatic rotation of Shadow313's own API key

The scheduled OIDC workflow can also rotate Shadow313-owned quantum API keys
stored in Vault KV v2. Configure these additional repository variables:

| Variable | Purpose |
|---|---|
| `VAULT_API_KEYS_PATH` | KV v2 API path under `secret/data/shadow313/`, e.g. `secret/data/shadow313/api` |
| `VAULT_API_KEYS_FIELD` | Field containing the JSON key ring; defaults to `API_KEYS_JSON` |
| `VAULT_API_KEY_OVERLAP_SECONDS` | Old/new key overlap; defaults to 86400 seconds |

The field value is a JSON document containing a `keys` array. Each item has
`value` (at least 32 characters) and `expires_at` (Unix timestamp or null).
The rotation script generates a new 384-bit random token, moves currently active
keys into a bounded overlap window, removes expired keys, mirrors the current
key into the registry's `api_key` field, writes an `API_KEY_LAST_ROTATED`
UTC receipt, and writes the updated document back to Vault. Secret values are
never printed. The central SecretsValidator reads the same Vault key and
rotation receipt through workload OIDC; a missing receipt is treated as due. The Vault JWT role needs
read and update access to this exact KV v2 path.

For live rotation without restarting the API process, construct one reusable
`VaultOIDCSecretProvider` from the runtime workload JWT supplier and pass
`create_vault_api_key_provider(provider, "secret/data/shadow313/api")` as
`api_key_provider` to the quantum `create_app()`. The callback reloads the
key ring on each authenticated request, so old and new keys work during the
overlap and expired keys are rejected after the next Vault read. Do not cache
the returned key map in the API process.

The workflow can rotate both the configured Vault database credential and the
Shadow313 API key. Third-party provider keys (former hosting provider, Cloudflare, threat-intel
vendors, etc.) are not rotated by this generic job; each issuer requires its
own API adapter, consumer rollout and revocation workflow.


Repeated rotations never extend an already-established retirement deadline.
