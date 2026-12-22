# 313-BIND Production Operations

## Cryptographic contract

313-BIND uses NIST FIPS 204 ML-DSA-65 for public-key signatures and SHA3-256
for the canonical payload digest. The `...313` timestamp suffix is an
application serialization convention only; it is not trusted time,
timestamp-authority evidence, or a quantum property.

A receipt is cryptographically valid only when its canonical payload digest
and ML-DSA-65 signature verify. It is trusted only when its public key also
matches the separately provisioned `SHADOW313_BIND_TRUSTED_PUBLIC_KEY` pin.
An unpinned receipt must remain `UNPINNED` and must not be reported as fully
verified.

## Private-key custody

The ML-DSA-65 private key is encrypted with AES-GCM in the local key file:

- `~/.shadow313/quantum/ml-dsa-65.json`
- POSIX key directory: owner-only mode `0700`
- POSIX key file and lock file: owner-only mode `0600`
- AES-GCM wrapping key: stored through the OS credential-store backend

The signer accepts only recognized OS keyring backends:

- Windows Credential Manager (`keyring.backends.Windows`)
- macOS Keychain (`keyring.backends.macOS`)
- Secret Service (`keyring.backends.SecretService`)
- KDE Wallet (`keyring.backends.kwallet`)
- libsecret (`keyring.backends.libsecret`)

Plaintext file keyrings, null/fail backends, unknown providers, and
unidentifiable backends are rejected in production. The only exception is an
explicit ephemeral CI test mode requiring all three conditions:
`CI=true`, `SHADOW313_ENV=test`, and
`SHADOW313_ALLOW_INSECURE_TEST_KEYRING=true`. The API endpoint validation
workflow uses this test-only opt-in; it does not validate production key
custody. Do not enable this exception in any deployed environment. Provision a
supported OS credential store or use a separately reviewed hardware-backed
key-management integration.

## Deployment configuration

Set `SHADOW313_BIND_DB_PATH` to a durable, access-controlled location for
receipt storage. Set `SHADOW313_BIND_TRUSTED_PUBLIC_KEY` to the base64-encoded
ML-DSA-65 public key distributed through an independent trusted channel.
Restrict API access to authorized principals and protect backups and
configuration as production secrets.

The receipt database is SQLite and is intended for a single active service
instance. It is not a distributed database or multi-writer cluster. Do not
place it on an unverified network filesystem or run multiple writers against
it. A production multi-instance service requires a separately engineered
transactional shared database and concurrency validation.

## Recovery and rotation

Key loss is deliberately fail-closed: if the wrapping key exists but the
encrypted private-key file is missing, or vice versa, the signer refuses to
silently generate a replacement identity. A new key must be provisioned as a
controlled rotation with a new public-key trust pin and an auditable transition.
Backup, escrow, disaster recovery, revocation distribution, and automated key
rotation are not yet implemented by this PR and must be operationally designed
before production use.

## Verification and release gates

- Verify signatures with the public key only; verification must not require
  access to the private signing key or local keychain.
- Require a separately pinned public key for the `verified=true` result.
- Test tampered payloads, signatures, chain predecessors, missing database
  records, key-file corruption, keychain loss, and concurrent provisioning.
- Use an actual OS keyring backend in production; fake backends are test fixtures
  only.
- Do not treat a successful unit test or a preview deployment as proof that
  production keys, storage, API authentication, backups, or operations are ready.
