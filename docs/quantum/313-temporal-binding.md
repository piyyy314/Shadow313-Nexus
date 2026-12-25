# 313 Temporal Binding — technical specification

## Record construction

A binding commits to canonical UTF-8 JSON using sorted keys, compact separators, finite JSON numbers, and SHA3-256. The signed digest includes the selected nanosecond timestamp. The record contains the digest, timestamp, algorithm identifier, public key, signature, payload and deterministic bind identifier.

The current implementation uses ML-DSA-65 (NIST FIPS 204) through the `pqcrypto` package. It does not substitute HMAC, SHA3 keyed concatenation, or a private-key recomputation for a public-key signature.

## Timestamp semantics

The convention accepts a Unix nanosecond timestamp where `timestamp_ns % 1000 == 313`. This convention is intended for product identity and record formatting. It does not increase cryptographic entropy, establish trusted time, prove execution, or guarantee uniqueness. A deployment requiring trusted time must add a trusted timestamp authority or independently auditable clock source.

## Verification and trust

A valid signature proves that the corresponding private key signed the digest, subject to the security properties of the selected implementation and key custody. It does not establish who owns the key unless the verifier compares the record's public key with a trusted key or certificate. Applications requiring identity must supply a trusted-key policy.

Verification must reject:
- unsupported algorithm identifiers;
- malformed timestamps or timestamps not matching the convention;
- payload/hash mismatches;
- bind identifiers that do not match the digest;
- malformed public keys or signatures;
- signatures that fail ML-DSA verification.

## IPFS anchoring

A CID is recorded only after the configured local IPFS API confirms it. A local hash, placeholder, empty value, or unavailable node is never represented as a CID. Local-first mode may omit IPFS entirely. Public pinning can disclose payload data and therefore requires explicit user consent and a data-minimization policy.

## Key custody

Private keys must be stored in an OS keychain or encrypted local key store with restrictive permissions, backup/rotation procedures and recovery documentation. Keys must never be embedded in source, workflow YAML, examples or telemetry. Key rotation must retain the public keys required to verify historical records.
