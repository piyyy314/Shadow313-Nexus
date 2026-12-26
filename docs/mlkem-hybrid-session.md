# ML-KEM hybrid agent-handoff session

`shadow313/v4/pqc_js/hybrid_session.js` wires Mohamad's existing
quantum-shield hybrid (ML-KEM-768 + X25519, `@noble/post-quantum`
`ml_kem768_x25519`) into a real session channel: the shared secret
derives an AES-256-GCM key via HKDF-SHA256 (salt = KEM ciphertext,
info = `shadow313-agent-bus-v1`) and encrypts an agent-handoff payload.

## Use

```js
const { generateEphemeralKeyPair, sealAgentHandoff, openAgentHandoff } =
  require('../shadow313/v4/pqc_js/hybrid_session.js');

const recipient = generateEphemeralKeyPair(); // ephemeral, memory only
const envelope = sealAgentHandoff(recipient.publicKey, JSON.stringify(handoff));
const payload = openAgentHandoff(recipient.secretKey, envelope);
```

## Properties

- Fail-closed: malformed/short keys, wrong version/algorithm, tamper,
  or wrong recipient key throw. No plaintext or classical-only fallback
  (an X25519-only 32-byte key is refused).
- Ephemeral keypair per session; secret key never stored by the module.
- AAD binds the algorithm string and KEM ciphertext to the payload.

## Honest limits

- Not yet called by the Python event bus runtime — this PR adds the
  tested channel module; bus integration is the follow-up. The crypto
  SBOM therefore lists CS-009 as PLANNED, correcting the former false
  "ML-KEM-1024 ACTIVE" entry (no ML-KEM-1024 code exists in this repo).
- Library implementation; no NIST KAT vectors, CMVP/FIPS 140-3, or
  external certification yet.
- Confidentiality + payload integrity only. Recipient public-key
  authenticity and sender authentication are the caller's job (pin the
  key or sign it, e.g. ML-DSA-65).

## Tests

```bash
cd shadow313/v4/pqc_js && npm install && node --test hybrid_session.test.js
```

Round-trip, tamper rejection, wrong-key rejection, fail-closed inputs,
and per-seal ephemerality.
