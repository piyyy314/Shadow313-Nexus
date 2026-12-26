'use strict';
/**
 * Shadow313 agent-handoff session encryption.
 *
 * ML-KEM-768 (FIPS 203) + X25519 hybrid via @noble/post-quantum
 * (same library/hybrid as quantum-shield src/engine/pqcCrypto.ts),
 * HKDF-SHA256 -> AES-256-GCM. This is the wiring step the 2026-12-24
 * scan found missing: the shared secret actually encrypts a payload.
 *
 * Fail-closed: any missing/short/malformed key, ciphertext, nonce, tag,
 * version or algorithm throws. There is no plaintext or classical-only
 * fallback. Ephemeral keypair per session; secret key is never stored
 * by this module.
 *
 * Honest limits: library implementation, not NIST KAT-validated here,
 * not CMVP/FIPS 140-3, not external certification. Recipient public-key
 * authenticity (who the key belongs to) is the caller's job, e.g. pin
 * it or sign it with ML-DSA-65; this module provides confidentiality
 * and integrity of the payload, not sender authentication.
 */
const crypto = require('node:crypto');

let hybrid;
try {
  ({ ml_kem768_x25519: hybrid } = require('@noble/post-quantum/hybrid.js'));
} catch (err) {
  throw new Error(`ML-KEM hybrid unavailable, refusing to fall back: ${err.message}`);
}
if (!hybrid || typeof hybrid.keygen !== 'function' ||
    typeof hybrid.encapsulate !== 'function' ||
    typeof hybrid.decapsulate !== 'function') {
  throw new Error('ML-KEM hybrid unavailable, refusing to fall back');
}

const VERSION = 1;
const ALG = 'ML-KEM-768+X25519/HKDF-SHA256/AES-256-GCM';
const INFO = 'shadow313-agent-bus-v1';
const PK_LEN = 1216; // ML-KEM-768 1184 + X25519 32
const SK_LEN = 2432; // ML-KEM-768 2400 + X25519 32
const CT_LEN = 1120; // ML-KEM-768 1088 + X25519 32
const NONCE_LEN = 12;
const TAG_LEN = 16;

function bytes(value, name, len) {
  const buf = Buffer.isBuffer(value) ? value
    : value instanceof Uint8Array ? Buffer.from(value)
    : typeof value === 'string' ? Buffer.from(value, 'base64')
    : null;
  if (!buf || (len !== undefined && buf.length !== len)) {
    throw new Error(`invalid ${name}`);
  }
  return buf;
}

function deriveKey(sharedSecret, kemCipherText) {
  return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, kemCipherText, INFO, 32));
}

function aad(kemCipherText) {
  return Buffer.concat([Buffer.from(`${ALG}\n`, 'utf8'), kemCipherText]);
}

/** Ephemeral recipient keypair for one session. Keep secretKey in memory only. */
function generateEphemeralKeyPair() {
  const { publicKey, secretKey } = hybrid.keygen();
  if (publicKey.length !== PK_LEN || secretKey.length !== SK_LEN) {
    throw new Error('unexpected hybrid key length');
  }
  return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
}

/**
 * Seal an agent-handoff payload (Buffer or string) to a recipient
 * hybrid public key. Returns a JSON-safe envelope (base64 fields).
 */
function sealAgentHandoff(recipientPublicKey, payload) {
  const pk = bytes(recipientPublicKey, 'recipient public key', PK_LEN);
  const plaintext = Buffer.isBuffer(payload) ? payload
    : typeof payload === 'string' ? Buffer.from(payload, 'utf8')
    : null;
  if (!plaintext) throw new Error('invalid payload');

  const { cipherText, sharedSecret } = hybrid.encapsulate(new Uint8Array(pk));
  if (cipherText.length !== CT_LEN || sharedSecret.length !== 32) {
    throw new Error('unexpected hybrid encapsulation output');
  }
  const kemCipherText = Buffer.from(cipherText);
  const nonce = crypto.randomBytes(NONCE_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(sharedSecret, kemCipherText), nonce);
  cipher.setAAD(aad(kemCipherText));
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    version: VERSION,
    alg: ALG,
    kemCipherText: kemCipherText.toString('base64'),
    nonce: nonce.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

/** Open a sealed envelope. Throws on tamper, wrong key, or malformed input. */
function openAgentHandoff(recipientSecretKey, envelope) {
  if (!envelope || envelope.version !== VERSION || envelope.alg !== ALG) {
    throw new Error('unsupported envelope version or algorithm');
  }
  const sk = bytes(recipientSecretKey, 'recipient secret key', SK_LEN);
  const kemCipherText = bytes(envelope.kemCipherText, 'KEM ciphertext', CT_LEN);
  const nonce = bytes(envelope.nonce, 'nonce', NONCE_LEN);
  const tag = bytes(envelope.tag, 'tag', TAG_LEN);
  const data = bytes(envelope.data, 'data');

  const sharedSecret = hybrid.decapsulate(
    new Uint8Array(kemCipherText), new Uint8Array(sk));
  if (sharedSecret.length !== 32) throw new Error('unexpected shared secret length');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', deriveKey(sharedSecret, kemCipherText), nonce);
  decipher.setAAD(aad(kemCipherText));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

module.exports = {
  ALG, VERSION, generateEphemeralKeyPair, sealAgentHandoff, openAgentHandoff,
};
