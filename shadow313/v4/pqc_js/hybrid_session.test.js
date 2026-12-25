'use strict';
// Run: cd shadow313/v4/pqc_js && npm install && node --test hybrid_session.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  ALG, generateEphemeralKeyPair, sealAgentHandoff, openAgentHandoff,
} = require('./hybrid_session.js');

test('agent handoff round-trips byte-identical', () => {
  const recipient = generateEphemeralKeyPair();
  assert.equal(recipient.publicKey.length, 1216);
  assert.equal(recipient.secretKey.length, 2432);
  const payload = JSON.stringify({ type: 'agent-handoff', msg: 'ML-KEM hybrid session test' });
  const envelope = sealAgentHandoff(recipient.publicKey, payload);
  assert.equal(envelope.alg, ALG);
  assert.equal(Buffer.from(envelope.kemCipherText, 'base64').length, 1120);
  assert.equal(openAgentHandoff(recipient.secretKey, envelope).toString('utf8'), payload);
});

test('tampered ciphertext is rejected', () => {
  const recipient = generateEphemeralKeyPair();
  const envelope = sealAgentHandoff(recipient.publicKey, 'secret handoff');
  const data = Buffer.from(envelope.data, 'base64');
  data[0] ^= 1;
  envelope.data = data.toString('base64');
  assert.throws(() => openAgentHandoff(recipient.secretKey, envelope));
});

test('wrong recipient key is rejected', () => {
  const recipient = generateEphemeralKeyPair();
  const other = generateEphemeralKeyPair();
  const envelope = sealAgentHandoff(recipient.publicKey, 'secret handoff');
  assert.throws(() => openAgentHandoff(other.secretKey, envelope));
});

test('fail-closed on malformed inputs, no fallback', () => {
  const recipient = generateEphemeralKeyPair();
  assert.throws(() => sealAgentHandoff(Buffer.alloc(32), 'x')); // X25519-only key refused
  assert.throws(() => sealAgentHandoff(recipient.publicKey, 42));
  const envelope = sealAgentHandoff(recipient.publicKey, 'x');
  assert.throws(() => openAgentHandoff(recipient.secretKey, { ...envelope, alg: 'AES-256-GCM' }));
  assert.throws(() => openAgentHandoff(recipient.secretKey, { ...envelope, version: 2 }));
  assert.throws(() => openAgentHandoff(recipient.secretKey, { ...envelope, nonce: '' }));
});

test('truncated and oversized secret keys are rejected at the boundary', () => {
  const recipient = generateEphemeralKeyPair();
  const envelope = sealAgentHandoff(recipient.publicKey, 'x');
  const truncated = recipient.secretKey.subarray(0, recipient.secretKey.length - 1);
  const oversized = Buffer.concat([recipient.secretKey, Buffer.alloc(1)]);
  assert.throws(() => openAgentHandoff(truncated, envelope), /invalid recipient secret key/);
  assert.throws(() => openAgentHandoff(oversized, envelope), /invalid recipient secret key/);
});

test('each seal is ephemeral: same payload, different envelope', () => {
  const recipient = generateEphemeralKeyPair();
  const a = sealAgentHandoff(recipient.publicKey, 'same');
  const b = sealAgentHandoff(recipient.publicKey, 'same');
  assert.notEqual(a.kemCipherText, b.kemCipherText);
  assert.notEqual(a.data, b.data);
});
