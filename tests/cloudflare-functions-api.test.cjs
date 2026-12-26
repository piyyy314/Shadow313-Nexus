'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadPagesFunction() {
  const fnPath = path.resolve(__dirname, '../functions/api/[[path]].js');
  const esmSource = fs.readFileSync(fnPath, 'utf8')
    .replace('export async function onRequest', 'async function onRequest') +
    '\nmodule.exports = { onRequest };';
  const sandbox = { module: { exports: {} }, exports: {}, Response, Headers, URL, fetch, AbortSignal };
  vm.runInNewContext(esmSource, sandbox, { filename: fnPath });
  return sandbox.module.exports.onRequest;
}

test('Cloudflare Pages Function serves /api/health with security headers and fail-closed status', async () => {
  const onRequest = loadPagesFunction();
  const res = await onRequest({ request: new Request('https://shadow313.dev/api/health'), env: {} });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  const body = await res.json();
  assert.equal(body.status, 'ok');
  assert.equal(body.backend_connected, false);
});

test('Cloudflare Pages Function returns 503 static-site-only for backend routes when backend unset', async () => {
  const onRequest = loadPagesFunction();
  const res = await onRequest({
    request: new Request('https://shadow313.dev/api/detect', { method: 'POST', body: '{}' }),
    env: {},
  });
  assert.equal(res.status, 503);
  const body = await res.json();
  assert.equal(body.status, 'static-site-only');
});

test('Cloudflare Pages Function enforces 405 Method Not Allowed and 404 Not Found', async () => {
  const onRequest = loadPagesFunction();
  const wrongMethod = await onRequest({ request: new Request('https://shadow313.dev/api/detect', { method: 'GET' }), env: {} });
  assert.equal(wrongMethod.status, 405);
  assert.equal(wrongMethod.headers.get('allow'), 'POST');

  const unknown = await onRequest({ request: new Request('https://shadow313.dev/api/nonexistent'), env: {} });
  assert.equal(unknown.status, 404);
});

test('Cloudflare gateway exposes authenticated ShiatoAli investigation routes', async () => {
  const onRequest = loadPagesFunction();
  const cases = [
    ['/api/shiatoali/cases/case-1/root-cause', 'GET'],
    ['/api/shiatoali/cases/case-1/evidence-manifest', 'GET'],
    ['/api/shiatoali/cases/case-1/forensic-report', 'GET'],
    ['/api/shiatoali/cases/case-1/ml-anomalies', 'POST'],
    ['/api/shiatoali/cases/case-1/root-cause/review', 'POST'],
  ];
  for (const [path, method] of cases) {
    const res = await onRequest({
      request: new Request(`https://shadow313.dev${path}`, {
        method,
        headers: method === 'POST' ? { 'content-type': 'application/json' } : {},
        body: method === 'POST' ? '{}' : undefined,
      }),
      env: {},
    });
    assert.equal(res.status, 503, `${method} ${path} must be allowlisted and fail closed without backend`);
    assert.equal((await res.json()).status, 'static-site-only');
  }
});
