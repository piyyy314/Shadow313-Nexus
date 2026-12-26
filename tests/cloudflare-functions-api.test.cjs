'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');
const { TextEncoder } = require('node:util');

function loadPagesFunction(fetchImpl = fetch) {
  const fnPath = path.resolve(__dirname, '../functions/api/[[path]].js');
  const esmSource = fs.readFileSync(fnPath, 'utf8')
    .replace('export async function onRequest', 'async function onRequest') +
    '\nmodule.exports = { onRequest };';
  const sandbox = {
    module: { exports: {} }, exports: {}, Response, Headers, URL,
    fetch: fetchImpl, AbortSignal, crypto: webcrypto, TextEncoder,
  };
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

test('Cloudflare gateway forwards bounded PDF and HTML forensic reports with integrity headers', async () => {
  const clientKey = 'client-test-key-'.padEnd(40, 'c');
  const backendKey = 'backend-test-key-'.padEnd(40, 'b');
  const calls = [];
  const fetchStub = async (url, options) => {
    const parsed = new URL(url);
    calls.push({
      url: parsed.href,
      accept: options.headers.get('accept'),
      apiKey: options.headers.get('x-api-key'),
    });
    if (parsed.searchParams.get('format') === 'html') {
      return new Response('<!doctype html><h1>Forensic report</h1>', {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'content-disposition': 'attachment; filename="case-report.html"',
          'cache-control': 'no-store',
          'x-shadow313-manifest-sha256': 'a'.repeat(64),
          'x-shadow313-report-sha256': 'b'.repeat(64),
        },
      });
    }
    return new Response('%PDF-1.7\\nforensic report\\n', {
      status: 200,
      headers: {
        'content-type': 'application/pdf',
        'content-disposition': 'attachment; filename="case-report.pdf"',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'x-shadow313-manifest-sha256': 'a'.repeat(64),
        'x-shadow313-report-sha256': 'b'.repeat(64),
        'x-shadow313-audit-status': 'recorded',
      },
    });
  };
  const onRequest = loadPagesFunction(fetchStub);
  const env = {
    SHADOW313_BACKEND_URL: 'https://api.example.com',
    SHADOW313_BACKEND_API_KEY: backendKey,
    SHADOW313_CLIENT_API_KEY: clientKey,
  };
  const pdf = await onRequest({
    request: new Request(
      'https://shadow313.dev/api/shiatoali/cases/case-1/forensic-report',
      { headers: { 'x-api-key': clientKey, origin: 'https://shadow313.dev' } },
    ),
    env,
  });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  assert.equal(pdf.headers.get('content-disposition'), 'attachment; filename="case-report.pdf"');
  assert.equal(pdf.headers.get('cache-control'), 'no-store');
  assert.equal(pdf.headers.get('x-shadow313-report-sha256'), 'b'.repeat(64));
  assert.match(pdf.headers.get('access-control-expose-headers'), /X-Shadow313-Report-SHA256/);
  assert.match(await pdf.text(), /^%PDF-1.7/);

  const html = await onRequest({
    request: new Request(
      'https://shadow313.dev/api/shiatoali/cases/case-1/forensic-report?format=html',
      { headers: { 'x-api-key': clientKey, origin: 'https://shadow313.dev' } },
    ),
    env,
  });
  assert.equal(html.status, 200);
  assert.match(html.headers.get('content-type'), /^text\\/html/);
  assert.match(await html.text(), /Forensic report/);

  assert.equal(calls.length, 2);
  assert.equal(calls[0].accept, 'application/pdf');
  assert.equal(calls[1].accept, 'text/html');
  assert.equal(calls[0].apiKey, backendKey);
  assert.equal(calls[0].url, 'https://api.example.com/api/shiatoali/cases/case-1/forensic-report');
});

test('Cloudflare gateway preserves JSON errors from unavailable PDF rendering', async () => {
  const clientKey = 'client-test-key-'.padEnd(40, 'c');
  const backendKey = 'backend-test-key-'.padEnd(40, 'b');
  const onRequest = loadPagesFunction(async () => new Response(
    JSON.stringify({ detail: 'PDF renderer unavailable' }),
    { status: 503, headers: { 'content-type': 'application/json' } },
  ));
  const res = await onRequest({
    request: new Request(
      'https://shadow313.dev/api/shiatoali/cases/case-1/forensic-report',
      { headers: { 'x-api-key': clientKey } },
    ),
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.com',
      SHADOW313_BACKEND_API_KEY: backendKey,
      SHADOW313_CLIENT_API_KEY: clientKey,
    },
  });
  assert.equal(res.status, 503);
  assert.equal((await res.json()).detail, 'PDF renderer unavailable');
});
