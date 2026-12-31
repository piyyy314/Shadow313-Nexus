const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const handlerModule = require('../api/index.js');

async function withServer(handler, callback) {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await callback(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

async function request(handler, path, method = 'GET', body, extraHeaders = {}) {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method,
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...extraHeaders },
      body,
    });
    return {
      status: response.status,
      body: method === 'HEAD' ? null : await response.json(),
      headers: response.headers,
    };
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

test('health reports website health separately from backend connectivity', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  const response = await request(handler, '/api/health?probe=1');
  assert.equal(response.status, 200);
  assert.equal(response.body.status, 'ok');
  assert.equal(response.body.backend_connected, false);
});

test('status clearly reports missing backend configuration', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  const response = await request(handler, '/api/status');
  assert.equal(response.status, 200);
  assert.equal(response.body.status, 'static-site-only');
  assert.equal(response.body.backend_connected, false);
  assert.match(response.body.message, /SHADOW313_BACKEND_URL/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('status checks the real Python backend before reporting connected', async () => {
  const handler = handlerModule.createHandler({
    env: { SHADOW313_BACKEND_URL: 'https://api.example.test' },
    fetch: async url => {
      assert.equal(url, 'https://api.example.test/api/status');
      return new Response(JSON.stringify({ status: 'operational', version: '4.0.0' }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    },
  });
  const response = await request(handler, '/api/status');
  assert.equal(response.status, 200);
  assert.equal(response.body.backend_connected, true);
  assert.equal(response.body.gateway, 'vercel');
});

test('protected API requests are proxied with a server-side credential', async () => {
  let upstreamRequest;
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'server-only-test-key-0123456789abcdef',
    },
    fetch: async (url, options) => {
      upstreamRequest = { url, options };
      return new Response(JSON.stringify({ modules: [{ name: 'detect' }] }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    },
  });
  const response = await request(handler, '/api/modules?limit=5', 'GET', undefined, { 'x-api-key': 'server-only-test-key-0123456789abcdef' });
  assert.equal(response.status, 200);
  assert.equal(response.body.modules[0].name, 'detect');
  assert.equal(upstreamRequest.url, 'https://api.example.test/api/modules?limit=5');
  assert.equal(upstreamRequest.options.headers['X-API-Key'], 'server-only-test-key-0123456789abcdef');
});

test('protected routes fail closed when the server-side API key is absent', async () => {
  const handler = handlerModule.createHandler({
    env: { SHADOW313_BACKEND_URL: 'https://api.example.test' },
    fetch: async () => { throw new Error('must not call backend'); },
  });
  const response = await request(handler, '/api/modules');
  assert.equal(response.status, 503);
  assert.equal(response.body.error, 'backend_auth_not_configured');
});

test('backend network failures are surfaced as 502, never fake success', async () => {
  const handler = handlerModule.createHandler({
    env: { SHADOW313_BACKEND_URL: 'https://api.example.test' },
    fetch: async () => { throw new Error('connection refused'); },
  });
  const response = await request(handler, '/api/status');
  assert.equal(response.status, 502);
  assert.equal(response.body.backend_connected, false);
  assert.equal(response.body.error, 'backend_unreachable');
});

test('backend health endpoint is proxied and normalized', async () => {
  const handler = handlerModule.createHandler({
    env: { SHADOW313_BACKEND_URL: 'https://api.example.test' },
    fetch: async url => {
      assert.equal(url, 'https://api.example.test/health');
      return new Response('{"status":"ok"}', { status: 200 });
    },
  });
  const response = await request(handler, '/api/health');
  assert.equal(response.status, 200);
  assert.equal(response.body.backend_connected, true);
});

test('backend URLs require HTTPS outside localhost', () => {
  assert.throws(
    () => handlerModule.resolveBackend({ SHADOW313_BACKEND_URL: 'http://api.example.test' }),
    /HTTPS/,
  );
  assert.equal(
    handlerModule.resolveBackend({ SHADOW313_BACKEND_URL: 'http://127.0.0.1:8313' }),
    'http://127.0.0.1:8313',
  );
});

test('unknown routes return JSON 404 and wrong methods return 405', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  assert.equal((await request(handler, '/api/not-a-route')).status, 404);
  const wrongMethod = await request(handler, '/api/health', 'POST');
  assert.equal(wrongMethod.status, 405);
  assert.match(wrongMethod.headers.get('allow'), /GET/);
  assert.equal((await request(handler, '/api/health', 'HEAD')).status, 200);
});

test('request bodies are bounded before forwarding', async () => {
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'server-only-test-key-0123456789abcdef',
    },
    fetch: async () => { throw new Error('must not call backend'); },
  });
  const response = await request(handler, '/api/chat', 'POST', JSON.stringify({ prompt: 'x'.repeat(1_048_600) }), { 'x-api-key': 'server-only-test-key-0123456789abcdef' });
  assert.equal(response.status, 413);
  assert.equal(response.body.error, 'request_too_large');
});

test('malformed request targets return JSON and leave the server healthy', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const rawRequest = path => new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: server.address().port, path }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { body += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: JSON.parse(body) }));
    });
    req.setTimeout(2000, () => req.destroy(new Error('HTTP regression request timed out')));
    req.on('error', reject);
    req.end();
  });
  try {
    for (const path of ['//[', '//[?probe=1', '/api/unknown?url=//[']) {
      const response = await rawRequest(path);
      assert.equal(response.status, 404);
      assert.equal(response.body.error, 'not_found');
      assert.match(response.headers['content-type'], /application\/json/);
    }
    const health = await rawRequest('/api/health?probe=//[');
    assert.equal(health.status, 200);
    assert.equal(health.body.status, 'ok');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('health does not report a backend connected when the health payload is unhealthy', async () => {
  const handler = handlerModule.createHandler({
    env: { SHADOW313_BACKEND_URL: 'https://api.example.test' },
    fetch: async () => new Response('{"status":"degraded"}', { status: 200 }),
  });
  const response = await request(handler, '/api/health');
  assert.equal(response.status, 503);
  assert.equal(response.body.backend_connected, false);
});

test('PATCH case updates are allowlisted and receive the server credential', async () => {
  let upstreamRequest;
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'server-only-test-key-0123456789abcdef',
    },
    fetch: async (url, options) => {
      upstreamRequest = { url, options };
      return new Response('{"case_id":"case-1","status":"in_progress"}', {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    },
  });
  const response = await request(handler, '/api/shiatoali/cases/case-1', 'PATCH',
    JSON.stringify({ status: 'in_progress', note: 'Investigating' }), { 'x-api-key': 'server-only-test-key-0123456789abcdef' });
  assert.equal(response.status, 200);
  assert.equal(upstreamRequest.url, 'https://api.example.test/api/shiatoali/cases/case-1');
  assert.equal(upstreamRequest.options.method, 'PATCH');
  assert.equal(upstreamRequest.options.headers['X-API-Key'], 'server-only-test-key-0123456789abcdef');
  assert.equal(JSON.parse(upstreamRequest.options.body.toString()).status, 'in_progress');
});


test('405 Allow header lists all registered methods for overlapping route patterns', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  const response = await request(handler, '/api/shiatoali/cases/case-1', 'DELETE');
  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'GET, POST, PATCH, HEAD');
});

test('bind create is POST-only and is not treated as a receipt identifier', async () => {
  const handler = handlerModule.createHandler({ env: {} });
  const response = await request(handler, '/api/bind/create', 'GET');
  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'POST');
});


test('anonymous and wrong-key callers get 401 and never reach the backend', async () => {
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'server-only-test-key-0123456789abcdef',
    },
    fetch: async () => { throw new Error('must not call backend'); },
  });
  for (const headers of [{}, { 'x-api-key': 'wrong-key-wrong-key-wrong-key-00' }]) {
    const response = await request(handler, '/api/chat', 'POST',
      JSON.stringify({ prompt: 'hi' }), headers);
    assert.equal(response.status, 401);
    assert.equal(response.body.error, 'unauthorized');
  }
  // Public endpoints stay public.
  const status = await request(handlerModule.createHandler({ env: {} }), '/api/status');
  assert.equal(status.status, 200);
});

test('short server-side API key fails closed with 503', async () => {
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'too-short',
    },
    fetch: async () => { throw new Error('must not call backend'); },
  });
  const response = await request(handler, '/api/modules', 'GET', undefined,
    { 'x-api-key': 'too-short' });
  assert.equal(response.status, 503);
  assert.equal(response.body.error, 'backend_auth_not_configured');
});

test('event-bus publish and stats routes are allowlisted like the Python API', async () => {
  // No backend: honest 503 static-site-only, not 404/405.
  const offline = handlerModule.createHandler({ env: {} });
  assert.equal((await request(offline, '/api/events', 'POST', '{}')).status, 503);
  assert.equal((await request(offline, '/api/events/stats')).status, 503);
  // With backend + client key: proxied.
  const seen = [];
  const handler = handlerModule.createHandler({
    env: {
      SHADOW313_BACKEND_URL: 'https://api.example.test',
      SHADOW313_BACKEND_API_KEY: 'server-only-test-key-0123456789abcdef',
    },
    fetch: async url => {
      seen.push(url);
      return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  const auth = { 'x-api-key': 'server-only-test-key-0123456789abcdef' };
  assert.equal((await request(handler, '/api/events', 'POST', '{}', auth)).status, 200);
  assert.equal((await request(handler, '/api/events/stats', 'GET', undefined, auth)).status, 200);
  assert.deepEqual(seen, [
    'https://api.example.test/api/events',
    'https://api.example.test/api/events/stats',
  ]);
});

test('Cloudflare mobile gateway enforces the expected method and path pairs', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const source = fs.readFileSync(
    path.join(__dirname, '..', 'functions', 'api', '[[path]].js'), 'utf8');
  const encoded = Buffer.from(source, 'utf8').toString('base64');
  const { onRequest } = await import(`data:text/javascript;base64,${encoded}`);

  const allowed = [
    ['GET', '/api/mobile/status'],
    ['GET', '/api/mobile/alerts'],
    ['GET', '/api/mobile/findings'],
    ['GET', '/api/mobile/sessions'],
    ['POST', '/api/mobile/scan'],
  ];
  for (const [method, route] of allowed) {
    const response = await onRequest({
      request: new Request(`https://shadow313.com${route}`, { method }),
      env: {},
    });
    assert.equal(response.status, 503, `${method} ${route} must be allowlisted and fail closed offline`);
  }

  const denied = [
    ['POST', '/api/mobile/status'],
    ['GET', '/api/mobile/scan'],
  ];
  for (const [method, route] of denied) {
    const response = await onRequest({
      request: new Request(`https://shadow313.com${route}`, { method }),
      env: {},
    });
    assert.equal(response.status, 405, `${method} ${route} must be rejected by method`);
  }
});
