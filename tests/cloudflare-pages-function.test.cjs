const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const sourcePath = path.resolve(__dirname, "../functions/api/[[path]].js");
const source = fs.readFileSync(sourcePath, "utf8");
const moduleUrl = `data:text/javascript;base64,${Buffer.from(source).toString("base64")}`;

let createHandler;
let resolveBackend;

test.before(async () => {
  ({ createHandler, resolveBackend } = await import(moduleUrl));
});

function context(url, init = {}, env = {}) {
  return {
    request: new Request(url, init),
    env,
  };
}

const BACKEND_KEY = "backend-secret-key-0123456789-abcdefghijkl";
const CLIENT_KEY = "client-secret-key-0123456789-abcdefghijk";

test("health stays public and accurately reports an unconfigured backend", async () => {
  const handler = createHandler();
  const response = await handler(context("https://shadow313.com/api/health"));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json().then(({ status, backend_connected }) => ({
    status,
    backend_connected,
  })), { status: "ok", backend_connected: false });
});

test("known API routes fail closed when the FastAPI backend is not configured", async () => {
  const handler = createHandler();
  const response = await handler(context("https://shadow313.com/api/shiatoali/events"));
  assert.equal(response.status, 503);
  assert.equal((await response.json()).status, "static-site-only");
});

test("unknown routes and unsupported methods are rejected before proxying", async () => {
  const handler = createHandler();
  const unknown = await handler(context("https://shadow313.com/api/admin"));
  const unknownShiatoAli = await handler(context("https://shadow313.com/api/shiatoali/admin"));
  const wrongMethod = await handler(context("https://shadow313.com/api/chat", { method: "GET" }));
  assert.equal(unknown.status, 404);
  assert.equal(unknownShiatoAli.status, 404);
  assert.equal(wrongMethod.status, 405);
  assert.match(wrongMethod.headers.get("allow"), /POST/);
});

test("backend URL must be HTTPS and origin-rooted", () => {
  assert.throws(() => resolveBackend({ SHADOW313_BACKEND_URL: "http://backend.example.com" }));
  assert.throws(() => resolveBackend({ SHADOW313_BACKEND_URL: "https://user:pass@backend.example.com" }));
  assert.throws(() => resolveBackend({ SHADOW313_BACKEND_URL: "https://backend.example.com/api" }));
  assert.equal(
    resolveBackend({ SHADOW313_BACKEND_URL: "https://backend.example.com/" }),
    "https://backend.example.com",
  );
});

test("proxy requires a client key and never forwards the caller's key", async () => {
  let calls = 0;
  const handler = createHandler({
    fetch: async () => {
      calls += 1;
      return Response.json({ status: "ok" });
    },
  });
  const env = {
    SHADOW313_BACKEND_URL: "https://backend.example.com",
    SHADOW313_BACKEND_API_KEY: BACKEND_KEY,
    SHADOW313_CLIENT_API_KEY: CLIENT_KEY,
  };
  const response = await handler(context(
    "https://shadow313.com/api/chat",
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ prompt: "test" }) },
    env,
  ));
  assert.equal(response.status, 401);
  assert.equal(calls, 0);
});

test("proxy injects only the server-side backend key and preserves the API path/query", async () => {
  let captured;
  const handler = createHandler({
    fetch: async (url, init) => {
      captured = { url, init };
      return Response.json({ response: "ok" });
    },
  });
  const env = {
    SHADOW313_BACKEND_URL: "https://backend.example.com",
    SHADOW313_BACKEND_API_KEY: BACKEND_KEY,
    SHADOW313_CLIENT_API_KEY: CLIENT_KEY,
  };
  const response = await handler(context(
    "https://shadow313.com/api/shiatoali/alerts?limit=10",
    {
      method: "GET",
      headers: {
        "X-API-Key": CLIENT_KEY,
        Cookie: "session=must-not-forward",
        Authorization: "Bearer must-not-forward",
      },
    },
    env,
  ));
  assert.equal(response.status, 200);
  assert.equal(captured.url, "https://backend.example.com/api/shiatoali/alerts?limit=10");
  assert.equal(captured.init.headers.get("X-API-Key"), BACKEND_KEY);
  assert.equal(captured.init.headers.get("Cookie"), null);
  assert.equal(captured.init.headers.get("Authorization"), null);
  assert.equal(captured.init.redirect, "manual");
});

test("status health check reports backend connectivity without requiring a client key", async () => {
  const handler = createHandler({
    fetch: async (url) => {
      assert.equal(url, "https://backend.example.com/api/status");
      return Response.json({ status: "operational", version: "4.0.0" });
    },
  });
  const response = await handler(context(
    "https://shadow313.com/api/status",
    {},
    { SHADOW313_BACKEND_URL: "https://backend.example.com" },
  ));
  const body = await response.json();
  assert.equal(response.status, 200);
  assert.equal(body.backend_connected, true);
  assert.equal(body.gateway, "cloudflare-pages");
});

test("upstream redirects are rejected rather than followed", async () => {
  const handler = createHandler({
    fetch: async () => new Response(null, { status: 302, headers: { Location: "https://elsewhere.example/" } }),
  });
  const env = {
    SHADOW313_BACKEND_URL: "https://backend.example.com",
    SHADOW313_BACKEND_API_KEY: BACKEND_KEY,
    SHADOW313_CLIENT_API_KEY: CLIENT_KEY,
  };
  const response = await handler(context(
    "https://shadow313.com/api/chat",
    { method: "POST", headers: { "X-API-Key": CLIENT_KEY }, body: JSON.stringify({ prompt: "test" }) },
    env,
  ));
  assert.equal(response.status, 502);
  assert.equal((await response.json()).error, "backend_redirect_rejected");
});

test("oversized request bodies are rejected at the gateway", async () => {
  const handler = createHandler({
    fetch: async () => {
      throw new Error("upstream must not be called");
    },
  });
  const env = {
    SHADOW313_BACKEND_URL: "https://backend.example.com",
    SHADOW313_BACKEND_API_KEY: BACKEND_KEY,
    SHADOW313_CLIENT_API_KEY: CLIENT_KEY,
  };
  const response = await handler(context(
    "https://shadow313.com/api/chat",
    {
      method: "POST",
      headers: { "X-API-Key": CLIENT_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "x".repeat(1_048_600) }),
    },
    env,
  ));
  assert.equal(response.status, 413);
  assert.equal((await response.json()).error, "request_too_large");
});
