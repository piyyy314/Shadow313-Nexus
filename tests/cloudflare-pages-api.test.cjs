const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");

const source = fs.readFileSync("functions/api/[[path]].js", "utf8");
const encoded = Buffer.from(source, "utf8").toString("base64");
const gatewayPromise = import(`data:text/javascript;base64,${encoded}`);
const ENV = {
  SHADOW313_BACKEND_URL: "https://api.shadow313.example",
  SHADOW313_BACKEND_API_KEY: "b".repeat(48),
  SHADOW313_CLIENT_API_KEY: "c".repeat(48),
};

async function invoke(path, options = {}, env = ENV) {
  const { onRequest } = await gatewayPromise;
  return onRequest({
    request: new Request(`https://shadow313.com${path}`, options),
    env,
  });
}

test("health remains public and accurately reports an unconfigured backend", async () => {
  const response = await invoke("/api/health", {}, {});
  assert.equal(response.status, 200);
  assert.equal((await response.json()).backend_connected, false);
});

test("unknown API paths return 404", async () => {
  const response = await invoke("/api/not-a-route");
  assert.equal(response.status, 404);
});

test("known routes fail closed with 503 while the backend is not configured", async () => {
  const response = await invoke("/api/shiatoali/events", {}, {});
  assert.equal(response.status, 503);
  assert.equal((await response.json()).status, "static-site-only");
});

test("invalid or non-HTTPS backend origins are rejected", async () => {
  const response = await invoke("/api/health", {}, {
    ...ENV,
    SHADOW313_BACKEND_URL: "http://api.shadow313.example",
  });
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error, "backend_configuration_invalid");
});

test("protected endpoints reject callers without the separate client key", async () => {
  const originalFetch = globalThis.fetch;
  let called = false;
  globalThis.fetch = async () => { called = true; throw new Error("must not call upstream"); };
  try {
    const response = await invoke("/api/shiatoali/events");
    assert.equal(response.status, 401);
    assert.equal(called, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("authenticated requests forward only the backend credential to FastAPI", async () => {
  const originalFetch = globalThis.fetch;
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url: String(url), options };
    return new Response(JSON.stringify({ status: "accepted" }), {
      status: 202,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const response = await invoke("/api/shiatoali/events?limit=5", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY,
      },
      body: JSON.stringify({ event: "test" }),
    });
    assert.equal(response.status, 202);
    assert.equal(captured.url, "https://api.shadow313.example/api/shiatoali/events?limit=5");
    assert.equal(captured.options.headers.get("X-API-Key"), ENV.SHADOW313_BACKEND_API_KEY);
    assert.equal(captured.options.headers.get("X-API-Key") === ENV.SHADOW313_CLIENT_API_KEY, false);
    assert.equal(captured.options.redirect, "manual");
    assert.equal(captured.options.cache, "no-store");
    assert.deepEqual(await response.json(), { status: "accepted" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("backend redirects are rejected rather than followed", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, {
    status: 302,
    headers: { Location: "https://attacker.example/collect" },
  });
  try {
    const response = await invoke("/api/health");
    assert.equal(response.status, 502);
    assert.equal((await response.json()).error, "backend_redirect_rejected");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("request bodies larger than one MiB are rejected before forwarding", async () => {
  const originalFetch = globalThis.fetch;
  let called = false;
  globalThis.fetch = async () => { called = true; throw new Error("must not call upstream"); };
  try {
    const response = await invoke("/api/chat", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY,
      },
      body: JSON.stringify({ prompt: "x".repeat(1_048_600) }),
    });
    assert.equal(response.status, 413);
    assert.equal(called, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("CORS preflight is restricted to the four configured site origins", async () => {
  const allowed = await invoke("/api/health", {
    method: "OPTIONS",
    headers: { Origin: "https://www.shadow313.dev" },
  });
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers.get("Access-Control-Allow-Origin"), "https://www.shadow313.dev");

  const denied = await invoke("/api/health", {
    method: "OPTIONS",
    headers: { Origin: "https://attacker.example" },
  });
  assert.equal(denied.status, 403);
});

test("backend and client credentials must be distinct", async () => {
  const response = await invoke("/api/health", {}, {
    ...ENV,
    SHADOW313_CLIENT_API_KEY: ENV.SHADOW313_BACKEND_API_KEY,
  });
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error, "backend_auth_not_configured");
});

test("unsupported methods are rejected before reaching FastAPI", async () => {
  const originalFetch = globalThis.fetch;
  let called = false;
  globalThis.fetch = async () => { called = true; throw new Error("must not call upstream"); };
  try {
    const response = await invoke("/api/shiatoali/events", {
      method: "DELETE",
      headers: { "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY },
    });
    assert.equal(response.status, 405);
    assert.equal(called, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("backend responses larger than two MiB are rejected", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("x".repeat(2_097_153), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
  try {
    const response = await invoke("/api/shiatoali/events", {
      headers: { "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY },
    });
    assert.equal(response.status, 502);
    assert.equal((await response.json()).error, "backend_response_too_large");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("forensic report HTML/PDF routes are proxied with integrity and attachment headers", async () => {
  const originalFetch = globalThis.fetch;
  let target;
  globalThis.fetch = async (url, options) => {
    target = { url: String(url), options };
    return new Response("<html>forensic report</html>", {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": 'attachment; filename="shadow313-forensic-report.html"',
        "X-Shadow313-Manifest-SHA256": "a".repeat(64),
        "X-Shadow313-Report-SHA256": "b".repeat(64),
        "X-Shadow313-Audit-Status": "recorded",
      },
    });
  };
  try {
    const response = await invoke("/api/shiatoali/cases/case-123/forensic-report?format=html", {
      headers: { "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY },
    });
    assert.equal(response.status, 200);
    assert.equal(target.url, "https://api.shadow313.example/api/shiatoali/cases/case-123/forensic-report?format=html");
    assert.equal(target.options.headers.get("X-API-Key"), ENV.SHADOW313_BACKEND_API_KEY);
    assert.match(response.headers.get("Content-Type"), /^text\/html/);
    assert.match(response.headers.get("Content-Disposition"), /shadow313-forensic-report\.html/);
    assert.equal(response.headers.get("X-Shadow313-Manifest-SHA256"), "a".repeat(64));
    assert.equal(response.headers.get("X-Shadow313-Report-SHA256"), "b".repeat(64));
    assert.equal(response.headers.get("X-Shadow313-Audit-Status"), "recorded");
    assert.match(await response.text(), /forensic report/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("evidence manifest route is admitted as a protected JSON endpoint", async () => {
  const originalFetch = globalThis.fetch;
  let target;
  globalThis.fetch = async (url) => {
    target = String(url);
    return new Response(JSON.stringify({ manifest_sha256: "a".repeat(64) }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const response = await invoke("/api/shiatoali/cases/case-123/evidence-manifest", {
      headers: { "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY },
    });
    assert.equal(response.status, 200);
    assert.equal(target, "https://api.shadow313.example/api/shiatoali/cases/case-123/evidence-manifest");
    assert.equal((await response.json()).manifest_sha256, "a".repeat(64));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("unimplemented ShiatoAli paths are not admitted by the proxy allowlist", async () => {
  const response = await invoke("/api/shiatoali/internal/admin");
  assert.equal(response.status, 404);
});

test("trailing slashes are normalized before forwarding", async () => {
  const originalFetch = globalThis.fetch;
  let target;
  globalThis.fetch = async (url) => {
    target = String(url);
    return new Response(JSON.stringify({ items: [] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const response = await invoke("/api/shiatoali/events/", {
      headers: { "X-API-Key": ENV.SHADOW313_CLIENT_API_KEY },
    });
    assert.equal(response.status, 200);
    assert.equal(target, "https://api.shadow313.example/api/shiatoali/events");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
