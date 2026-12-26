// Cloudflare Pages Function — bounded, authenticated FastAPI gateway.
// Cloudflare Pages secrets (server-side only):
//   SHADOW313_BACKEND_URL          HTTPS origin of the FastAPI service
//   SHADOW313_BACKEND_API_KEY      Same value as FastAPI SHADOW313_API_KEY
//   SHADOW313_CLIENT_API_KEY       Separate credential presented by API clients
//
// The backend remains disconnected until all three values are configured.
// The browser never receives SHADOW313_BACKEND_API_KEY. Health and status are
// public; all other allowlisted routes require X-API-Key client authentication.

const BACKEND_ROUTES = [
  ["GET", /^\/api\/(modules|attck\/coverage|bind|audit|audit\/chain|stream|events)$/],
  ["GET", /^\/api\/bind\/[^/]+$/],
  ["GET", /^\/api\/mobile\/(status|alerts|findings|sessions)$/],
  ["POST", /^\/api\/(detect|webshell\/scan|bind\/create|mobile\/scan|scan\/recon|scan\/vuln|chat)$/],
  ["GET", /^\/api\/shiatoali\/(health|events|alerts|cases)$/],
  ["GET", /^\/api\/shiatoali\/cases\/[^/]+$/],
  ["GET", /^\/api\/shiatoali\/cases\/[^/]+\/(root-cause|evidence-manifest|forensic-report)$/],
  ["POST", /^\/api\/shiatoali\/(events|cases)$/],
  ["POST", /^\/api\/shiatoali\/cases\/[^/]+\/(ml-anomalies|root-cause\/review)$/],
  ["PATCH", /^\/api\/shiatoali\/cases\/[^/]+$/],
];

const MAX_REQUEST_BYTES = 1_048_576;
const MAX_RESPONSE_BYTES = 2_097_152;
const UPSTREAM_TIMEOUT_MS = 15_000;
const ALLOWED_ORIGINS = new Set([
  "https://shadow313.com",
  "https://www.shadow313.com",
  "https://shadow313.dev",
  "https://www.shadow313.dev",
]);

function response(status, body, headers = {}, requestMethod = "GET") {
  const outputHeaders = new Headers({
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...headers,
  });
  if (!outputHeaders.has("Content-Type")) {
    outputHeaders.set("Content-Type", "application/json; charset=utf-8");
  }
  return new Response(requestMethod === "HEAD" ? null : body, {
    status,
    headers: outputHeaders,
  });
}

function json(status, body, headers = {}, method = "GET") {
  return response(status, JSON.stringify(body), headers, method);
}

const STATIC_ONLY_BODY = {
  status: "static-site-only",
  platform: "Shadow313 NEXUS",
  backend_connected: false,
  message: "The website gateway is online, but SHADOW313_BACKEND_URL is not configured.",
};

function resolveBackend(env) {
  const configured = env.SHADOW313_BACKEND_URL;
  if (!configured) return null;
  let url;
  try {
    url = new URL(configured);
  } catch {
    throw new Error("invalid_backend_url");
  }
  const host = url.hostname.toLowerCase();
  const privateHost =
    host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
    host.endsWith(".internal") || host.endsWith(".svc") || host.endsWith(".cluster.local") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
  if (url.protocol !== "https:" || privateHost || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) {
    throw new Error("invalid_backend_url");
  }
  return url.origin;
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || !left || !right ||
      left.length > 256 || right.length > 256) return false;
  const [a, b] = await Promise.all([sha256(left), sha256(right)]);
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) difference |= a[i] ^ b[i];
  return difference === 0;
}

async function readBoundedRequest(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(length) && length > MAX_REQUEST_BYTES) {
    return { error: "request_too_large" };
  }
  if (!request.body) return { body: undefined };
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REQUEST_BYTES) {
        await reader.cancel();
        return { error: "request_too_large" };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { body };
}

async function readBoundedResponse(upstream) {
  const declared = Number(upstream.headers.get("content-length") || 0);
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
    return { error: "backend_response_too_large" };
  }
  if (!upstream.body) return { body: null };
  const reader = upstream.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        return { error: "backend_response_too_large" };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { body };
}

function corsHeaders(origin) {
  if (!origin || !ALLOWED_ORIGINS.has(origin)) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, HEAD, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-API-Key",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
  };
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const origin = request.headers.get("origin");
  const cors = corsHeaders(origin);
  const method = request.method;
  if (method === "OPTIONS") {
    if (!cors["Access-Control-Allow-Origin"]) {
      return json(403, { error: "origin_not_allowed" });
    }
    return new Response(null, { status: 204, headers: cors });
  }

  const path = url.pathname.replace(/\/$/, "") || "/";
  const effectiveMethod = method === "HEAD" ? "GET" : method;
  const health = path === "/api/health";
  const status = path === "/api/status";
  const matches = BACKEND_ROUTES.filter(([, pattern]) => pattern.test(path));
  const route = matches.find(([allowed]) => allowed === effectiveMethod);

  if (!health && !status && matches.length === 0) {
    return json(404, { error: "not_found" }, cors, method);
  }
  const allowedMethods = health || status
    ? ["GET"]
    : [...new Set(matches.map(([allowed]) => allowed))];
  if (!allowedMethods.includes(effectiveMethod)) {
    const allow = [...allowedMethods, ...(allowedMethods.includes("GET") ? ["HEAD"] : [])];
    return json(405, { error: "method_not_allowed" }, { ...cors, Allow: allow.join(", ") }, method);
  }

  let backend;
  try {
    backend = resolveBackend(env || {});
  } catch {
    return json(503, {
      status: "unavailable",
      backend_connected: false,
      error: "backend_configuration_invalid",
    }, cors, method);
  }

  if (!backend) {
    if (health) {
      return json(200, {
        status: "ok",
        service: "shadow313-website-api",
        backend_connected: false,
        timestamp: new Date().toISOString(),
      }, cors, method);
    }
    return json(status ? 200 : 503, STATIC_ONLY_BODY, cors, method);
  }

  const backendKey = env.SHADOW313_BACKEND_API_KEY;
  const clientKey = env.SHADOW313_CLIENT_API_KEY;
  if (typeof backendKey !== "string" || backendKey.length < 32 || backendKey.length > 256 ||
      typeof clientKey !== "string" || clientKey.length < 32 || clientKey.length > 256 ||
      backendKey === clientKey) {
    return json(503, {
      status: "unavailable",
      backend_connected: false,
      error: "backend_auth_not_configured",
    }, cors, method);
  }

  if (route && !(await constantTimeEqual(request.headers.get("x-api-key"), clientKey))) {
    return json(401, { error: "unauthorized" }, {
      ...cors,
      "WWW-Authenticate": 'ApiKey realm="shadow313"',
    }, method);
  }

  try {
    let body;
    if (route && effectiveMethod !== "GET") {
      const contentType = request.headers.get("content-type") || "";
      if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
        return json(415, { error: "unsupported_media_type" }, cors, method);
      }
      const read = await readBoundedRequest(request);
      if (read.error) return json(413, { error: read.error }, cors, method);
      body = read.body;
    }

    const upstreamPath = health ? "/health" : path + url.search;
    const forensicReport = effectiveMethod === "GET" &&
      /^\/api\/shiatoali\/cases\/[^/]+\/forensic-report$/.test(path);
    const reportFormat = url.searchParams.get("format") === "html" ? "html" : "pdf";
    const upstreamAccept = forensicReport
      ? (reportFormat === "html" ? "text/html" : "application/pdf")
      : "application/json";
    const headers = new Headers({ Accept: upstreamAccept });
    if (body) headers.set("Content-Type", "application/json");
    if (route) headers.set("X-API-Key", backendKey);

    const upstream = await fetch(new URL(upstreamPath, backend), {
      method: effectiveMethod,
      headers,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      return json(502, {
        status: "unavailable",
        backend_connected: false,
        error: "backend_redirect_rejected",
      }, cors, method);
    }

    const read = await readBoundedResponse(upstream);
    if (read.error) {
      return json(502, {
        status: "unavailable",
        backend_connected: false,
        error: read.error,
      }, cors, method);
    }

    if (health) {
      let healthy = false;
      try {
        const payload = JSON.parse(new TextDecoder().decode(read.body || new Uint8Array()));
        healthy = upstream.ok && payload.status === "ok";
      } catch {
        healthy = false;
      }
      return json(healthy ? 200 : 503, {
        status: healthy ? "ok" : "unhealthy",
        service: "shadow313-nexus-api",
        backend_connected: healthy,
      }, cors, method);
    }

    const contentType = upstream.headers.get("content-type") || "application/json";
    const jsonContent = /^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|$)/i.test(contentType);
    if (forensicReport && !upstream.ok && jsonContent) {
      return response(upstream.status, read.body, {
        ...cors,
        "Content-Type": contentType,
      }, method);
    }

    if (forensicReport && upstream.ok) {
      const expectedReportType = reportFormat === "html"
        ? /^text\/html(?:\s*;|$)/i
        : /^application\/pdf(?:\s*;|$)/i;
      if (!expectedReportType.test(contentType)) {
        return json(502, {
          status: "unavailable",
          backend_connected: false,
          error: "invalid_forensic_report_content_type",
        }, cors, method);
      }
      const reportHeaders = {
        ...cors,
        "Content-Type": contentType,
        "Access-Control-Expose-Headers": (
          "Content-Disposition, X-Shadow313-Manifest-SHA256, " +
          "X-Shadow313-Report-SHA256, X-Shadow313-Audit-Status, " +
          "X-Shadow313-Signature-Status, X-Shadow313-Signing-Key-ID"
        ),
      };
      for (const name of [
        "Content-Disposition",
        "Cache-Control",
        "Referrer-Policy",
        "X-Content-Type-Options",
        "X-Shadow313-Manifest-SHA256",
        "X-Shadow313-Report-SHA256",
        "X-Shadow313-Audit-Status",
        "X-Shadow313-Signature-Status",
        "X-Shadow313-Signing-Key-ID",
      ]) {
        const value = upstream.headers.get(name);
        if (value) reportHeaders[name] = value;
      }
      return response(upstream.status, read.body, reportHeaders, method);
    }

    if (!jsonContent) {
      return json(502, {
        status: "unavailable",
        backend_connected: false,
        error: "invalid_backend_content_type",
      }, cors, method);
    }
    const responseHeaders = {
      ...cors,
      "Content-Type": contentType,
    };
    for (const name of ["Allow", "Retry-After"]) {
      const value = upstream.headers.get(name);
      if (value) responseHeaders[name] = value;
    }
    return response(upstream.status, read.body, responseHeaders, method);
  } catch (error) {
    const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
    return json(timedOut ? 504 : 502, {
      status: "unavailable",
      backend_connected: false,
      error: timedOut ? "backend_timeout" : "backend_unreachable",
    }, cors, method);
  }
}
