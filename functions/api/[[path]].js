// Cloudflare Pages Function: bounded, authenticated proxy to the separate FastAPI service.
// Credentials are read only from Pages server-side environment bindings.

const BACKEND_ROUTES = [
  ["GET", /^\/api\/(modules|attck\/coverage|bind|audit|audit\/chain|stream|events|events\/stats|docs|openapi\.json)$/],
  ["GET", /^\/api\/bind\/(?!create$)[^/]+$/],
  ["GET", /^\/api\/mobile\/(status|alerts|findings|sessions)$/],
  ["POST", /^\/api\/(detect|webshell\/scan|bind\/create|mobile\/scan|scan\/recon|scan\/vuln|chat|events)$/],
  ["GET", /^\/api\/shiatoali\/(health|events|alerts|cases)$/],
  ["GET", /^\/api\/shiatoali\/cases\/[^/]+$/],
  ["POST", /^\/api\/shiatoali\/(events|cases)$/],
  ["PATCH", /^\/api\/shiatoali\/cases\/[^/]+$/],
];

const MAX_REQUEST_BYTES = 1_048_576;
const MAX_RESPONSE_BYTES = 2_097_152;
const DEFAULT_TIMEOUT_MS = 15_000;

function json(status, body, extraHeaders = {}, head = false) {
  return new Response(head ? null : JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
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
    throw new Error("invalid backend URL");
  }
  if (
    url.protocol !== "https:" ||
    url.pathname !== "/" ||
    !url.hostname ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new Error("backend URL must be an absolute HTTPS URL without credentials, query, or fragment");
  }
  return url.toString().replace(/\/+$/, "");
}

function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  let mismatch = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    mismatch |= (left.charCodeAt(index % (left.length || 1)) || 0) ^
      (right.charCodeAt(index % (right.length || 1)) || 0);
  }
  return mismatch === 0 && left.length > 0;
}

function clientAuthorized(request, env, backendKey) {
  const clientKey = env.SHADOW313_CLIENT_API_KEY || backendKey;
  const presented = request.headers.get("x-api-key") || "";
  return typeof clientKey === "string" &&
    clientKey.length >= 32 &&
    constantTimeEqual(presented, clientKey);
}

async function readLimited(stream, maximum, errorCode) {
  if (!stream) return new Uint8Array();
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximum) {
        await reader.cancel();
        const error = new Error(errorCode);
        error.code = errorCode;
        throw error;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function safeUpstreamHeaders(response) {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "Content-Type": response.headers.get("content-type") || "application/json; charset=utf-8",
  });
  for (const name of ["allow", "retry-after"]) {
    const value = response.headers.get(name);
    if (value) headers.set(name, value);
  }
  return headers;
}

function unavailable(error, head = false) {
  const code = error?.code;
  const timeout = error?.name === "TimeoutError" || error?.name === "AbortError";
  const status = code === "request_too_large" ? 413 :
    code === "response_too_large" ? 502 : timeout ? 504 : 502;
  const reason = status === 413 ? "request_too_large" :
    status === 504 ? "backend_timeout" :
      status === 502 && code === "response_too_large" ? "backend_response_too_large" :
        "backend_unreachable";
  return json(status, {
    status: "unavailable",
    backend_connected: false,
    error: reason,
    message: status === 413
      ? "The request body exceeds the configured gateway limit."
      : status === 504
        ? "The NEXUS backend did not respond before the gateway timeout."
        : "The NEXUS backend could not complete the request.",
  }, {}, head);
}

function createHandler(options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;

  return async function onRequest(context) {
    const { request, env = {} } = context;
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    const method = request.method === "HEAD" ? "GET" : request.method;
    const head = request.method === "HEAD";

    if (/%(?:2f|5c)/i.test(path) || path.includes("\\")) {
      return json(400, { error: "invalid_path" }, {}, head);
    }

    const health = path === "/api/health";
    const status = path === "/api/status";
    const matches = BACKEND_ROUTES.filter(([, pattern]) => pattern.test(path));
    const route = matches.find(([allowed]) => allowed === method);

    if (!health && !status && matches.length === 0) {
      return json(404, { error: "not_found" }, {}, head);
    }

    const allowedMethods = health || status
      ? ["GET"]
      : [...new Set(matches.map(([allowed]) => allowed))];
    if (!allowedMethods.includes(method)) {
      const allow = [
        ...allowedMethods,
        ...(allowedMethods.includes("GET") ? ["HEAD"] : []),
      ].join(", ");
      return json(405, { error: "method_not_allowed" }, { Allow: allow }, head);
    }

    let backend;
    try {
      backend = resolveBackend(env);
    } catch {
      return json(503, {
        status: "unavailable",
        backend_connected: false,
        error: "backend_configuration_invalid",
      }, {}, head);
    }

    if (!backend) {
      if (health) {
        return json(200, {
          status: "ok",
          service: "shadow313-website-api",
          backend_connected: false,
          timestamp: new Date().toISOString(),
        }, {}, head);
      }
      return json(status ? 200 : 503, STATIC_ONLY_BODY, {}, head);
    }

    const backendKey = env.SHADOW313_BACKEND_API_KEY;
    if (route && (!backendKey || backendKey.length < 32)) {
      return json(503, {
        status: "unavailable",
        backend_connected: false,
        error: "backend_auth_not_configured",
      }, {}, head);
    }
    if (route && !clientAuthorized(request, env, backendKey)) {
      return json(401, { error: "unauthorized" }, {
        "WWW-Authenticate": 'ApiKey realm="shadow313"',
      }, head);
    }

    try {
      const upstreamPath = health ? "/health" : status ? "/api/status" : path;
      const headers = new Headers({
        Accept: request.headers.get("accept") || "application/json",
      });
      let body;
      if (route && method !== "GET") {
        body = await readLimited(request.body, MAX_REQUEST_BYTES, "request_too_large");
        if (body.byteLength > 0) {
          headers.set("Content-Type", request.headers.get("content-type") || "application/json");
        }
      }
      if (route) headers.set("X-API-Key", backendKey);

      const upstream = await fetchImpl(backend + upstreamPath + url.search, {
        method,
        headers,
        body: body && body.byteLength ? body : undefined,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (upstream.status >= 300 && upstream.status < 400) {
        return json(502, {
          status: "unavailable",
          backend_connected: false,
          error: "backend_redirect_rejected",
        }, {}, head);
      }

      const responseBody = await readLimited(
        upstream.body,
        MAX_RESPONSE_BYTES,
        "response_too_large",
      );

      if (health) {
        let healthy = false;
        try {
          const payload = JSON.parse(new TextDecoder().decode(responseBody));
          healthy = upstream.status >= 200 && upstream.status < 300 && payload.status === "ok";
        } catch {
          healthy = false;
        }
        return json(healthy ? 200 : 503, {
          status: healthy ? "ok" : "unhealthy",
          service: "shadow313-nexus-api",
          backend_connected: healthy,
        }, {}, head);
      }

      if (status) {
        let payload;
        try {
          payload = JSON.parse(new TextDecoder().decode(responseBody));
        } catch {
          return json(502, {
            status: "unavailable",
            backend_connected: false,
            error: "invalid_backend_response",
          }, {}, head);
        }
        if (upstream.status < 200 || upstream.status >= 300) {
          return json(503, {
            status: "unavailable",
            backend_connected: false,
            error: "backend_health_check_failed",
          }, {}, head);
        }
        return json(200, {
          ...payload,
          backend_connected: payload.status === "operational",
          gateway: "cloudflare-pages",
        }, {}, head);
      }

      return new Response(head || upstream.status === 204 || upstream.status === 304 ? null : responseBody, {
        status: upstream.status,
        headers: safeUpstreamHeaders(upstream),
      });
    } catch (error) {
      return unavailable(error, head);
    }
  };
}

export async function onRequest(context) {
  return createHandler()(context);
}

export { createHandler, resolveBackend };
