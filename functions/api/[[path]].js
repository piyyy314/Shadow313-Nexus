// Cloudflare Pages Function — deployed static-only API gateway.
// Route: /api/* at any depth (catch-all [[path]]).
// Location: <repo root>/functions/api/[[path]].js. Pages discovers this
// directory at the project root; it is not copied into public-site/.
//
// Current production boundary: the Pages Function is deployed, but the
// Python FastAPI backend is not deployed/configured. Health/status report
// that truthfully; known backend routes fail closed with HTTP 503.
//
// Behaviour mirrors api/index.js (repo clone, commit ccee518) in its
// no-backend branch, so clients see the same statuses and bodies they
// would see on Cloudflare Pages with SHADOW313_BACKEND_URL unset:
//   GET  /api/health  -> 200 { status: "ok", backend_connected: false, ... }
//   GET  /api/status  -> 200 { status: "static-site-only", ... }
//   known route, right method, no backend -> 503, static-site-only body
//   known route, wrong method -> 405 { error: "method_not_allowed" } + Allow
//   unknown /api/* path -> 404 { error: "not_found" }
// All responses: application/json, Cache-Control: no-store.
// HEAD is treated as GET, as in api/index.js.
//
// Next implementation gate: add a bounded HTTPS proxy (with client
// X-API-Key auth, as in api/index.js — never inject the server key for
// anonymous callers) that reads
// SHADOW313_BACKEND_URL / SHADOW313_BACKEND_API_KEY from Pages environment
// (server-side only) and forwards to it — do NOT just flip a flag here,
// and do NOT proxy /api/* to the static api/index.js file in public-site/:
// that file is Node gateway code, not a static asset, and serving it would
// leak its source. (It is in the build allowlist only because Cloudflare Pages
// needed it as a function; on Cloudflare it must be removed from the
// allowlist or it will be served as a downloadable file. See CONVERSION.md.)

const BACKEND_ROUTES = [
  ["GET", /^\/api\/(modules|attck\/coverage|bind|audit|audit\/chain|stream|events|events\/stats|docs|openapi\.json)$/],
  ["GET", /^\/api\/bind\/(?!create$)[^/]+$/],
  ["GET", /^\/api\/mobile\/(status|alerts|findings|sessions)$/],
  ["POST", /^\/api\/(detect|webshell\/scan|bind\/create|mobile\/scan|scan\/recon|scan\/vuln|chat|events)$/],
  ["GET", /^\/api\/shiatoali(?:\/.*)?$/],
  ["POST", /^\/api\/shiatoali(?:\/.*)?$/],
  ["PATCH", /^\/api\/shiatoali\/cases\/[^/]+$/],
];

function json(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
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

export async function onRequest(context) {
  const { request } = context;
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, "") || "/";
  const method = request.method === "HEAD" ? "GET" : request.method;

  const health = path === "/api/health";
  const status = path === "/api/status";
  const matches = BACKEND_ROUTES.filter(([, pattern]) => pattern.test(path));
  const route = matches.find(([allowed]) => allowed === method);

  if (health) {
    if (method !== "GET") {
      return json(405, { error: "method_not_allowed" }, { Allow: "GET, HEAD" });
    }
    return json(200, {
      status: "ok",
      service: "shadow313-website-api",
      backend_connected: false,
      timestamp: new Date().toISOString(),
    });
  }
  if (status) {
    if (method !== "GET") {
      return json(405, { error: "method_not_allowed" }, { Allow: "GET, HEAD" });
    }
    return json(200, STATIC_ONLY_BODY);
  }
  if (matches.length === 0) {
    return json(404, { error: "not_found" });
  }
  if (!route) {
    const allowed = [...new Set(matches.map(([m]) => m))];
    if (allowed.includes("GET")) allowed.push("HEAD");
    return json(405, { error: "method_not_allowed" }, { Allow: allowed.join(", ") });
  }
  // Known route, correct method, no backend configured yet.
  return json(503, STATIC_ONLY_BODY);
}
