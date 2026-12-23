/* Shadow313 NEXUS runtime health badge.
 * Reads only the same-origin, unauthenticated health summary. Never sends
 * credentials or event data. Demo/sample event feeds remain separately labelled.
 */
(() => {
  if (document.getElementById("nexus-runtime-status")) return;

  const hostname = (window.location.hostname || "").toLowerCase();
  const localHost = ["localhost", "127.0.0.1", "::1"].includes(hostname);
  const filePage = window.location.protocol === "file:";

  const panel = document.createElement("aside");
  panel.id = "nexus-runtime-status";
  panel.setAttribute("role", "status");
  panel.setAttribute("aria-live", "polite");
  panel.style.cssText = [
    "position:fixed", "right:12px", "bottom:12px", "z-index:2147483000",
    "width:min(320px,calc(100vw - 24px))", "box-sizing:border-box",
    "padding:10px 12px", "border:1px solid #64748b", "border-radius:10px",
    "background:rgba(12,16,28,.96)", "color:#e5e7eb",
    "font:12px/1.45 system-ui,sans-serif", "box-shadow:0 8px 28px rgba(0,0,0,.28)"
  ].join(";");

  const title = document.createElement("strong");
  title.style.cssText = "display:block;font-size:12px;letter-spacing:.04em";
  const detail = document.createElement("span");
  detail.style.cssText = "display:block;margin-top:3px;color:#cbd5e1";
  const action = document.createElement("code");
  action.style.cssText = "display:block;margin-top:5px;color:#c4b5fd;white-space:normal";
  panel.append(title, detail, action);

  function state(name, heading, description, next) {
    panel.dataset.state = name;
    title.textContent = heading;
    detail.textContent = description;
    action.textContent = next;
    if (name === "online") panel.style.borderColor = "#16a34a";
    else if (name === "offline" || name === "degraded") panel.style.borderColor = "#dc2626";
    else panel.style.borderColor = "#64748b";
  }

  async function refresh() {
    if (filePage) {
      state("static", "OPEN VIA NEXUS LOCAL SERVER",
        "A file:// page cannot reliably query the local API. Open this dashboard through the local launcher.",
        "http://127.0.0.1:8080/docs/");
      return;
    }

    try {
      const response = await fetch("/api/status", {
        method: "GET",
        cache: "no-store",
        credentials: "omit",
        headers: { "Accept": "application/json" }
      });
      const body = await response.json().catch(() => ({}));

      if (body.status === "static-site-only") {
        state("static", "CLOUDFLARE PAGES ONLINE",
          "The public site is serving static HTML. A hosted Python backend is not connected.",
          "Local stack: docker compose up -d --build");
        return;
      }
      if (!response.ok) throw new Error("HTTP " + response.status);

      const apiState = body.components?.api?.status || body.api_status || "online";
      const aiState = body.components?.ai_backend?.status || "not reported";
      const backend = body.components?.ai_backend?.backend || "AI provider";
      const healthy = apiState === "online" && ["online", "configured", "disabled"].includes(aiState);
      state(healthy ? "online" : "degraded",
        "NEXUS API " + String(apiState).toUpperCase(),
        backend + ": " + String(aiState).toUpperCase() + " · checked " + new Date().toLocaleTimeString(),
        aiState === "offline" ? "Check: docker compose ps" : "Refreshes every 15 seconds");
    } catch (_) {
      state("offline",
        localHost ? "LOCAL NEXUS API OFFLINE" : "BACKEND STATUS UNAVAILABLE",
        localHost
          ? "The local API did not answer. Check Docker services and their logs."
          : "The static page loaded, but its API health endpoint did not answer.",
        "docker compose up -d --build · docker compose ps");
    }
  }

  function mount() {
    if (!document.body) {
      window.requestAnimationFrame(mount);
      return;
    }
    document.body.appendChild(panel);
    refresh();
    window.setInterval(refresh, 15000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  } else {
    mount();
  }
})();
