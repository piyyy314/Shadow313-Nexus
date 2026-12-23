# Shadow313 NEXUS deployment and local recovery guide

**Updated: 2026-12-23**

## Approved architecture

- **GitHub:** source control, pull requests, CI and release artifacts.
- **Cloudflare DNS:** authoritative DNS for `shadow313.com` and
  `shadow313.dev`.
- **Cloudflare Pages:** canonical public static website.
- **Local Docker Compose:** local Ollama, FastAPI, Open WebUI, Nginx and
  allowlisted HTML dashboard server.
- **Remote Python backend:** not deployed; provider not selected.
- **Vercel:** retired; do not add Vercel deployment, AI Gateway, Speed Insights,
  or provider-specific bot integration.

The four Pages custom domains report active in Cloudflare. Apex and `www`
CNAME records are proxied; Always Use HTTPS is on; Universal SSL certificate
packs report active. DNSSEC remains disabled pending registrar DS coordination.

## Start the local services on Windows 11

From the repository checkout, open PowerShell and run:

```powershell
.\scripts\open-dashboard.ps1 -Dashboard shiatoali
```

The launcher:

1. Checks that Docker Desktop and the Docker daemon are available.
2. Creates `.env` from `.env.example` only if it does not exist.
3. Generates missing API and Open WebUI secrets without overwriting existing
   non-empty values.
4. Validates the Compose configuration.
5. Builds the allowlisted static HTML site into a Docker volume.
6. Starts the default local stack without starting optional Telegram/RAG
   profiles.
7. Waits for Nginx `/site-health` so static dashboards open even when the API or Ollama is offline; API/AI state is displayed separately.
8. Opens the selected dashboard in the browser.

Supported dashboard names:

- `shiatoali` — live SOC console (requires the API key from local `.env`).
- `threat-board` — illustrative sample threat board.
- `aegis` — illustrative AEGIS sample dashboard.
- `vsat` — illustrative VSAT sample dashboard.
- `sentinelos` — SentinelOS demo interface.
- `nexus` — NEXUS dashboard page.
- `home` — local static homepage.

For Bash, WSL or Git Bash:

```bash
bash scripts/open-dashboard.sh shiatoali
```

## Manual Docker commands

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 shadow313-api ollama nginx
curl -fsS http://127.0.0.1:8080/site-health
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/api/status
```

The default stack includes Ollama, its model initializer, FastAPI, Open WebUI,
the static-site builder and Nginx. The Telegram bot is a separate optional
Compose profile. It is a project-owned integration and is not a Vercel bot.

Do not use `docker compose down -v` to troubleshoot; it deletes persistent
data volumes. If a service fails, inspect `docker compose ps` and the
corresponding `docker compose logs` before changing configuration.

## Dashboard and data semantics

The local static site is built from `site/public-files.json` and served by
Nginx at `http://127.0.0.1:8080/docs/`. The local runtime badge polls
`/api/status` every 15 seconds. It distinguishes:

- local API online/offline;
- AI backend online/offline/configured/disabled;
- public Cloudflare Pages static-site mode, where no remote Python backend is
  connected;
- direct `file://` opening, which cannot reliably query the local API.

The ShiatoAli SOC console calls the authenticated FastAPI endpoints for events,
alerts and cases. Enter the local `SHADOW313_API_KEY` from `.env` in the
console. The key is held only in page memory.

The threat board, AEGIS, VSAT and SentinelOS pages contain explicitly labelled
sample/demo content. The runtime badge reports service health separately; it
does not turn sample events into observed incidents.

## Certificates

Cloudflare Universal SSL certificates protect the public Pages custom domains.
The local Nginx stack creates a self-signed localhost certificate in the
`nginx_ssl` Docker volume. These are separate certificate lifecycles. Do not
delete the volume as a routine fix. If local certificate rotation is required,
plan it separately and preserve any needed local trust configuration.

## Public API boundary

The Cloudflare Pages Function remains static-only until a separately hosted,
authenticated FastAPI backend is approved. A public website cannot reach a
developer's private Docker network or localhost. Do not place API keys in
HTML, JavaScript, public build variables, or Cloudflare Pages static assets.
