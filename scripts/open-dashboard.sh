#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker CLI not found. Install/start Docker Desktop or Docker Engine, then rerun." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is unavailable. Start Docker Desktop/Engine, wait for readiness, then rerun." >&2
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

ensure_secret() {
  local key="$1"
  local current=""
  current="$(grep -E "^${key}=" .env | tail -n 1 | cut -d= -f2- || true)"
  if [[ -z "$current" || "$current" =~ ^(change-me|replace-with-a-random-api-key|your-api-key)$ ]]; then
    local secret
    secret="$(openssl rand -hex 48)"
    KEY="$key" SECRET="$secret" python - <<'PY'
import os
from pathlib import Path
key, secret = os.environ["KEY"], os.environ["SECRET"]
path = Path(".env")
lines = path.read_text(encoding="utf-8").splitlines()
found = False
for i, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[i] = key + "=" + secret
        found = True
        break
if not found:
    lines.append(key + "=" + secret)
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
  fi
}

ensure_secret SHADOW313_API_KEY
ensure_secret WEBUI_SECRET_KEY

docker compose config --quiet
docker compose up -d --build

deadline=$((SECONDS + 600))
healthy=0
while (( SECONDS < deadline )); do
  if curl --silent --fail --max-time 4 http://127.0.0.1:8080/site-health >/dev/null; then
    healthy=1
    break
  fi
  sleep 3
done

if (( healthy == 0 )); then
  docker compose ps
  docker compose logs --tail=100 shadow313-api ollama nginx
  echo "Local dashboard site-health check failed; review the service state and logs above." >&2
  exit 1
fi

case "${1:-shiatoali}" in
  shiatoali) path="/docs/shiatoali-console.html" ;;
  threat-board) path="/docs/s313-threat-board.html" ;;
  aegis) path="/docs/aegis_nexus.html" ;;
  vsat) path="/docs/vsat-tactical-suite.html" ;;
  sentinelos) path="/sentinelos/" ;;
  nexus) path="/docs/shadow313-nexus-dashboard.html" ;;
  home) path="/index.html" ;;
  *) echo "Usage: $0 [shiatoali|threat-board|aegis|vsat|sentinelos|nexus|home]" >&2; exit 2 ;;
esac

url="http://127.0.0.1:8080${path}"
echo "NEXUS local dashboard server is ready. Dashboard URL: ${url}"
if runtime="$(curl --silent --fail --max-time 4 http://127.0.0.1:8080/api/status)"; then
  RUNTIME_STATUS="$runtime" python - <<'PY'
import json, os
data = json.loads(os.environ["RUNTIME_STATUS"])
ai = data.get("components", {}).get("ai_backend", {}).get("status", "unknown")
print(f"API: {data.get('api_status', 'unknown')} | AI backend: {ai}")
PY
else
  echo "Dashboard site is online; API is currently unavailable. The page status badge will show this."
fi
echo "The ShiatoAli console needs SHADOW313_API_KEY from .env; this script never prints it."

if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$url" >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then
  open "$url"
elif command -v cmd.exe >/dev/null 2>&1; then
  cmd.exe /c start "" "$url"
fi
