"""Regression checks for the local dashboard and API startup path."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_compose_builds_and_mounts_the_allowlisted_static_site():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "public-site-build:" in compose
    assert "target: nexus-test" in compose
    assert "network_mode: none" in compose
    assert "public_site:/workspace/public-site" in compose
    assert "public_site:/usr/share/nginx/html:ro" in compose
    assert "public-site-build:" in compose
    assert "condition: service_completed_successfully" in compose
    assert "http://localhost:8080/site-health" in compose
    api_block = compose.split("\n  shadow313-api:\n", 1)[1].split("\n  chromadb:", 1)[0]
    assert "ollama-init" not in api_block
    nginx_block = compose.split("  nginx:", 1)[1].split("\nvolumes:", 1)[0]
    assert "open-webui:" not in nginx_block


def test_nginx_serves_dashboard_files_and_proxies_real_api_health():
    nginx = (ROOT / "nginx.conf").read_text(encoding="utf-8")
    assert "return 503 \"Local dashboard service is not configured" not in nginx
    assert "location = /dashboard" in nginx
    static_location = (
        "location ~ ^/(?:docs|assets|about|blog|marketplace|platform|pricing|tools|sentinelos)/"
    )
    assert static_location in nginx
    assert "root /usr/share/nginx/html;" in nginx
    assert nginx.count("proxy_pass http://shadow313_api/health;") == 2
    assert nginx.count('location = /site-health {') == 2
    assert nginx.count('"status":"site-online"') == 2
    assert "return 200 '{\"status\":\"ok\"" not in nginx


def test_local_launchers_preserve_volumes_and_never_print_generated_secrets():
    for path in ("scripts/open-dashboard.ps1", "scripts/open-dashboard.sh"):
        content = (ROOT / path).read_text(encoding="utf-8")
        assert "docker compose up -d --build" in content
        assert "docker compose down -v" not in content
        assert "docker compose logs" in content
        assert "SHADOW313_API_KEY" in content
        assert "docker compose ps" in content
