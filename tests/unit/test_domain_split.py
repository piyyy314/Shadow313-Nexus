"""Cloudflare Pages route-map and shared-domain regression checks."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def routes():
    return json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))["rewrites"]


def redirect_map():
    result = {}
    for line in (ROOT / "_redirects").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            result[parts[0]] = (parts[1], parts[2])
    return result


def test_cloudflare_pages_route_map_declares_provider():
    config = json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))
    assert config["provider"] == "cloudflare-pages"


def test_shared_dashboard_route_is_host_independent():
    mapping = {item["source"]: item["destination"] for item in routes()}
    assert mapping["/dashboard"] == "/docs/shadow313-nexus-dashboard.html"
    assert mapping["/dashboard-v3"] == "/docs/S313-Nexus-Dashboard-v3.html"


def test_sentinel_os_has_explicit_entrypoint():
    mapping = {item["source"]: item["destination"] for item in routes()}
    assert mapping["/sentinelos"] == "/sentinelos/index.html"


def test_legacy_shadow313_path_redirects_to_canonical_homepage():
    redirects = redirect_map()
    for path in ("/shadow313", "/shadow313/"):
        assert redirects[path][0] == "/"
        assert redirects[path][1] in {"301", "308"}


def test_cloudflare_gateway_is_present_but_not_published_as_static_source():
    assert (ROOT / "functions/api/[[path]].js").is_file()
    allowlist = json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8"))
    assert "api/index.js" not in allowlist
    assert "vercel.json" not in allowlist
