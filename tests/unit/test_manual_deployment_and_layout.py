"""Prevent accidental deployment and regression of the public-site layout."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_cloudflare_pages_is_the_only_public_site_host():
    workflow = yaml.safe_load((ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8"))
    assert "workflow_dispatch" not in workflow.get("on", workflow.get(True))
    assert set(workflow["jobs"]) == {"quality"}
    assert "vercel deploy" not in (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
    assert "VERCEL_TOKEN" not in (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")


def test_api_paths_use_the_cloudflare_pages_function_fail_closed():
    function = (ROOT / "functions/api/[[path]].js").read_text(encoding="utf-8")
    allow = json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8"))
    assert "backend_connected: false" in function
    assert "return json(503, STATIC_ONLY_BODY)" in function
    assert "api/index.js" not in allow
    assert "vercel.json" not in allow


def test_mobile_roadmap_has_one_column_per_visible_child():
    page = (ROOT / "index.html").read_text(encoding="utf-8")
    assert ".roadmap-phase { grid-template-columns: 40px minmax(0, 1fr); }" in page
    assert ".rp-content { min-width: 0; overflow-wrap: anywhere; }" in page
    assert ".waitlist-form { flex-direction: column; }" in page
    assert "flex: 1; min-width: 0;" in page


def test_footer_uses_readable_color_outside_mobile_media_query():
    page = (ROOT / "index.html").read_text(encoding="utf-8")
    base_styles = page.split("@media", 1)[0]
    assert ".footer-copy { font-size: 12px; color: var(--text-muted); }" in base_styles
