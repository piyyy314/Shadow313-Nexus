"""Prevent accidental legacy hosting and protect the public-site layout."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_cloudflare_pages_is_the_only_public_site_deployment_target():
    workflow_path = ROOT / ".github/workflows/deploy.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    assert "workflow_dispatch" not in triggers
    assert set(workflow["jobs"]) == {"quality"}
    source = workflow_path.read_text(encoding="utf-8")
    assert "vercel deploy" not in source.lower()
    assert "VERCEL_TOKEN" not in source
    assert "node scripts/build-public-site.cjs --cloudflare-pages" in source


def test_api_paths_use_the_cloudflare_pages_function():
    function = (ROOT / "functions/api/[[path]].js").read_text(encoding="utf-8")
    assert "export async function onRequest(context)" in function
    assert "SHADOW313_BACKEND_URL" in function
    assert "SHADOW313_BACKEND_API_KEY" in function
    assert "BACKEND_ROUTES" in function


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
