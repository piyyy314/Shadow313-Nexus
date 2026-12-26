"""Prevent accidental deployment and regression of the Cloudflare Pages layout."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_public_site_workflow_is_validation_only_and_cloudflare_based():
    path = ROOT / ".github/workflows/deploy.yml"
    source = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert "workflow_dispatch" not in triggers
    assert set(workflow["jobs"]) == {"quality"}
    assert "node scripts/build-public-site.cjs --cloudflare-pages" in source


def test_api_nested_paths_are_served_by_cloudflare_pages_function():
    assert (ROOT / "functions/api/[[path]].js").is_file()
    assert not (ROOT / "api/index.js").exists()
    assert not (ROOT / "vercel.json").exists()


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
