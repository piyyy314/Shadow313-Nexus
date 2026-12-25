"""Prevent obsolete hosting configuration and preserve public-site layout."""

from pathlib import Path
import json
import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_cloudflare_pages_is_the_only_public_site_host():
    workflow = yaml.safe_load((ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"push", "pull_request"}
    assert set(workflow["jobs"]) == {"quality"}
    routes = json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))
    assert routes["provider"] == "cloudflare-pages"
    assert (ROOT / "functions/api/[[path]].js").is_file()
    assert not (ROOT / "vercel.json").exists()
    assert not (ROOT / "api/index.js").exists()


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
