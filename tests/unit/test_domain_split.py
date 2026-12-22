"""Cloudflare Pages custom-domain and route-boundary regression tests."""

from pathlib import Path

from scripts.cloudflare_pages_routes import read_redirects, resolve_static_target

ROOT = Path(__file__).resolve().parents[2]
CLOUDFLARE_DOC = ROOT / "docs" / "hosting" / "CLOUDFLARE_PAGES.md"
DOMAINS = (
    "shadow313.com",
    "www.shadow313.com",
    "shadow313.dev",
    "www.shadow313.dev",
)


def test_all_public_domains_are_documented_on_the_same_pages_project():
    document = CLOUDFLARE_DOC.read_text(encoding="utf-8")
    for domain in DOMAINS:
        assert domain in document
    assert "shadow313-nexus.pages.dev" in document


def test_each_public_domain_uses_the_same_static_root():
    # Cloudflare binds all four custom domains to one Pages project; the
    # same root file is served regardless of the requested hostname.
    assert resolve_static_target("/") == ROOT / "index.html"
    assert (ROOT / "index.html").is_file()


def test_legacy_shadow313_prefix_redirects_to_the_public_homepage():
    rules = read_redirects()
    assert rules["/shadow313"]["destination"] == "/"
    assert rules["/shadow313/"]["destination"] == "/"


def test_python_package_and_private_source_are_not_in_the_public_allowlist():
    import json

    allowlist = set(json.loads((ROOT / "site" / "public-files.json").read_text(encoding="utf-8")))
    assert not any(path.startswith("shadow313/") for path in allowlist)
    assert "api/index.js" not in allowlist
    assert "vercel.json" not in allowlist
    assert (ROOT / "404.html").is_file()


def test_api_routes_are_served_by_the_cloudflare_pages_function():
    function = ROOT / "functions" / "api" / "[[path]].js"
    assert function.is_file()
    assert "export async function onRequest" in function.read_text(encoding="utf-8")
