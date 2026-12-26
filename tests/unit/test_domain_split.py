"""Regression checks for Cloudflare Pages routing and the preserved SentinelOS entrypoint."""

import json
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROUTES = json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))
ALLOWLIST = set(json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8")))


class Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.paths = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for key in ("src", "href"):
            value = attrs.get(key, "")
            if value.startswith("/sentinelos/"):
                self.paths.append(value)


class CloudflareRouteTests(unittest.TestCase):
    def destination(self, source):
        for rule in ROUTES["rewrites"]:
            if rule["source"] == source:
                return rule["destination"]

    def redirects(self):
        result = {}
        for line in (ROOT / "_redirects").read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) == 3:
                result[parts[0]] = (parts[1], parts[2])
        return result

    def test_cloudflare_pages_is_the_only_static_site_provider(self):
        self.assertEqual(ROUTES["provider"], "cloudflare-pages")
        self.assertFalse((ROOT / "vercel.json").exists())
        self.assertFalse((ROOT / "api/index.js").exists())

    def test_homepage_is_in_the_public_allowlist(self):
        self.assertIn("index.html", ALLOWLIST)
        self.assertTrue((ROOT / "index.html").is_file())

    def test_legacy_shadow313_paths_redirect_to_canonical_homepage(self):
        redirects = self.redirects()
        for source in ("/shadow313", "/shadow313/"):
            self.assertEqual(redirects[source], ("/", "301"))

    def test_shadow313_package_subpaths_remain_blocked(self):
        self.assertFalse(
            any(rule["source"].startswith("/shadow313/") for rule in ROUTES["rewrites"])
        )
        self.assertFalse(any(path.startswith("shadow313/") for path in ALLOWLIST))

    def test_sentinelos_has_an_explicit_public_entrypoint(self):
        destination = self.destination("/sentinelos")
        self.assertEqual(destination, "/sentinelos/index.html")
        relative = destination.lstrip("/")
        self.assertIn(relative, ALLOWLIST)
        self.assertTrue((ROOT / relative).is_file())

    def test_shared_dashboard_route_is_preserved(self):
        destination = self.destination("/dashboards")
        self.assertEqual(destination, "/docs/dashboards.html")
        relative = destination.lstrip("/")
        self.assertIn(relative, ALLOWLIST)
        self.assertTrue((ROOT / relative).is_file())

    def test_all_static_route_destinations_are_allowlisted_and_present(self):
        for rule in ROUTES["rewrites"]:
            relative = rule["destination"].lstrip("/")
            self.assertIn(relative, ALLOWLIST, rule["source"])
            self.assertTrue((ROOT / relative).is_file(), rule["destination"])

    def test_sentinelos_assets_exist_and_are_allowlisted(self):
        page = Assets()
        page.feed((ROOT / "sentinelos/index.html").read_text(encoding="utf-8"))
        self.assertEqual(len(page.paths), 16)
        for asset in page.paths:
            relative = asset.lstrip("/")
            self.assertIn(relative, ALLOWLIST, asset)
            self.assertTrue((ROOT / relative).is_file(), asset)


if __name__ == "__main__":
    unittest.main()
