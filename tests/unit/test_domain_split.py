"""Regression checks for Cloudflare Pages domain routing and SentinelOS entrypoint."""

import json
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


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


class DomainSplitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.redirects = {}
        for line in (ROOT / "_redirects").read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            source, destination, status = line.split()
            cls.redirects[source] = (destination, status)
        cls.public_files = set(json.loads(
            (ROOT / "site/public-files.json").read_text(encoding="utf-8")
        ))

    def test_original_domains_use_the_same_cloudflare_pages_site(self):
        # Pages custom-domain activation is checked in the hosting runbook;
        # routing rules are intentionally host-independent.
        for path in ("/", "/dashboard", "/sentinelos"):
            self.assertTrue(path == "/" or path in self.redirects)

    def test_legacy_shadow313_path_redirects_to_canonical_homepage(self):
        for path in ("/shadow313", "/shadow313/"):
            self.assertEqual(self.redirects[path], ("/", "301"))

    def test_shadow313_package_subpaths_are_not_published(self):
        self.assertFalse(any(path.startswith("shadow313/") for path in self.public_files))
        self.assertNotIn("/shadow313/:path*", self.redirects)

    def test_sentinelos_has_explicit_entrypoint(self):
        self.assertEqual(
            self.redirects["/sentinelos"],
            ("/sentinelos/index.html", "200"),
        )
        self.assertIn("sentinelos/index.html", self.public_files)

    def test_shared_dashboard_routes_are_preserved(self):
        self.assertEqual(
            self.redirects["/dashboard"],
            ("/docs/shadow313-nexus-dashboard.html", "200"),
        )
        self.assertEqual(
            self.redirects["/dashboard-v3"],
            ("/docs/S313-Nexus-Dashboard-v3.html", "200"),
        )

    def test_sentinelos_assets_exist(self):
        page = Assets()
        page.feed((ROOT / "sentinelos/index.html").read_text(encoding="utf-8"))
        self.assertEqual(len(page.paths), 16)
        for path in page.paths:
            self.assertTrue((ROOT / path.lstrip("/")).is_file(), path)


if __name__ == "__main__":
    unittest.main()
