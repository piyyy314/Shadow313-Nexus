"""Cloudflare Pages routing and the shared public-site entrypoints."""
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
    def setUp(self):
        self.routes = json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))
        self.allowlist = set(json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8")))
        self.redirects = (ROOT / "_redirects").read_text(encoding="utf-8").splitlines()

    def test_shared_public_homepage_is_the_cloudflare_root(self):
        self.assertEqual(self.routes["provider"], "cloudflare-pages")
        self.assertIn("index.html", self.allowlist)
        self.assertTrue((ROOT / "index.html").is_file())

    def test_legacy_shadow313_path_redirects_to_canonical_homepage(self):
        self.assertIn("/shadow313 / 301", self.redirects)
        self.assertIn("/shadow313/ / 301", self.redirects)

    def test_shadow313_package_subpaths_are_not_published_or_routed(self):
        self.assertFalse(any(path.startswith("shadow313/") for path in self.allowlist))
        self.assertFalse(any(route["source"].startswith("/shadow313/") for route in self.routes["rewrites"]))

    def test_sentinelos_has_an_explicit_cloudflare_entrypoint(self):
        route = next(route for route in self.routes["rewrites"] if route["source"] == "/sentinelos")
        self.assertEqual(route["destination"], "/sentinelos/index.html")
        self.assertIn("sentinelos/index.html", self.allowlist)

    def test_sentinelos_assets_exist(self):
        page = Assets()
        page.feed((ROOT / "sentinelos/index.html").read_text(encoding="utf-8"))
        self.assertEqual(len(page.paths), 16)
        for path in page.paths:
            self.assertTrue((ROOT / path.lstrip("/")).is_file(), path)


if __name__ == "__main__":
    unittest.main()
