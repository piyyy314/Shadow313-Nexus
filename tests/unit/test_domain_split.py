"""Regression checks for the shared homepage and preserved SentinelOS entrypoint."""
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


def redirects():
    result = {}
    for line in (ROOT / "_redirects").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        source, destination, status, *_ = line.split()
        result[source] = (destination, status)
    return result


class DomainSplitTests(unittest.TestCase):
    def test_original_domain_roots_use_pages_index(self):
        allow = set(json.loads((ROOT / "site/public-files.json").read_text()))
        self.assertIn("index.html", allow)
        self.assertTrue((ROOT / "index.html").is_file())
        self.assertNotIn("/", redirects())

    def test_legacy_shadow313_path_redirects_to_canonical_homepage(self):
        routes = redirects()
        for path in ("/shadow313", "/shadow313/"):
            self.assertEqual(routes[path], ("/", "301"))

    def test_shadow313_package_subpaths_are_not_published(self):
        allow = json.loads((ROOT / "site/public-files.json").read_text())
        self.assertFalse(any(path.startswith("shadow313/") for path in allow))

    def test_sentinelos_still_has_explicit_entrypoint(self):
        allow = set(json.loads((ROOT / "site/public-files.json").read_text()))
        self.assertIn("sentinelos/index.html", allow)
        self.assertTrue((ROOT / "sentinelos/index.html").is_file())

    def test_shared_dashboard_routes_are_preserved(self):
        routes = redirects()
        self.assertEqual(routes["/dashboard"], ("/docs/shadow313-nexus-dashboard.html", "200"))

    def test_sentinelos_assets_exist(self):
        page = Assets()
        page.feed((ROOT / "sentinelos/index.html").read_text())
        self.assertEqual(len(page.paths), 16)
        for path in page.paths:
            self.assertTrue((ROOT / path.lstrip("/")).is_file(), path)


if __name__ == "__main__":
    unittest.main()
