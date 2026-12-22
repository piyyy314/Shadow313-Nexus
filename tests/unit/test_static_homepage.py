"""Dependency-free regression checks for Cloudflare Pages homepage wiring."""
import unittest
from html.parser import HTMLParser
from pathlib import Path

from scripts.cloudflare_pages_routes import read_content_security_policy, read_redirects, resolve_static_target

ROOT = Path(__file__).resolve().parents[2]


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.anchors = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "a" and attrs.get("href", "").startswith("#"):
            self.anchors.append(attrs["href"][1:])


class StaticHomepageTests(unittest.TestCase):
    def test_root_serves_recovered_purple_homepage(self):
        self.assertEqual(resolve_static_target("/"), ROOT / "index.html")
        page = (ROOT / "index.html").read_text()
        self.assertIn("--accent:         #7b61ff", page)
        self.assertIn("Python Security-Intelligence Toolkit", page)
        self.assertNotIn('http-equiv="refresh"', page)

    def test_all_cloudflare_redirect_destinations_exist(self):
        for source in read_redirects():
            with self.subTest(source=source):
                self.assertTrue(resolve_static_target(source).is_file())

    def test_homepage_anchors_exist(self):
        page = Links()
        page.feed((ROOT / "index.html").read_text())
        self.assertFalse(set(filter(None, page.anchors)) - page.ids)

    def test_restored_demo_does_not_request_missing_backends_or_assets(self):
        page = (ROOT / "index.html").read_text()
        self.assertNotIn("localhost:8000", page)
        self.assertNotIn("fetch(", page)
        self.assertIn("Browser demonstration", page)
        self.assertIn('href="/docs/"', page)

    def test_no_retired_vercel_analytics_runtime_is_referenced(self):
        for path in ROOT.rglob("*.html"):
            page = path.read_text(errors="ignore")
            with self.subTest(page=str(path.relative_to(ROOT))):
                self.assertNotIn("/_vercel/", page)
                self.assertNotIn("@vercel/speed-insights", page)
                self.assertNotIn("window.siq", page)

    def test_icon_font_cdn_is_allowed(self):
        csp = read_content_security_policy()
        fonts = next(part for part in csp.split(";") if part.strip().startswith("font-src"))
        self.assertIn("https://cdnjs.cloudflare.com", fonts)


if __name__ == "__main__":
    unittest.main()
