"""Dependency-free regression checks for the Cloudflare Pages homepage."""

import json
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROUTES = json.loads((ROOT / "site/routes.json").read_text(encoding="utf-8"))
PUBLIC = set(json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8")))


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
        self.assertEqual(ROUTES["provider"], "cloudflare-pages")
        self.assertIn("index.html", PUBLIC)
        self.assertTrue((ROOT / "index.html").is_file())
        page = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("--accent:         #7b61ff", page)
        self.assertIn("Python Security-Intelligence Toolkit", page)
        self.assertNotIn('http-equiv="refresh"', page)

    def test_all_rewrite_destinations_exist_and_are_public(self):
        for route in ROUTES["rewrites"]:
            destination = route["destination"].lstrip("/")
            with self.subTest(source=route["source"]):
                self.assertIn(destination, PUBLIC)
                self.assertTrue((ROOT / destination).is_file())

    def test_homepage_anchors_exist(self):
        page = Links()
        page.feed((ROOT / "index.html").read_text(encoding="utf-8"))
        self.assertFalse(set(filter(None, page.anchors)) - page.ids)

    def test_restored_demo_does_not_request_missing_backends_or_assets(self):
        page = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("localhost:8000", page)
        self.assertNotIn("fetch(", page)
        self.assertIn("Browser demonstration", page)
        self.assertIn('href="/docs/"', page)

    def test_no_retired_analytics_or_provider_injection_remains(self):
        for relative in PUBLIC:
            if not relative.endswith((".html", ".htm")):
                continue
            page = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
            with self.subTest(page=relative):
                self.assertNotIn("window.siq", page)
                self.assertNotIn("/_vercel/", page)
                self.assertNotIn("@vercel/speed-insights", page)

    def test_icon_font_cdn_is_allowed(self):
        csp = next(
            header["value"]
            for group in ROUTES["headers"]
            for header in group["headers"]
            if header["key"].lower() == "content-security-policy"
        )
        fonts = next(part for part in csp.split(";") if part.strip().startswith("font-src"))
        self.assertIn("https://cdnjs.cloudflare.com", fonts)


if __name__ == "__main__":
    unittest.main()
