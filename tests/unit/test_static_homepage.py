"""Dependency-free regression checks for the Cloudflare Pages static site."""
import json
import unittest
from html.parser import HTMLParser
from pathlib import Path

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


def redirects():
    result = {}
    for line in (ROOT / "_redirects").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        source, destination, status, *_ = line.split()
        result[source] = (destination, status)
    return result


class StaticHomepageTests(unittest.TestCase):
    def test_root_is_served_by_pages_directory_index(self):
        allow = set(json.loads((ROOT / "site/public-files.json").read_text()))
        self.assertIn("index.html", allow)
        self.assertTrue((ROOT / "index.html").is_file())
        page = (ROOT / "index.html").read_text()
        self.assertIn("--accent:         #7b61ff", page)
        self.assertIn("Python Security-Intelligence Toolkit", page)
        self.assertNotIn('http-equiv="refresh"', page)
        self.assertNotIn("/", redirects())

    def test_all_static_redirect_destinations_exist_and_are_public(self):
        allow = set(json.loads((ROOT / "site/public-files.json").read_text()))
        for source, (destination, status) in redirects().items():
            if status != "200" or "*" in destination or ":" in destination:
                continue
            target = destination.lstrip("/")
            with self.subTest(source=source):
                self.assertIn(target, allow)
                self.assertTrue((ROOT / target).is_file())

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

    def test_public_html_has_no_vercel_speed_insights_runtime(self):
        allow = json.loads((ROOT / "site/public-files.json").read_text())
        for relative in allow:
            if not relative.endswith((".html", ".htm", ".js")):
                continue
            page = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
            with self.subTest(page=relative):
                self.assertNotIn("@vercel/speed-insights", page)
                self.assertNotIn("/_vercel/speed-insights/", page)

    def test_icon_font_cdn_is_allowed(self):
        headers = (ROOT / "_headers").read_text()
        csp = next(line.split(":", 1)[1].strip() for line in headers.splitlines()
                   if line.strip().startswith("Content-Security-Policy:"))
        fonts = next(part for part in csp.split(";") if part.strip().startswith("font-src"))
        self.assertIn("https://cdnjs.cloudflare.com", fonts)

    def test_retired_vercel_gateway_is_not_public(self):
        allow = set(json.loads((ROOT / "site/public-files.json").read_text()))
        self.assertNotIn("api/index.js", allow)
        self.assertNotIn("vercel.json", allow)
        self.assertTrue((ROOT / "functions/api/[[path]].js").is_file())


if __name__ == "__main__":
    unittest.main()
