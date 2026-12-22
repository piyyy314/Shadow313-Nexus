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
        for key in ('src', 'href'):
            value = attrs.get(key, '')
            if value.startswith('/sentinelos/'):
                self.paths.append(value)


class DomainSplitTests(unittest.TestCase):
    def destination(self, host, path):
        config = json.loads((ROOT / 'site/routes.json').read_text())
        for rule in config['rewrites']:
            if rule['source'] == path:
                return rule['destination']
        if path == '/':
            return '/index.html'

    def test_original_domain_roots(self):
        for host in ('shadow313.com', 'www.shadow313.com', 'shadow313.dev', 'www.shadow313.dev'):
            self.assertEqual(self.destination(host, '/'), '/index.html')

    def test_legacy_shadow313_path_redirects_to_canonical_homepage(self):
        redirects = {parts[0]: parts for parts in (line.split() for line in (ROOT / '_redirects').read_text().splitlines()) if len(parts) == 3}
        for path in ('/shadow313', '/shadow313/'):
            self.assertEqual(redirects[path][1], '/')
            self.assertEqual(redirects[path][2], '301')

    def test_shadow313_package_subpaths_remain_blocked(self):
        routes = json.loads((ROOT / 'site/routes.json').read_text())['rewrites']
        self.assertFalse(any(rule['source'].startswith('/shadow313/') for rule in routes))
        public_files = json.loads((ROOT / 'site/public-files.json').read_text())
        self.assertFalse(any(path.startswith('shadow313/') for path in public_files))

    def test_sentinelos_still_has_explicit_entrypoint(self):
        self.assertEqual(self.destination('shadow313.dev', '/sentinelos'), '/sentinelos/index.html')

    def test_shared_dashboard_routes_preserved(self):
        for host in ('shadow313.dev', 'shadow313.com'):
            self.assertEqual(self.destination(host, '/dashboard'),
                             '/docs/shadow313-nexus-dashboard.html')

    def test_sentinelos_assets_exist(self):
        page = Assets()
        page.feed((ROOT / 'sentinelos/index.html').read_text())
        self.assertEqual(len(page.paths), 16)
        for path in page.paths:
            self.assertTrue((ROOT / path.lstrip('/')).is_file(), path)


if __name__ == '__main__':
    unittest.main()
