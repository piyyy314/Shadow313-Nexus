"""Public navigation stays on either custom domain and resolves without JS."""
import json
import re
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[2]
FOLDERS = ('docs', 'platform', 'pricing', 'tools', 'about', 'blog', 'marketplace')


def pages():
    return [p for folder in FOLDERS for p in (ROOT / folder).glob('*.html')]


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.links = []
        self.primary = 0
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'nav' and attrs.get('id') == 'site-nav':
            self.primary += 1
        if tag == 'a' and attrs.get('href'):
            self.links.append(attrs['href'])


class SiteNavigationTests(unittest.TestCase):
    def test_html_pages_do_not_publish_fixed_test_scores(self):
        fixed_score = re.compile(
            r"\b\d[\d,]*(?:\s*/\s*\d[\d,]*)?\s*\+?\s*tests?\s+"
            r"(?:GREEN|passing|passed|included|all passing)\b",
            re.IGNORECASE,
        )
        historical_pages = {
            ROOT / "docs/S313-Nexus-Dashboard-v3.html",
            ROOT / "docs/S313-SSP-Dashboard.html",
            ROOT / "docs/shadow313-nexus-dashboard.html",
        }
        for path in ROOT.rglob("*.html"):
            if ".git" in path.parts or "public-site" in path.parts or "docs-archive" in path.parts or path == ROOT / 'docs/evidence-register.html':
                continue
            text = path.read_text()
            with self.subTest(page=path.relative_to(ROOT)):
                match = fixed_score.search(text)
                if match and path in historical_pages:
                    self.assertIn('href="/evidence"', text)
                    self.assertRegex(text, r"HISTORICAL|historical|snapshot")
                else:
                    self.assertIsNone(match)
                self.assertNotRegex(text, r"tests_passing\s*:\s*[\d,]+")

    def test_dashboard_export_scripts_are_valid_javascript(self):
        dashboard_pages = (
            ROOT / 'docs/shadow313-nexus-dashboard.html',
            ROOT / 'local_bundle/dashboard.html',
            ROOT / 'local_bundle/command-center.html',
            ROOT / 'docs/shiatoali-console.html',
        )
        script_pattern = re.compile(r'<script\b([^>]*)>(.*?)</script\s*>', re.I | re.S)
        for path in dashboard_pages:
            scripts = [
                code for attrs, code in script_pattern.findall(path.read_text())
                if code.strip() and not re.search(r'type=["\']application/json', attrs, re.I)
            ]
            self.assertTrue(scripts, path)
            for index, code in enumerate(scripts):
                result = subprocess.run(
                    ['node', '--check', '-'], input=code, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, f'{path}:{index}: {result.stderr}')

    def test_shiatoali_console_uses_authenticated_api_without_persisting_key(self):
        path = ROOT / 'docs/shiatoali-console.html'
        text = path.read_text()
        for endpoint in ('/api/shiatoali/health', '/api/shiatoali/events',
                         '/api/shiatoali/alerts', '/api/shiatoali/cases'):
            with self.subTest(endpoint=endpoint):
                self.assertIn(endpoint, text)
        self.assertIn('"X-API-Key":apiKey', text)
        self.assertIn('credentials:"omit"', text)
        self.assertIn("Required: the static website does not host the SOC backend.", text)
        self.assertNotIn('$("apiBase").value=window.location.origin', text)
        self.assertNotIn('localStorage', text)
        self.assertNotIn('sessionStorage', text)

    def test_one_shared_primary_nav_without_injected_menus(self):
        for path in pages():
            with self.subTest(page=path.name):
                text = path.read_text()
                page = Page(text)
                self.assertEqual(page.primary, 1)
                # Embedded downloadable HTML in script strings is not page markup.
                visible = text.split('<script', 1)[0] if path.name == 'shadow313-file-portal.html' else text
                self.assertNotIn('id="s313-nav"', visible)
                self.assertNotIn('id="nav-clock"', visible)

    def test_docs_and_dashboard_directory_are_separate(self):
        docs = (ROOT / 'docs/index.html').read_text()
        self.assertIn('<h1>Documentation</h1>', docs)
        links = Page(docs).links
        for route in ('/docs/install', '/docs/quickstart', '/docs/api', '/docs/modules', '/dashboards'):
            self.assertIn(route, links)
        self.assertNotIn('LIVE DASHBOARDS', docs)
        self.assertIn('BROWSER-SIDE DASHBOARD DEMONSTRATIONS', (ROOT / 'docs/dashboards.html').read_text())

    def test_internal_navigation_targets_exist(self):
        config = json.loads((ROOT / 'vercel.json').read_text())
        routes = {r['source']: r['destination'] for r in config['rewrites']
                  if ':' not in r['source'] and not r.get('has')}
        for path in pages() + [ROOT / 'index.html', ROOT / 'sentinelos/index.html']:
            for href in Page(path.read_text()).links:
                url = urlsplit(href)
                if url.scheme or url.netloc or href.startswith('#'):
                    continue
                target = urlsplit(urljoin('/' + str(path.relative_to(ROOT)), href)).path
                normalized = target.rstrip('/') or '/'
                dest = ROOT / routes.get(normalized, normalized).lstrip('/')
                with self.subTest(page=path.name, link=href):
                    self.assertTrue(dest.is_file() or (dest / 'index.html').is_file(), target)

    def test_local_bundle_internal_links_resolve_offline(self):
        bundle = ROOT / 'local_bundle'
        for path in bundle.glob('*.html'):
            for href in Page(path.read_text()).links:
                url = urlsplit(href)
                if url.scheme or url.netloc or href.startswith('#'):
                    continue
                target = (bundle / url.path.lstrip('/')) if url.path.startswith('/') else path.parent / url.path
                with self.subTest(page=path.name, link=href):
                    self.assertTrue(target.is_file(), href)

    def test_links_do_not_send_visitors_to_github_pages(self):
        for path in pages() + [ROOT / 'index.html', ROOT / 'sentinelos/index.html']:
            for href in Page(path.read_text()).links:
                self.assertNotEqual(urlsplit(href).hostname, 'piyyy314.github.io')

    def test_portal_download_payload_is_data_not_nested_page_markup(self):
        text = (ROOT / 'docs/shadow313-file-portal.html').read_text()
        payload = re.search(r'<script id="download-files" type="application/json">(.*?)</script>', text, re.S)
        self.assertIsNotNone(payload)
        self.assertNotIn('<', payload[1])
        files = json.loads(payload[1])
        self.assertEqual(len(files), 11)
        for filename, content in files.items():
            self.assertEqual(content, (ROOT / 'docs' / filename).read_text())

    def test_navigation_template_is_current(self):
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/render-site-nav.py'), '--check'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sentinelos_router_only_intercepts_app_tabs(self):
        text = (ROOT / 'sentinelos/js/app.js').read_text()
        self.assertIn("querySelectorAll('.nav-item[data-view]')", text)

    def test_both_docs_paths_have_explicit_routes(self):
        routes = json.loads((ROOT / 'vercel.json').read_text())['rewrites']
        for source in ('/docs', '/docs/'):
            self.assertIn({'source': source, 'destination': '/docs/index.html'}, routes)
        self.assertIn(
            {'source': '/tools/recon', 'destination': '/docs/recon.html'},
            routes,
        )

    def test_shared_css_is_scoped_and_mobile_navigation_is_available(self):
        css = (ROOT / 'assets/site-nav.css').read_text()
        self.assertIn('#site-nav', css)
        self.assertIn('flex-wrap: wrap', css)
        self.assertNotIn('display: none', css)


    def test_install_guides_use_current_reproducible_setup(self):
        expected = 'python -m pytest tests/ -q --tb=short'
        for relative in (
            'README.md',
            'CONTRIBUTING.md',
            'docs/install.html',
            'local_bundle/docs-install.html',
        ):
            content = (ROOT / relative).read_text()
            with self.subTest(guide=relative):
                self.assertIn(expected, content)
                self.assertNotIn('--ignore=tests/integration', content)
        guide = (ROOT / 'CONTRIBUTING.md').read_text()
        self.assertIn('python -m pip install -e ".[dev]"', guide)
        stale_total = re.compile(
            r"\b\d[\d,]*(?:\s*/\s*[\d,]*)?\s*\+?\s*"
            r"tests?\s+(?:GREEN|passing|passed|included|all passing)\b",
            re.IGNORECASE,
        )
        self.assertRegex("4,107+ tests GREEN", stale_total)
        self.assertNotRegex(guide, stale_total)

    def test_public_pages_disclose_demo_and_unverified_assurance_limits(self):
        home = (ROOT / 'index.html').read_text()
        self.assertIn('no quantum execution backend', home.lower())
        self.assertNotIn('guaranteeing cryptographic uniqueness', home)
        self.assertNotIn('Every quantum job receives a cryptographic proof', home)

        dashboard = (ROOT / 'docs/S313-Nexus-Dashboard-v3.html').read_text()
        self.assertIn('HISTORICAL TEST AND CONTROL-MAPPING SNAPSHOT', dashboard)
        self.assertIn('href="/evidence"', dashboard)
        self.assertIn('No signing service connected', dashboard)
        self.assertIn('2,071', dashboard)
        self.assertIn('12/14', dashboard)
        self.assertIn('~40%', dashboard)
        self.assertIn('ML-DSA-65', dashboard)
        self.assertNotIn('Nanosecond entropy', dashboard)
        self.assertNotIn('>PIPEDA</div>', dashboard)
        self.assertNotIn('Ottawa', dashboard)
        self.assertNotIn('FIPS 203/204/205', dashboard)

        ssp = (ROOT / 'docs/S313-SSP-Dashboard.html').read_text()
        self.assertIn('not an approved SSP or compliance assessment', ssp)
        self.assertIn('HISTORICAL SELF-ASSESSMENT AND TEST SNAPSHOT', ssp)
        self.assertIn('12/14', ssp)
        self.assertIn('~23%', ssp)
        self.assertIn('~20%', ssp)
        self.assertIn('~65 of 323 controls', ssp)
        self.assertIn('~40%', ssp)
        self.assertIn('86%', ssp)
        self.assertIn('SDS=0', ssp)
        self.assertIn('configured scanner rules', ssp)
        self.assertIn('Not assessed', ssp)
        self.assertIn('test totals and scanner status are not assessed', ssp)
        self.assertNotIn('Vercel', ssp)
        for unsupported_claim in (
            '2071/2071 tests',
            'requirements.txt + Snyk SBOM',
            'Daily automated backup, 30-day retention',
            'MFA enforced',
        ):
            self.assertNotIn(unsupported_claim, ssp)

        aegis = (ROOT / 'docs/aegis_nexus.html').read_text()
        self.assertIn('CONTROLLED LAB SCENARIO RESULTS', aegis)
        self.assertIn('no live satellite', aegis)
        self.assertIn('7 LAB FINDINGS', aegis)
        self.assertIn('-65.2', aegis)
        self.assertIn('ML-DSA-65', aegis)
        self.assertIn('SIMULATED', aegis)
        self.assertNotIn('CVE-2026-3392', aegis)

        master = (ROOT / 'docs/shadow313-nexus-dashboard.html').read_text()
        self.assertIn('HISTORICAL DASHBOARD SNAPSHOT', master)
        self.assertIn('96.2', master)
        self.assertIn('1.2 min', master)
        self.assertIn('847%', master)
        self.assertIn('3,462', master)
        self.assertIn('94.1%', master)
        self.assertNotIn('Ottawa', master)
        self.assertNotIn('mohamad', master)

        architecture = (ROOT / 'docs/shadow313-nexus-architecture.html').read_text()
        self.assertNotIn('Live and pushed', architecture)
        self.assertNotIn('(~1ms entropy)', architecture)

        bundle_ssp = (ROOT / 'local_bundle/ssp.html').read_text()
        self.assertIn('SIMULATION / REFERENCE DATA ONLY', bundle_ssp)
        self.assertIn('Not assessed; illustrative mapping only', bundle_ssp)
        self.assertNotIn('width:NOT ASSESSED', bundle_ssp)
        self.assertNotIn('height:NOT ASSESSED', bundle_ssp)
        self.assertNotIn('zero cloud dependency', bundle_ssp.lower())
        self.assertNotIn('already exceeds FedRAMP', bundle_ssp)

        self.assertNotIn('CVE-2026-3392', (ROOT / 'docs/careers.html').read_text())
        self.assertNotIn('CVE-2026-3392', (ROOT / 'blog/index.html').read_text())

        command_center = (ROOT / 'docs/s313-command-center-v6.html').read_text()
        self.assertIn('RECORDED TEST-SESSION SNAPSHOT', command_center)
        self.assertIn('30 recorded test events', command_center)
        self.assertIn('3,180-bind verification count', command_center)
        self.assertNotIn('root:password123', command_center)
        self.assertNotIn('Ottawa', command_center)
        self.assertNotIn('SLH-DSA signed', command_center)
        self.assertNotIn('IPFS: Qm', command_center)
        self.assertNotIn('chain intact', command_center.lower())

        threat_board = (ROOT / 'docs/s313-threat-board.html').read_text()
        self.assertIn('RECORDED THREAT-BOARD SESSION', threat_board)
        self.assertIn('172 recorded events', threat_board)
        self.assertIn('26 active ATT&CK techniques', threat_board)
        self.assertNotIn('root:password123', threat_board)
        self.assertNotIn('Ottawa', threat_board)

        bind_portal = (ROOT / 'docs/313-bind-verification-portal.html').read_text()
        self.assertIn('Historical 313-BIND Verification Snapshot', bind_portal)
        self.assertIn('3,180', bind_portal)
        self.assertIn('0.22 ms', bind_portal)
        self.assertIn('F1 on 39-sample corpus', bind_portal)
        self.assertIn('old CVE-2026-3392 label was incorrect', bind_portal)

        attck = (ROOT / 'docs/attck-coverage-graph.html').read_text()
        self.assertIn('136/265', attck)
        self.assertIn('40/50', attck)
        self.assertIn('49/50', attck)
        coverage = (ROOT / 'docs/coverage_matrix.html').read_text()
        self.assertIn('136/265', coverage)
        self.assertIn('49/50', coverage)

        pqc_graph = (ROOT / 'docs/pqc-migration-graph.html').read_text()
        self.assertIn('Current implementation status', pqc_graph)
        self.assertIn('ML-DSA-65', pqc_graph)
        self.assertIn('HSM-backed key custody is pending', pqc_graph)

        competitive = (ROOT / 'docs/competitive-analysis.html').read_text()
        self.assertIn('INTERNAL COMPARATIVE RESEARCH', competitive)
        self.assertNotIn('Ottawa', competitive)

        adversarial = (ROOT / 'docs/adversarial-pivot-dashboard.html').read_text()
        self.assertIn('SYNTHETIC SCENARIO MODEL ONLY', adversarial)
        analysis = (ROOT / 'docs/adversarial-pivot-analysis.html').read_text()
        self.assertIn('SYNTHETIC SCENARIO ANALYSIS ONLY', analysis)

        soc = (ROOT / 'docs/blue-team-soc.html').read_text()
        self.assertIn('STATIC PRODUCT OVERVIEW', soc)
        self.assertNotIn('29 active detectors', soc)
        cognitive = (ROOT / 'docs/soc-analyst-cognitive-load.html').read_text()
        self.assertNotIn('available on the live platform', cognitive.lower())

        nvsm = (ROOT / 'docs/nvsm-chain-score-dashboard.html').read_text()
        self.assertIn('not been validated against observed incidents', nvsm)
        self.assertNotIn('Mathematical Proof', nvsm)

        bundle_dashboard = (ROOT / 'local_bundle/dashboard-v3.html').read_text()
        self.assertIn('SIMULATION / REFERENCE DATA ONLY', bundle_dashboard)
        self.assertNotIn('CRIT=0 HIGH=0', bundle_dashboard)
        self.assertNotIn('pyspx active', bundle_dashboard.lower())
        self.assertNotIn('HybridAnchor active', bundle_dashboard)

        bundle_platform = (ROOT / 'local_bundle/platform.html').read_text()
        self.assertIn('STATIC REFERENCE / SIMULATION ONLY', bundle_platform)
        self.assertNotIn('3,4,140 TESTS', bundle_platform)

    def test_ssp_interconnections_and_provider_risk_are_not_presented_as_verified(self):
        for relative in ("docs/S313-SSP-Dashboard.html", "local_bundle/ssp.html"):
            page = (ROOT / relative).read_text(encoding="utf-8")
            with self.subTest(page=relative):
                self.assertIn("Illustrative control mappings (not assessed)", page)
                self.assertIn("Illustrative System Interconnections (Not Connected)", page)
                self.assertIn("no connections, data flows, identity provider, key vault, or boundary are verified", page)
                self.assertNotIn(">Inside</span>", page)
                self.assertNotIn(">Outside</span>", page)
                self.assertIn("Illustrative External Service Risk Examples (Not Assessed)", page)
                self.assertIn("Provider assurance (not verified)", page)
                self.assertIn("Provider attestations, scope, applicability, and risk are not assessed", page)
                self.assertNotIn("Microsoft FedRAMP High P-ATO", page)
                self.assertNotIn("SLH-DSA signed, SHA3-256 CIDv1", page)
                self.assertIn("No signature or IPFS anchor is generated or verified by this demo", page)

    def test_dashboard_and_receipt_pages_disclose_demo_boundaries(self):
        demo_pages = (
            'docs/dashboards.html',
            'docs/shadow313-nexus-dashboard.html',
            'local_bundle/dashboard.html',
            'docs/s313-threat-board.html',
            'local_bundle/threat-board.html',
            'docs/s313-command-center-v6.html',
            'local_bundle/command-center.html',
            'docs/S313-Nexus-Dashboard-v3.html',
            'local_bundle/dashboard-v3.html',
            'docs/S313-SSP-Dashboard.html',
            'local_bundle/ssp.html',
            'docs/aegis_nexus.html',
            'tools/aegis-nexus.html',
            'local_bundle/aegis-nexus.html',
            'docs/nvsm-chain-score-dashboard.html',
            'docs/313-bind-verification-portal.html',
            'docs/attck-coverage-graph.html',
            'docs/vendor-scorecard.html',
            'local_bundle/vendor-scorecard.html',
        )
        for relative in demo_pages:
            page = ROOT / relative
            text = page.read_text()
            with self.subTest(page=relative):
                self.assertIn('role="note"', text)
                self.assertNotRegex(
                    text,
                    r'CVE-2026-(?:3392|0001|1847)',
                )
                self.assertNotIn('REAL DATA', text)
                self.assertNotIn('REAL SESSION DATA', text)
                self.assertNotIn('LIVE DATA', text)

        receipt = (ROOT / 'docs/313-bind-verification-portal.html').read_text()
        self.assertIn('Sample Receipt — Not Verified', receipt)
        self.assertNotIn('Receipt VALID — Chain Intact', receipt)
        self.assertNotIn('Every receipt is signed with SLH-DSA', receipt)

    def test_compliance_and_vendor_demo_scores_are_not_presented_as_assessed(self):
        for relative in ('docs/S313-SSP-Dashboard.html', 'local_bundle/ssp.html'):
            text = (ROOT / relative).read_text()
            with self.subTest(page=relative):
                self.assertNotIn('~23%', text)
                self.assertNotIn('~40%', text)
                self.assertIn('Not assessed', text)
        for relative in ('docs/vendor-scorecard.html', 'local_bundle/vendor-scorecard.html'):
            text = (ROOT / relative).read_text()
            with self.subTest(page=relative):
                self.assertNotIn('#1 of 13', text)
                self.assertNotIn('96.2/100', text)
                self.assertIn('No independently sourced', text)

    def test_marketplace_and_cli_pages_do_not_claim_unavailable_services(self):
        for relative in ('marketplace/index.html', 'marketplace/analytics.html',
                         'local_bundle/marketplace.html',
                         'local_bundle/marketplace-analytics.html',
                         'local_bundle/marketplace-live.html'):
            text = (ROOT / relative).read_text()
            with self.subTest(page=relative):
                self.assertIn('role="note"', text)
                self.assertNotIn('247 verified plugins', text)
                self.assertNotIn('cosign-signed', text)
                self.assertNotIn('89.4k', text)
                self.assertNotIn('12,400 STARS', text)
        homepage = (ROOT / 'index.html').read_text()
        self.assertNotIn('shadow313 verify', homepage)
        self.assertIn('shadow313 temporal --verify', homepage)
        cli = (ROOT / 'shadow313/cli/main.py').read_text()
        self.assertIn('sub.add_parser("temporal"', cli)
        self.assertIn('p_temp.add_argument("--verify"', cli)

    def test_marketplace_demo_pages_do_not_claim_live_connections_or_metrics(self):
        public_live = (ROOT / "marketplace/analytics-live.html").read_text()
        bundle_live = (ROOT / "local_bundle/marketplace-live.html").read_text()
        bundle_analytics = (ROOT / "local_bundle/marketplace-analytics.html").read_text()
        marketplace = (ROOT / "marketplace/index.html").read_text()

        self.assertNotIn("136/265 techniques (51.4%)", marketplace)
        self.assertIn("not validated detection coverage", marketplace.lower())

        self.assertNotIn("live-stream", public_live)
        self.assertIn("demo-stream", public_live)
        self.assertNotIn("live-stream", bundle_live)
        self.assertIn("demo-stream", bundle_live)
        self.assertIn("DEMO MODE", bundle_live)
        self.assertNotIn(">● CONNECTED</span>", bundle_live)
        self.assertNotIn('class="badge bc">WEBSOCKET</span>', bundle_live)

        for sample_metric in (
            "68%",
            ">72</span>",
            ">48</span>",
            ">38</span>",
            ">32</span>",
            ">28</span>",
            ">25</span>",
        ):
            self.assertNotIn(sample_metric, bundle_analytics)
        self.assertIn("SAMPLE DATA", bundle_analytics)

    # ── Metric consistency gate ──────────────────────────────────────
    # COVERAGE_MAP in shadow313/v4/attack/attack_coverage.py is the
    # single source of truth for published ATT&CK coverage figures.
    # The API endpoint and site pages must derive from it; hardcoded
    # copies (the old 136/265 = 51.4% claim, whose own tactic table
    # summed to 45/61) must not return.

    def _coverage_stats(self):
        sys.path.insert(0, str(ROOT))
        from shadow313.v4.attack.attack_coverage import coverage_summary, get_stats
        return get_stats(), coverage_summary()

    def test_coverage_summary_headline_agrees_with_tactic_table(self):
        stats, summary = self._coverage_stats()
        self.assertEqual(summary['techniques_total'], stats['total'])
        self.assertEqual(summary['techniques_covered'], stats['covered'])
        self.assertEqual(
            summary['techniques_covered'],
            sum(c['covered'] for c in summary['tactics'].values()),
        )
        self.assertEqual(
            summary['techniques_total'],
            sum(c['total'] for c in summary['tactics'].values()),
        )
        self.assertEqual(
            summary['overall_pct'],
            round(summary['techniques_covered'] / summary['techniques_total'] * 100, 1),
        )
        self.assertEqual(
            summary['detected'],
            sum(c['detected'] for c in summary['tactics'].values()),
        )

    def test_api_coverage_endpoint_derives_from_coverage_map(self):
        for relative in ('shadow313/api/server.py', 'shadow313/api/__init__.py'):
            source = (ROOT / relative).read_text()
            with self.subTest(source=relative):
                self.assertIn('coverage_summary', source)
                for stale in ('51.4', '136', '265'):
                    self.assertNotIn(stale, source)

    def test_site_coverage_figures_match_computed_stats(self):
        stats, _ = self._coverage_stats()
        graph = (ROOT / 'docs/attck-coverage-graph.html').read_text()
        self.assertIn(f"{stats['detection_pct']:.1f}%", graph)
        self.assertIn(f"{stats['coverage_pct']:.1f}%", graph)
        self.assertIn(f"({stats['detected']}/{stats['total']})", graph)
        self.assertIn(f"({stats['covered']}/{stats['total']})", graph)
        entries = re.findall(
            r'\{name:"([^"]+)",detected:(\d+),total:(\d+)', graph)
        self.assertEqual(
            {name: (int(d), int(tot)) for name, d, tot in entries},
            {name: (c['detected'], c['total'])
             for name, c in stats['by_tactic'].items()},
        )

        matrix = (ROOT / 'docs/coverage_matrix.html').read_text()
        self.assertIn(f"{stats['covered']}/{stats['total']} COVERAGE-MAP RECORDS", matrix)
        rows = {}
        for row in re.findall(r'<tr[^>]*>(.*?)</tr>', matrix, re.S):
            cells = [re.sub(r'<[^>]+>', '', c).strip()
                     for c in re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)]
            if len(cells) == 4 and '/' in cells[2]:
                rows[cells[0]] = cells[2]
        self.assertEqual(
            rows,
            {name: f"{c['detected']}/{c['total']}"
             for name, c in stats['by_tactic'].items()},
        )

        expected = (f"{stats['detected']}/{stats['total']} detected or blocked "
                    f"({stats['detection_pct']:.1f}%)")
        for relative in ('docs/shadow313-nexus-architecture.html',
                         'local_bundle/architecture.html'):
            with self.subTest(page=relative):
                self.assertIn(expected, (ROOT / relative).read_text())

    def test_stale_coverage_and_count_claims_stay_banned(self):
        banned = (
            '51.4', '136/265', '136 of 265', '2084', '2,084', '278+',
            '29 active detectors', 'Active Detectors', '4,140',
            # HTML residual claims corrected 2026-12-18: stale counts,
            # unqualified PQC/HSM claims, pre-DW-1 wording, Vercel refs.
            '29 detectors', '100+ techniques', 'post-quantum secured',
            'zero data exfiltration', 'lives in an HSM', 'DW-1 liboqs',
            'proxy → liboqs', 'proxy→liboqs', 'Live Threat Data',
            '/_vercel/', '23% coverage',
            # Docs honesty sync 2026-12-18: unqualified FedRAMP/PQC/
            # compliance claims and stale counts withdrawn from
            # SSP/FedRAMP/SOC 2/CMMC/blog docs must not return.
            'exceeds High', 'FedRAMP Moderate Ready',
            'FIPS 203/204/205 fully deployed', '3PAO-verifiable',
            '2,071', 'closes this gap permanently',
            'already exceeds FedRAMP',
        )
        roots = [ROOT / d for d in
                 ('docs', 'local_bundle', 'marketplace', 'platform',
                  'tools', 'about', 'blog', 'pricing', 'ollama')]
        files = [p for r in roots for p in r.rglob('*')
                 if p.is_file() and p.suffix in ('.html', '.md', '')]
        files += [ROOT / 'index.html', ROOT / 'README.md']
        historical_pages = {
            ROOT / 'docs/S313-Nexus-Dashboard-v3.html',
            ROOT / 'docs/S313-SSP-Dashboard.html',
        }
        for path in files:
            if 'public-site' in path.parts or 'docs-archive' in path.parts:
                continue
            text = path.read_text(errors='ignore')
            if path == ROOT / 'docs/evidence-register.html':
                self.assertIn('Historical dashboard values preserved with context', text)
                self.assertIn('not current', text.lower())
                continue
            page_banned = [claim for claim in banned if not (claim == '2,071' and path in historical_pages)]
            for claim in page_banned:
                with self.subTest(page=str(path.relative_to(ROOT)), claim=claim):
                    self.assertNotIn(claim, text)

    def test_html_residual_crypto_claims_match_reality(self):
        # Post-DW-1 reality: real ML-DSA-65 in ledger/trust registry/
        # temporal binding; SLH-DSA simulated; no HSM (DW-2 open).
        blog = (ROOT / 'blog/sha3-bypass.html').read_text()
        self.assertIn('ML-DSA-65 Signature (FIPS 204)', blog)
        self.assertIn('no HSM is deployed yet (DW-2 open)', blog)
        self.assertNotIn('SLH-DSA signed', blog)
        self.assertNotIn('HSM-backed', blog)
        blog_index = (ROOT / 'blog/index.html').read_text()
        self.assertIn('SLH-DSA remains simulated', blog_index)
        # Blog honesty sync 2026-12-18: unlabelled CVE/product claims.
        self.assertIn('UNVERIFIED RESEARCH NOTE / DEMO', blog)
        self.assertIn('no verified SLH-DSA receipts', blog)
        self.assertNotIn('Burp Suite', blog)
        self.assertNotIn('Burp Suite', blog_index)
        bundle_blog = (ROOT / 'local_bundle/blog-sha3.html').read_text()
        self.assertIn('UNVERIFIED RESEARCH NOTE / DEMO', bundle_blog)
        self.assertNotIn('Burp Suite', bundle_blog)
        # Compliance docs: IR 8547 final dates + no authorization/
        # sponsor/3PAO, in SSP, roadmap, gap, CA, SOC 2, dashboard.
        for relative in ('docs/S313-SSP-2026-001.md',
                         'docs/FEDRAMP_HIGH_ROADMAP.md',
                         'docs/S313-GAP-ANALYSIS-2026-001.md',
                         'docs/cmmc_wave1/CA-Readiness-S313.md',
                         'docs/S313-SOC2-Type2-Readiness-Plan-2026.md',
                         'docs/S313-SSP-Dashboard.html',
                         'local_bundle/ssp.html',
                         'docs/compliance.html'):
            text = (ROOT / relative).read_text()
            with self.subTest(doc=relative):
                self.assertIn('IR 8547', text)
                self.assertIn('2035', text)
                self.assertIn('DW-2', text)

        shield = (ROOT / 'tools/sovereign-shield.html').read_text()
        self.assertIn('FIPS 203 ML-KEM · SIMULATED', shield)
        self.assertIn('FIPS 204 ML-DSA · REAL', shield)
        self.assertIn('FIPS 205 SLH-DSA · SIMULATED', shield)
        self.assertNotIn('Root of trust for 313-BIND receipts', shield)

        for stub in ('blue-team-soc', 'ghost-watch', 'identity-platform',
                     'plugin-studio', 'purple-team', 'quantum-lab',
                     'red-team', 'soar-builder', 'threat-predictor'):
            text = (ROOT / f'tools/{stub}.html').read_text()
            with self.subTest(stub=stub):
                self.assertIn('Reference / demo page', text)
                self.assertIn('SLH-DSA is simulated', text)
                self.assertNotIn('SLH-DSA + SHA3-512 + IPFS anchoring', text)

        for relative in ('docs/S313-Nexus-Dashboard-v3.html',
                         'docs/S313-SSP-Dashboard.html',
                         'docs/case-studies.html',
                         'docs/pqc-migration-graph.html'):
            text = (ROOT / relative).read_text()
            with self.subTest(page=relative):
                self.assertIn('DW-1', text)
                self.assertNotIn('liboqs', text)

    def test_builder_does_not_inject_global_reference_demo_notice(self):
        build = (ROOT / 'scripts/build-public-site.cjs').read_text()
        self.assertIn("relative.endsWith('.html')", build)
        self.assertNotIn('Reference / demo content.', build)
        self.assertIn('injectMeta', build)
        self.assertIn('addNoopener', build)
        evidence = (ROOT / 'docs/evidence-register.html').read_text()
        self.assertIn('Evidence Register', evidence)
        self.assertIn('5,316', evidence)
        self.assertIn('2,071', evidence)

    def test_internal_ai_stack_map_is_not_publicly_shipped(self):
        allowed = json.loads((ROOT / 'site/public-files.json').read_text())
        self.assertNotIn('docs/shadow313-ai-stack-map.html', allowed)
        self.assertTrue((ROOT / 'docs/shadow313-ai-stack-map.html').is_file())
        self.assertNotIn('/ai-stack', (ROOT / '_redirects').read_text())
        routes = json.loads((ROOT / 'site/routes.json').read_text())
        self.assertNotIn('/ai-stack', [item['source'] for item in routes['rewrites']])
        self.assertIn('/evidence', [item['source'] for item in routes['rewrites']])

    def test_retired_internal_and_legacy_checklist_pages_are_not_public(self):
        allowed = json.loads((ROOT / 'site/public-files.json').read_text())
        self.assertNotIn('docs/competitive-analysis.html', allowed)
        self.assertNotIn('docs/launch-checklist.html', allowed)
        self.assertTrue((ROOT / 'docs/competitive-analysis.html').is_file())
        self.assertTrue((ROOT / 'docs/launch-checklist.html').is_file())
        routes = json.loads((ROOT / 'site/routes.json').read_text())
        rewrites = {item['source']: item['destination'] for item in routes['rewrites']}
        self.assertEqual(rewrites['/compare'], '/docs/index.html')
        self.assertEqual(rewrites['/competitive-analysis'], '/docs/index.html')
        self.assertEqual(rewrites['/launch-checklist'], '/docs/quickstart.html')
        redirects = (ROOT / '_redirects').read_text()
        self.assertIn('/docs/launch-checklist.html /docs/quickstart.html 301', redirects)
        self.assertIn('/docs/competitive-analysis.html /docs/index.html 301', redirects)

    def test_sitemap_and_meta_generated_from_allowlist(self):
        # Sitemap must cover every shipped page except 404, and the build
        # must inject meta/OG/canonical + noopener so they cannot drift.
        import json as _json
        allowed = _json.loads((ROOT / 'site/public-files.json').read_text())
        html_pages = [p for p in allowed if p.endswith('.html')]
        sitemap = (ROOT / 'sitemap.xml').read_text()
        self.assertEqual(sitemap.count('<url>'), len(html_pages) - 1)
        self.assertNotIn('404', sitemap)
        build = (ROOT / 'scripts/build-public-site.cjs').read_text()
        for marker in ('sitemapXml', 'injectMeta', 'addNoopener',
                       'og:title', 'rel="canonical"', 'noopener noreferrer'):
            self.assertIn(marker, build)

    def test_coverage_map_modules_exist(self):
        sys.path.insert(0, str(ROOT))
        from shadow313.v4.attack.attack_coverage import COVERAGE_MAP
        module_files = {p.name for p in ROOT.rglob('*.py')
                        if '.git' not in p.parts and 'public-site' not in p.parts}
        for record in COVERAGE_MAP:
            for token in re.findall(r'[\w./-]+\.py', record.module):
                with self.subTest(technique=record.technique_id, module=token):
                    self.assertIn(token.split('/')[-1], module_files)

    def test_launch_checklist_avoids_unverified_prices_and_unsafe_install_commands(self):
        checklist = (ROOT / "docs/launch-checklist.html").read_text()
        self.assertNotIn("€3.29/mo", checklist)
        self.assertNotIn("€0.66/mo", checklist)
        self.assertNotIn("3614 GREEN", checklist)
        self.assertNotIn("158 routes", checklist)
        self.assertNotIn("bug bounty", checklist.lower())
        self.assertNotIn("--break-system-packages", checklist)
        self.assertIn("python3 -m venv .venv", checklist)
        self.assertIn("current CI run and commit", checklist)


if __name__ == '__main__':
    unittest.main()
