"""Public-site navigation, documentation boundaries, and demo claims."""

import json
import re
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
FOLDERS = ("docs", "platform", "pricing", "tools", "about", "blog", "marketplace")


def pages():
    public_files = json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8"))
    return [
        ROOT / relative
        for relative in public_files
        if relative.endswith(".html") and relative not in {"index.html", "404.html"}
    ]


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.links = []
        self.primary = 0
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "nav" and attrs.get("id") == "site-nav":
            self.primary += 1
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])


class SiteNavigationTests(unittest.TestCase):
    def test_html_pages_do_not_publish_fixed_test_scores(self):
        fixed_score = re.compile(
            r"\b\d[\d,]*(?:\s*/\s*\d[\d,]*)?\s*\+?\s*tests?\s+"
            r"(?:GREEN|passing|passed|included|all passing)\b",
            re.IGNORECASE,
        )
        # Only enforce current public output. Rescued historical dashboards and
        # the restricted evidence register are preserved source records, not
        # current public claims and must not be rewritten to satisfy this check.
        public_files = json.loads((ROOT / "site/public-files.json").read_text())
        for relative in public_files:
            if not relative.endswith(".html"):
                continue
            path = ROOT / relative
            content = path.read_text()
            with self.subTest(page=relative):
                self.assertIsNone(fixed_score.search(content))
                self.assertNotRegex(content, r"tests_passing\s*:\s*[\d,]+")

    def test_dashboard_export_scripts_are_valid_javascript(self):
        dashboard_pages = (ROOT / "docs/shiatoali-console.html",)
        script_pattern = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
        for path in dashboard_pages:
            content = path.read_text()
            scripts = [
                code
                for attrs, code in script_pattern.findall(content)
                if code.strip() and not re.search(r'type=["\']application/json', attrs, re.I)
            ]
            self.assertTrue(scripts, path)
            for index, code in enumerate(scripts):
                result = subprocess.run(
                    ["node", "--check", "-"],
                    input=code,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, f"{path}:{index}: {result.stderr}")

    def test_shiatoali_console_uses_authenticated_api_without_persisting_key(self):
        content = (ROOT / "docs/shiatoali-console.html").read_text()
        for endpoint in (
            "/api/shiatoali/health",
            "/api/shiatoali/events",
            "/api/shiatoali/alerts",
            "/api/shiatoali/cases",
        ):
            with self.subTest(endpoint=endpoint):
                self.assertIn(endpoint, content)
        self.assertIn('"X-API-Key":apiKey', content)
        self.assertIn('credentials:"omit"', content)
        self.assertNotIn("localStorage", content)
        self.assertNotIn("sessionStorage", content)

    def test_one_shared_primary_nav_without_injected_menus(self):
        for path in pages():
            with self.subTest(page=path.name):
                content = path.read_text()
                page = Page(content)
                self.assertEqual(page.primary, 1)
                visible = (
                    content.split("<script", 1)[0]
                    if path.name == "shadow313-file-portal.html"
                    else content
                )
                self.assertNotIn('id="s313-nav"', visible)
                self.assertNotIn('id="nav-clock"', visible)

    def test_docs_and_dashboard_directory_are_separate(self):
        docs = (ROOT / "docs/index.html").read_text()
        self.assertIn("<h1>Documentation</h1>", docs)
        links = Page(docs).links
        for route in (
            "/docs/install",
            "/docs/quickstart",
            "/docs/api",
            "/docs/modules",
            "/dashboards",
        ):
            self.assertIn(route, links)
        self.assertNotIn("LIVE DASHBOARDS", docs)
        self.assertIn(
            "BROWSER-SIDE DASHBOARD DEMONSTRATIONS", (ROOT / "docs/dashboards.html").read_text()
        )

    def test_cloudflare_route_manifest_points_only_to_public_files(self):
        routes = json.loads((ROOT / "site/routes.json").read_text())
        allowlist = set(json.loads((ROOT / "site/public-files.json").read_text()))
        for rule in routes["rewrites"]:
            destination = rule["destination"].lstrip("/")
            with self.subTest(source=rule["source"]):
                self.assertIn(destination, allowlist)
                self.assertTrue((ROOT / destination).is_file())

    def test_public_allowlist_excludes_internal_material(self):
        allowlist = set(json.loads((ROOT / "site/public-files.json").read_text()))
        removed = (
            "docs/S313-SSP-Dashboard.html",
            "docs/shadow313-nexus-architecture.html",
            "docs/shadow313-ai-stack-map.html",
            "docs/live-operations.html",
            "docs/security-gap-analysis.html",
            "docs/vsat-intelligence.html",
            "docs/vsat-tactical-suite.html",
            "docs/ghost-watch-threatmap.html",
            "docs/project-roadmap.html",
            "docs/module-design-doc.html",
            "docs/shadow313-nexus-dashboard.html",
            "docs/S313-Nexus-Dashboard-v3.html",
            "docs/s313-command-center-v6.html",
            "docs/technical-deep-dive.html",
            "docs/ghost-watch-c2.html",
        )
        for relative in removed:
            with self.subTest(path=relative):
                self.assertNotIn(relative, allowlist)
                self.assertTrue((ROOT / relative).is_file())

    def test_public_readme_describes_product_not_private_operations(self):
        content = (ROOT / "README.md").read_text()
        for heading in (
            "Features",
            "Installation",
            "Usage",
            "Tools by generation",
            "Responsible use",
            "Contributing",
        ):
            self.assertIn(heading, content)
        for private_term in (
            "Hosting architecture",
            "Deployment status",
            "infra/hetzner",
            "Vercel",
            "Hetzner",
            "Ottawa, ON",
            "Cloudflare",
        ):
            self.assertNotIn(private_term, content)

    def test_links_do_not_send_visitors_to_github_pages(self):
        for path in pages() + [ROOT / "index.html", ROOT / "sentinelos/index.html"]:
            for href in Page(path.read_text()).links:
                self.assertNotEqual(urlsplit(href).hostname, "piyyy314.github.io")

    def test_portal_download_payload_is_data_not_nested_page_markup(self):
        content = (ROOT / "docs/shadow313-file-portal.html").read_text()
        payload = re.search(
            r'<script id="download-files" type="application/json">(.*?)</script>', content, re.S
        )
        self.assertIsNotNone(payload)
        self.assertNotIn("<", payload[1])
        files = json.loads(payload[1])
        self.assertEqual(len(files), 11)
        for filename, embedded in files.items():
            self.assertEqual(embedded, (ROOT / "docs" / filename).read_text())

    def test_navigation_template_is_current(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/render-site-nav.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sentinelos_router_only_intercepts_app_tabs(self):
        content = (ROOT / "sentinelos/js/app.js").read_text()
        self.assertIn("querySelectorAll('.nav-item[data-view]')", content)

    def test_shared_css_is_scoped_and_mobile_navigation_is_available(self):
        css = (ROOT / "assets/site-nav.css").read_text()
        self.assertIn("#site-nav", css)
        self.assertIn("flex-wrap: wrap", css)
        self.assertNotIn("display: none", css)

    def test_install_guides_use_current_reproducible_setup(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn('python -m pip install -e ".[dev]"', readme)
        for relative in ("CONTRIBUTING.md", "docs/install.html"):
            content = (ROOT / relative).read_text()
            with self.subTest(guide=relative):
                self.assertIn("python -m pip install -e", content)
                self.assertNotIn("--ignore=tests/integration", content)

    def test_public_demo_pages_disclose_unverified_capabilities(self):
        aegis = (ROOT / "docs/aegis_nexus.html").read_text()
        self.assertIn("SIMULATION / REFERENCE DATA ONLY", aegis)
        self.assertIn("No satellite, ground-station", aegis)
        self.assertIn("synthetic examples", aegis)
        ghost_watch = (ROOT / "docs/ghost-watch.html").read_text()
        self.assertIn("STATIC DEMONSTRATION ONLY", ghost_watch)
        self.assertIn("No live threat map", ghost_watch)

    def test_internal_documents_and_private_agent_prompts_are_absent(self):
        public_files = set(
            json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8"))
        )
        removed = (
            "docs/shadow313-nexus-dashboard.html",
            "docs/S313-Nexus-Dashboard-v3.html",
            "docs/s313-command-center-v6.html",
            "docs/technical-deep-dive.html",
            "docs/ghost-watch-c2.html",
            "docs/S313-SSP-2026-001.md",
            "docs/S313-GAP-ANALYSIS-2026-001.md",
            "docs/cmmc_wave1/CA-Readiness-S313.md",
            "docs/REPOSITORY_STRUCTURE.md",
            "docs/architecture/repository-map.md",
            "docs/operations/VAULT_OIDC_ROTATION.md",
            "docs/identity/identity-platform-blueprint.md",
            "docs/vsat/SIGINT_Eavesdropping_Report_2026.md",
            "infra/hetzner/provision.sh",
            ".goals/fix-repo-tests/goal.md",
        )
        for relative in removed:
            with self.subTest(path=relative):
                self.assertNotIn(relative, public_files)
                self.assertTrue((ROOT / relative).is_file())

        self.assertTrue((ROOT / ".github/copilot-instructions.md").is_file())
        self.assertTrue((ROOT / ".github/agents/shadow313-auditor.agent.md").is_file())
        self.assertTrue((ROOT / "skills/shadow313-nexus-engineer/SKILL.md").is_file())
        for guidance in (
            ROOT / ".github/copilot-instructions.md",
            ROOT / ".github/agents/shadow313-auditor.agent.md",
        ):
            self.assertNotIn(
                "docs/prompts/SHADOW313_MASTER_ACCOUNT_AUDIT.md",
                guidance.read_text(encoding="utf-8"),
            )

    def test_copilot_agent_controls_remain_without_private_layout_docs(self):
        copilot = ROOT / ".github/copilot-instructions.md"
        auditor = ROOT / ".github/agents/shadow313-auditor.agent.md"
        skill = ROOT / "skills/shadow313-nexus-engineer/SKILL.md"
        self.assertTrue(copilot.is_file())
        self.assertTrue(auditor.is_file())
        self.assertTrue(skill.is_file())
        for path in (copilot, auditor, skill):
            content = path.read_text()
            self.assertNotIn("docs/prompts/SHADOW313_MASTER_ACCOUNT_AUDIT.md", content)
            self.assertNotIn("references/repository-map.md", content)
        repository_map = ROOT / "skills/shadow313-nexus-engineer/references/repository-map.md"
        self.assertTrue(repository_map.is_file())
        public_files = json.loads((ROOT / "site/public-files.json").read_text(encoding="utf-8"))
        self.assertNotIn(
            "skills/shadow313-nexus-engineer/references/repository-map.md", public_files
        )

    def _coverage_stats(self):
        sys.path.insert(0, str(ROOT))
        from shadow313.v4.attack.attack_coverage import coverage_summary, get_stats

        return get_stats(), coverage_summary()

    def test_coverage_summary_agrees_with_tactic_totals(self):
        stats, summary = self._coverage_stats()
        self.assertEqual(summary["techniques_total"], stats["total"])
        self.assertEqual(summary["techniques_covered"], stats["covered"])
        self.assertEqual(
            summary["techniques_covered"],
            sum(item["covered"] for item in summary["tactics"].values()),
        )
        self.assertEqual(
            summary["techniques_total"], sum(item["total"] for item in summary["tactics"].values())
        )
        self.assertEqual(
            summary["overall_pct"],
            round(summary["techniques_covered"] / summary["techniques_total"] * 100, 1),
        )
        self.assertEqual(
            summary["detected"], sum(item["detected"] for item in summary["tactics"].values())
        )

    def test_api_coverage_endpoint_uses_computed_summary(self):
        for relative in ("shadow313/api/server.py", "shadow313/api/__init__.py"):
            source = (ROOT / relative).read_text()
            with self.subTest(source=relative):
                self.assertIn("coverage_summary", source)
                for stale in ("51.4", "136", "265"):
                    self.assertNotIn(stale, source)

    def test_public_coverage_graph_matches_computed_stats(self):
        stats, _ = self._coverage_stats()
        graph = (ROOT / "docs/attck-coverage-graph.html").read_text()
        self.assertIn(f"{stats['detection_pct']:.1f}%", graph)
        self.assertIn(f"{stats['coverage_pct']:.1f}%", graph)
        self.assertIn(f"({stats['detected']}/{stats['total']})", graph)
        self.assertIn(f"({stats['covered']}/{stats['total']})", graph)
        entries = re.findall(r'\{name:"([^"]+)",detected:(\d+),total:(\d+)', graph)
        self.assertEqual(
            {name: (int(detected), int(total)) for name, detected, total in entries},
            {name: (item["detected"], item["total"]) for name, item in stats["by_tactic"].items()},
        )

    def test_sitemap_and_meta_are_generated_from_public_allowlist(self):
        allowlist = json.loads((ROOT / "site/public-files.json").read_text())
        html_pages = [path for path in allowlist if path.endswith(".html")]
        sitemap = (ROOT / "sitemap.xml").read_text()
        self.assertEqual(sitemap.count("<url>"), len(html_pages) - 1)
        self.assertNotIn("404", sitemap)
        build = (ROOT / "scripts/build-public-site.cjs").read_text()
        for marker in (
            "sitemapXml",
            "injectMeta",
            "addNoopener",
            "og:title",
            'rel="canonical"',
            "noopener noreferrer",
        ):
            self.assertIn(marker, build)

    def test_demo_notice_is_injected_into_shipped_html(self):
        build = (ROOT / "scripts/build-public-site.cjs").read_text()
        self.assertIn("relative.endsWith('.html')", build)
        self.assertIn("injectMeta", build)
        self.assertIn("addNoopener", build)

    def test_coverage_map_modules_exist(self):
        sys.path.insert(0, str(ROOT))
        from shadow313.v4.attack.attack_coverage import COVERAGE_MAP

        module_files = {
            path.name
            for path in ROOT.rglob("*.py")
            if ".git" not in path.parts and "public-site" not in path.parts
        }
        for record in COVERAGE_MAP:
            for token in re.findall(r"[\\w./-]+\\.py", record.module):
                with self.subTest(technique=record.technique_id, module=token):
                    self.assertIn(token.split("/")[-1], module_files)

    def test_no_retired_internal_routes_remain(self):
        route_text = (ROOT / "_redirects").read_text()
        for target in (
            "/ssp",
            "/architecture",
            "/ai-stack",
            "/threat-board",
            "/coverage_matrix",
            "/vsat-intelligence",
            "/vsat-tactical-suite",
        ):
            with self.subTest(route=target):
                self.assertNotRegex(route_text, rf"^{re.escape(target)}\s")
        self.assertNotIn("docs/S313-SSP-Dashboard.html", route_text)
        self.assertNotIn("docs/shadow313-nexus-dashboard.html", route_text)
        self.assertNotIn("docs/S313-Nexus-Dashboard-v3.html", route_text)
        self.assertNotIn("docs/s313-command-center-v6.html", route_text)
        self.assertNotIn("docs/technical-deep-dive.html", route_text)
        self.assertNotIn("docs/ghost-watch-c2.html", route_text)


if __name__ == "__main__":
    unittest.main()
