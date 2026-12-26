"""Retired tactical/intelligence demo surfaces stay out of the public product."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_retired_vsat_demo_files_are_not_published():
    allowlist = set(json.loads((ROOT / "site/public-files.json").read_text()))
    for relative in (
        "docs/vsat-tactical-suite.html",
        "docs/vsat-intelligence.html",
        "tools/vsat-tactical-suite.html",
        "docs/vsat/RF_Jamming_Analysis_2026-09-24.md",
        "docs/vsat/SIGINT_Eavesdropping_Report_2026.md",
    ):
        assert relative not in allowlist
        assert (ROOT / relative).is_file()


def test_retired_vsat_pages_are_not_published_or_routed():
    allowlist = set(json.loads((ROOT / "site/public-files.json").read_text()))
    routes = json.loads((ROOT / "site/routes.json").read_text())["rewrites"]
    assert "tools/vsat-tactical-suite.html" not in allowlist
    assert "docs/vsat-intelligence.html" not in allowlist
    assert all("vsat-tactical-suite.html" not in item["destination"] for item in routes)
    assert all("vsat-intelligence.html" not in item["destination"] for item in routes)
