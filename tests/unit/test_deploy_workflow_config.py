"""Configuration checks for the validation-only public-site workflow."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_public_site_workflow_has_no_hosting_credentials_or_deploy_jobs():
    path = ROOT / ".github/workflows/deploy.yml"
    source = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"push", "pull_request"}
    assert set(workflow["jobs"]) == {"quality"}
    assert "VERCEL_TOKEN" not in source
    assert "VERCEL_ORG_ID" not in source
    assert "vercel deploy" not in source


def test_public_site_workflow_runs_cloudflare_allowlist_and_provenance_checks():
    workflow = yaml.safe_load((ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["quality"]["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "node scripts/build-public-site.cjs --cloudflare-pages" in commands
    assert "tests/unit/test_delivery_provenance.py" in commands
    assert "public-site/api/index.js" in commands
    assert "public-site/vercel.json" in commands
    assert "test ! -e public-site/api/index.js" in commands
    assert "test ! -e public-site/vercel.json" in commands
    assert "functions/api/[[path]].js" in commands
