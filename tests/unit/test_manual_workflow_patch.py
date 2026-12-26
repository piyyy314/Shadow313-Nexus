"""Guard that repository CI validates Cloudflare Pages without deploying production."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_public_site_validation_workflow_does_not_deploy_production():
    workflow_path = ROOT / ".github/workflows/deploy.yml"
    source = workflow_path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"push", "pull_request"}
    assert set(workflow["jobs"]) == {"quality"}
    assert "wrangler pages deploy" not in source
    assert not (ROOT / "vercel.json").exists()
    assert not (ROOT / "api/index.js").exists()
    assert (ROOT / "functions/api/[[path]].js").is_file()
