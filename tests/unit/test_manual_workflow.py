"""The public-site workflow validates artifacts but never deploys them."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_deploy_workflow_is_validation_only():
    path = ROOT / ".github/workflows/deploy.yml"
    source = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert "push" in triggers and "pull_request" in triggers
    assert "workflow_dispatch" not in triggers
    assert set(workflow["jobs"]) == {"quality"}
    assert "Cloudflare Pages deploy" not in source
    assert "CLOUDFLARE_API_TOKEN" not in source
    assert "Cloudflare Pages allowlist" in source
