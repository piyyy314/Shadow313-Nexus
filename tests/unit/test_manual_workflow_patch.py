"""Guard against adding a second hosting deployer to GitHub Actions."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_validation_workflow_does_not_publish_production():
    path = ROOT / ".github/workflows/deploy.yml"
    source = path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"push", "pull_request"}
    assert set(workflow["jobs"]) == {"quality"}
    assert "workflow_dispatch" not in triggers
    assert "VERCEL_TOKEN" not in source
    assert "vercel" not in source.lower()
    assert "wrangler pages deploy" not in source.lower()
