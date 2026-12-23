"""Guard against reintroducing the retired manual provider deployment workflow."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_manual_provider_deployment_is_not_part_of_active_workflow():
    workflow_path = ROOT / ".github/workflows/deploy.yml"
    source = workflow_path.read_text(encoding="utf-8")
    workflow = yaml.safe_load(source)
    triggers = workflow.get("on", workflow.get(True))
    assert "workflow_dispatch" not in triggers
    assert set(workflow["jobs"]) == {"quality"}
    assert "manual-vercel-workflow.patch" not in source
    assert not (ROOT / "docs/manual-vercel-workflow.patch").exists()
    assert "vercel deploy" not in source
