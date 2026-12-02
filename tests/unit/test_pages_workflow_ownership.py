from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def test_no_workflow_publishes_to_github_pages():
    for workflow in WORKFLOWS.glob("*.yml"):
        content = workflow.read_text(encoding="utf-8")
        assert "actions/deploy-pages" not in content, workflow.name
        assert "actions/upload-pages-artifact" not in content, workflow.name
        assert not re.search(r"(?m)^\\s*pages:\\s*write\\s*$", content), workflow.name
