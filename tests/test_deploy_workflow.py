"""Test for the docs-only path matcher used by .github/workflows/deploy.yml.

The workflow skips the automatic deploy when every changed path between the
recorded deploy and the target commit matches docs/**, openspec/** or *.md.
The pattern is read from the workflow file itself, so this test fails if
someone edits one copy without the other.
"""

import re
import subprocess
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "deploy.yml"


def _pattern_from_workflow() -> str:
    match = re.search(r"grep -vE '([^']+)'", WORKFLOW.read_text())
    assert match, "docs-only grep -vE pattern not found in deploy.yml"
    return match.group(1)


PATTERN = _pattern_from_workflow()


def non_docs(diff_output: str) -> str:
    """Mirror of the workflow's grep -vE pipeline."""
    result = subprocess.run(
        ["grep", "-vE", PATTERN],
        input=diff_output,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@pytest.mark.parametrize(
    "diff_output",
    [
        "docs/deploy-frodo.md\nopenspec/changes/x/proposal.md\nREADME.md\n",
        "docs/a.md\nopenspec/specs/web-api/spec.md\n",  # docs/ and openspec/ at any depth
        "frontend/docs/guide.md\nCHANGELOG.md\n",  # *.md anywhere counts as docs
        "",  # nothing changed (e.g. marker == target)
    ],
)
def test_docs_only_diffs_are_skipped(diff_output):
    assert non_docs(diff_output) == ""


@pytest.mark.parametrize(
    "diff_output,expected",
    [
        ("src/scanner.py\nREADME.md\n", "src/scanner.py"),
        ("frontend/app/page.tsx\n", "frontend/app/page.tsx"),
        (".github/workflows/ci.yml\ndocs/deploy-frodo.md\n", ".github/workflows/ci.yml"),
        ("scripts/deploy.sh\nopenspec/changes/x/tasks.md\n", "scripts/deploy.sh"),
        ("docs.md.bak\n", "docs.md.bak"),  # not a .md suffix
        ("documentation/readme.mdx\n", "documentation/readme.mdx"),
    ],
)
def test_code_diffs_trigger_deploy(diff_output, expected):
    assert non_docs(diff_output) == expected
