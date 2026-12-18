"""Static validation tests for sudoers templates under scripts/sudoers.d/."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SUDOERS_DIR = REPO_ROOT / "scripts" / "sudoers.d"
SUDOERS_FILES = sorted(p for p in SUDOERS_DIR.iterdir() if p.is_file())


def _find_visudo() -> str | None:
    search_path = os.pathsep.join(
        part for part in (os.environ.get("PATH", ""), "/usr/sbin", "/sbin") if part
    )
    return shutil.which("visudo", path=search_path)


def _rule_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_expected_sudoers_templates_exist():
    names = {p.name for p in SUDOERS_FILES}
    assert {"bitcoin-scanner", "bitcoin-scanner-frontend"}.issubset(names)


@pytest.mark.parametrize("sudoers_file", SUDOERS_FILES, ids=lambda p: p.name)
def test_sudoers_syntax_valid_with_visudo(sudoers_file: Path):
    visudo = _find_visudo()
    if visudo is None:
        pytest.skip("visudo is not installed in this environment")

    result = subprocess.run(
        [visudo, "-cf", str(sudoers_file)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"visudo -cf failed for {sudoers_file.name}:\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )


@pytest.mark.parametrize("sudoers_file", SUDOERS_FILES, ids=lambda p: p.name)
def test_sudoers_rules_require_noexec_and_forbid_systemctl_status(sudoers_file: Path):
    rules = _rule_lines(sudoers_file)
    assert rules, f"{sudoers_file.name} has no active sudoers rules"

    for line in rules:
        if "NOPASSWD:" in line:
            assert "NOEXEC:" in line, (
                f"{sudoers_file.name} grants NOPASSWD without NOEXEC: {line}"
            )
        assert not re.search(r"\bsystemctl\s+status\b", line), (
            f"{sudoers_file.name} must not grant systemctl status (pager shell escape risk): {line}"
        )


def test_sudoers_retain_required_deploy_commands():
    main_rules = "\n".join(_rule_lines(SUDOERS_DIR / "bitcoin-scanner"))
    for cmd in (
        "/bin/systemctl restart bitcoin-scanner",
        "/bin/systemctl is-active bitcoin-scanner",
        "/bin/systemctl restart bitcoin-scanner-frontend",
        "/bin/systemctl is-active bitcoin-scanner-frontend",
        "/bin/systemctl daemon-reload",
        "/bin/systemctl reload nginx",
        "/usr/sbin/nginx -t",
    ):
        assert cmd in main_rules

    frontend_rules = "\n".join(_rule_lines(SUDOERS_DIR / "bitcoin-scanner-frontend"))
    for cmd in (
        "/bin/systemctl restart bitcoin-scanner-frontend",
        "/bin/systemctl is-active bitcoin-scanner-frontend",
    ):
        assert cmd in frontend_rules
