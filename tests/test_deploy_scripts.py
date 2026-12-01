"""Tests for scripts/ci-deploy-command.sh and scripts/deploy.sh.

Both run as subprocesses against a temporary git repo: no host services,
Shodan credits or the real checkout are touched. External commands deploy.sh
calls (pip, alembic, pnpm, sudo, rsync, curl) are replaced by stubs on PATH.
"""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_DEPLOY = REPO_ROOT / "scripts" / "ci-deploy-command.sh"
DEPLOY_SH = REPO_ROOT / "scripts" / "deploy.sh"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "tests",
    "GIT_AUTHOR_EMAIL": "tests@example.com",
    "GIT_COMMITTER_NAME": "tests",
    "GIT_COMMITTER_EMAIL": "tests@example.com",
}


def _write(path, content, executable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _git(cwd, *args):
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        env={**os.environ, **GIT_ENV},
        capture_output=True,
    )


@pytest.fixture
def work_repo(tmp_path):
    """A work repo cloned from a local 'origin', with the scripts copied in."""
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-b", "main")
    _write(origin / "file.txt", "one\n")
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c1")

    work = tmp_path / "work"
    _git(tmp_path, "clone", str(origin), str(work))

    scripts = work / "scripts"
    scripts.mkdir()
    shutil.copy(CI_DEPLOY, scripts / "ci-deploy-command.sh")
    shutil.copy(DEPLOY_SH, scripts / "deploy.sh")

    _write(work / ".env", "WEB_API_KEY=test-key\n")
    _write(work / "requirements.txt", "")
    (work / "frontend").mkdir()
    for tool in ("python", "pip", "alembic"):
        _write(work / "venv" / "bin" / tool, "#!/bin/sh\nexit 0\n", executable=True)
    return work


@pytest.fixture
def stubbin(tmp_path):
    """Stub binaries for everything deploy.sh calls outside git."""
    bin_dir = tmp_path / "bin"
    stubs = {
        "sudo": "#!/bin/sh\nexit 0\n",
        "rsync": "#!/bin/sh\nexit 0\n",
        "pnpm": (
            "#!/bin/sh\n"
            'if [ "$1" = "build" ]; then mkdir -p .next/standalone .next/static; fi\n'
            "exit 0\n"
        ),
        "curl": '#!/bin/sh\n[ "$STUB_CURL_FAIL" = "1" ] && exit 1\nexit 0\n',
    }
    for name, body in stubs.items():
        _write(bin_dir / name, body, executable=True)
    return bin_dir


@pytest.fixture
def runner(work_repo, stubbin, tmp_path):
    """Run a script with stubs on PATH and FRONTEND_RUNTIME_DIR redirected."""

    def run(script, args=(), env_extra=None, drop_env=()):
        env = os.environ.copy()
        env["PATH"] = f"{stubbin}:{env['PATH']}"
        env["FRONTEND_RUNTIME_DIR"] = str(tmp_path / "frontend-runtime")
        for key in drop_env:
            env.pop(key, None)
        env.update(env_extra or {})
        return subprocess.run(
            ["bash", str(script), *args],
            cwd=work_repo,
            env=env,
            capture_output=True,
            text=True,
        )

    return run


def _stub_deploy_sh(work_repo):
    """Replace deploy.sh with a stub that only reports EXPECTED_SHA."""
    _write(
        work_repo / "scripts" / "deploy.sh",
        "#!/bin/sh\necho \"EXPECTED_SHA=${EXPECTED_SHA-}\"\nexit 0\n",
        executable=True,
    )


SHA40 = "a" * 40


# --- ci-deploy-command.sh ----------------------------------------------------


def test_status_without_marker_fails(work_repo, runner):
    result = runner(work_repo / "scripts" / "ci-deploy-command.sh", env_extra={"SSH_ORIGINAL_COMMAND": "status"})
    assert result.returncode != 0
    assert "no deploy recorded" in result.stderr


def test_status_prints_marker(work_repo, runner):
    _write(work_repo / ".deployed-sha", SHA40 + "\n")
    result = runner(work_repo / "scripts" / "ci-deploy-command.sh", env_extra={"SSH_ORIGINAL_COMMAND": "status"})
    assert result.returncode == 0
    assert result.stdout.strip() == SHA40


def test_rejects_arbitrary_command(work_repo, runner, tmp_path):
    canary = tmp_path / "canary"
    result = runner(
        work_repo / "scripts" / "ci-deploy-command.sh",
        env_extra={"SSH_ORIGINAL_COMMAND": f"touch {canary}"},
    )
    assert result.returncode == 2
    assert not canary.exists()


def test_rejects_missing_command(work_repo, runner):
    result = runner(
        work_repo / "scripts" / "ci-deploy-command.sh",
        drop_env=("SSH_ORIGINAL_COMMAND",),
    )
    assert result.returncode == 2


def test_deploy_without_sha(work_repo, runner):
    _stub_deploy_sh(work_repo)
    result = runner(work_repo / "scripts" / "ci-deploy-command.sh", env_extra={"SSH_ORIGINAL_COMMAND": "deploy"})
    assert result.returncode == 0
    assert result.stdout.strip() == "EXPECTED_SHA="


def test_deploy_with_sha(work_repo, runner):
    _stub_deploy_sh(work_repo)
    result = runner(
        work_repo / "scripts" / "ci-deploy-command.sh",
        env_extra={"SSH_ORIGINAL_COMMAND": f"deploy {SHA40}"},
    )
    assert result.returncode == 0
    assert result.stdout.strip() == f"EXPECTED_SHA={SHA40}"


@pytest.mark.parametrize("bad", ["deploy abc", f"deploy {SHA40} extra", f"deploy {SHA40.upper()}"])
def test_deploy_rejects_malformed_sha(work_repo, runner, bad):
    result = runner(work_repo / "scripts" / "ci-deploy-command.sh", env_extra={"SSH_ORIGINAL_COMMAND": bad})
    assert result.returncode == 2


# --- deploy.sh ----------------------------------------------------------------


def test_clean_deploy_writes_marker(work_repo, runner):
    result = runner(work_repo / "scripts" / "deploy.sh")
    assert result.returncode == 0, result.stderr
    head = subprocess.run(
        ["git", "-C", str(work_repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert (work_repo / ".deployed-sha").read_text().strip() == head


def test_dirty_tree_refuses_pull(work_repo, runner):
    (work_repo / "file.txt").write_text("one\nhand edit\n")
    result = runner(work_repo / "scripts" / "deploy.sh")
    assert result.returncode != 0
    assert "file.txt" in result.stderr
    assert "refusing to pull" in result.stderr
    assert not (work_repo / ".deployed-sha").exists()
    assert (work_repo / "file.txt").read_text() == "one\nhand edit\n"


def test_no_pull_deploys_dirty_tree(work_repo, runner):
    (work_repo / "file.txt").write_text("one\nhand edit\n")
    result = runner(work_repo / "scripts" / "deploy.sh", args=("--no-pull",))
    assert result.returncode == 0, result.stderr
    assert (work_repo / ".deployed-sha").exists()
    assert (work_repo / "file.txt").read_text() == "one\nhand edit\n"


def test_expected_sha_fast_forwards(work_repo, runner):
    """CI deploys exactly the tested commit, even if origin/main moved past it."""
    origin = work_repo.parent / "origin"
    _write(origin / "file.txt", "two\n")
    _git(origin, "add", ".")
    _git(origin, "commit", "-m", "c2")
    c2 = subprocess.run(
        ["git", "-C", str(origin), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    result = runner(work_repo / "scripts" / "deploy.sh", env_extra={"EXPECTED_SHA": c2})
    assert result.returncode == 0, result.stderr
    head = subprocess.run(
        ["git", "-C", str(work_repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert head == c2


def test_expected_sha_rejects_non_fast_forward(work_repo, runner):
    """An unreachable EXPECTED_SHA refuses the deploy (never an untested commit)."""
    result = runner(work_repo / "scripts" / "deploy.sh", env_extra={"EXPECTED_SHA": "0" * 40})
    assert result.returncode != 0
    assert "not a fast-forward" in result.stderr
    assert not (work_repo / ".deployed-sha").exists()


def test_marker_not_written_on_partial_deploy(work_repo, runner):
    """--backend-only must not record a full deploy (frontend could lag behind)."""
    result = runner(work_repo / "scripts" / "deploy.sh", args=("--backend-only",))
    assert result.returncode == 0, result.stderr
    assert "partial deploy" in result.stdout
    assert not (work_repo / ".deployed-sha").exists()


def test_marker_not_written_when_smoke_test_fails(work_repo, runner):
    result = runner(work_repo / "scripts" / "deploy.sh", env_extra={"STUB_CURL_FAIL": "1"})
    assert result.returncode != 0
    assert not (work_repo / ".deployed-sha").exists()
