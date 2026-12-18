"""Regression tests for scripts/download_geoip_dbs.sh.

Verifies that MAXMIND_LICENSE_KEY is passed to curl via stdin (--config -)
rather than process argv (/proc/<pid>/cmdline), rejects malformed keys that
could break curl config syntax, and propagates curl failures.
"""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DOWNLOAD_SH = REPO_ROOT / "scripts" / "download_geoip_dbs.sh"

CANARY_KEY = "CANARY_MAXMIND_LICENSE_KEY_9f8e7d6c"
EXPECTED_EDITIONS = ("GeoLite2-City", "GeoLite2-ASN", "GeoLite2-Country")


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def geoip_env(tmp_path: Path):
    """Isolated workspace copy of download_geoip_dbs.sh plus a curl shim."""
    work = tmp_path / "work"
    script_copy = work / "scripts" / "download_geoip_dbs.sh"
    script_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(DOWNLOAD_SH, script_copy)

    geoip_dir = tmp_path / "geoip_dbs"
    cmdline_log = tmp_path / "curl_cmdline.log"
    stdin_log = tmp_path / "curl_stdin.log"
    count_log = tmp_path / "curl_calls.log"
    stub_bin = tmp_path / "bin"

    curl_shim = """#!/usr/bin/env bash
set -euo pipefail

if [[ -r "/proc/$$/cmdline" ]]; then
  tr '\\0' ' ' < "/proc/$$/cmdline" >> "$CMDLINE_LOG"
  printf '\\n' >> "$CMDLINE_LOG"
else
  printf '%s\\n' "$0 $*" >> "$CMDLINE_LOG"
fi

printf 'call\\n' >> "$COUNT_LOG"

STDIN_CONTENT="$(cat)"
printf '%s\\n' "$STDIN_CONTENT" >> "$STDIN_LOG"

if [[ "${STUB_CURL_EXIT:-0}" != "0" ]]; then
  exit "$STUB_CURL_EXIT"
fi

OUT_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUT_FILE="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

EDITION="$(printf '%s' "$STDIN_CONTENT" | sed -n 's/.*edition_id=\\([^&"]*\\).*/\\1/p')"
if [[ -z "$EDITION" ]]; then
  EDITION="GeoLite2-Stub"
fi

STAGE_DIR="$(mktemp -d)"
mkdir -p "$STAGE_DIR/${EDITION}_20260101"
printf 'stub mmdb for %s\\n' "$EDITION" > "$STAGE_DIR/${EDITION}_20260101/${EDITION}.mmdb"
tar -czf "$OUT_FILE" -C "$STAGE_DIR" "${EDITION}_20260101"
rm -rf "$STAGE_DIR"
"""
    _write_executable(stub_bin / "curl", curl_shim)

    def run(license_key: str | None = CANARY_KEY, env_extra: dict[str, str] | None = None):
        env = os.environ.copy()
        env["PATH"] = f"{stub_bin}:{env['PATH']}"
        env["GEOIP_DB_DIR"] = str(geoip_dir)
        env["CMDLINE_LOG"] = str(cmdline_log)
        env["STDIN_LOG"] = str(stdin_log)
        env["COUNT_LOG"] = str(count_log)
        if license_key is None:
            env.pop("MAXMIND_LICENSE_KEY", None)
        else:
            env["MAXMIND_LICENSE_KEY"] = license_key
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["bash", str(script_copy)],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )

    return {
        "run": run,
        "geoip_dir": geoip_dir,
        "cmdline_log": cmdline_log,
        "stdin_log": stdin_log,
        "count_log": count_log,
    }


def test_license_key_passed_via_stdin_config_and_not_in_cmdline(geoip_env):
    result = geoip_env["run"](license_key=CANARY_KEY)
    assert result.returncode == 0, f"stdout={result.stdout}\nstderr={result.stderr}"

    calls = geoip_env["count_log"].read_text().splitlines()
    assert len(calls) == len(EXPECTED_EDITIONS)

    cmdline_text = geoip_env["cmdline_log"].read_text()
    assert CANARY_KEY not in cmdline_text
    assert "--config -" in cmdline_text

    stdin_text = geoip_env["stdin_log"].read_text()
    for edition in EXPECTED_EDITIONS:
        expected_line = (
            f'url = "https://download.maxmind.com/app/geoip_download'
            f'?edition_id={edition}&license_key={CANARY_KEY}&suffix=tar.gz"'
        )
        assert expected_line in stdin_text
        assert (geoip_env["geoip_dir"] / f"{edition}.mmdb").is_file()


def test_missing_license_key_exits_nonzero(geoip_env):
    result = geoip_env["run"](license_key=None)
    assert result.returncode != 0
    assert "MAXMIND_LICENSE_KEY is not set" in result.stdout
    assert not geoip_env["count_log"].exists()


@pytest.mark.parametrize(
    "bad_key",
    [
        "key with spaces",
        "key\twith\ttab",
        "key\nwith\nnewline",
        "key\rwith\rcr",
        'key"with"quotes',
        "key'with'singlequotes",
        r"key\with\backslash",
        "key\x01withcontrol",
        "key\x1fwithcontrol",
        "key\x7fwithdel",
    ],
)
def test_rejects_malformed_license_key_before_invoking_curl(geoip_env, bad_key):
    result = geoip_env["run"](license_key=bad_key)
    assert result.returncode != 0
    assert "invalid characters" in result.stderr
    assert bad_key not in result.stderr
    assert not geoip_env["count_log"].exists()


def test_propagates_curl_http_failure(geoip_env):
    result = geoip_env["run"](license_key=CANARY_KEY, env_extra={"STUB_CURL_EXIT": "22"})
    assert result.returncode == 22
    assert CANARY_KEY not in geoip_env["cmdline_log"].read_text()
