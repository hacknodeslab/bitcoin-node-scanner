"""Regression tests for issue #18: src.web.main loads .env standalone.

Importing src.web.main raises RuntimeError at import time when WEB_API_KEY is
missing; load_dotenv must make it importable in a directory that only has an
.env file, with no shell-exported variables.
"""

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _import_web_main(cwd: Path) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for key in ("WEB_API_KEY", "DATABASE_URL", "ENABLE_API_DOCS", "FRONTEND_ORIGIN"):
        env.pop(key, None)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-c", "import src.web.main"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )


def test_web_main_loads_web_api_key_from_dotenv(tmp_path):
    (tmp_path / ".env").write_text("WEB_API_KEY=test-key\n")
    result = _import_web_main(tmp_path)
    assert result.returncode == 0, result.stderr


def test_web_main_fails_fast_without_key_anywhere(tmp_path):
    result = _import_web_main(tmp_path)
    assert result.returncode != 0
    assert "WEB_API_KEY" in result.stderr
