"""The demo output stays readable, and the telemetry step in DEMO.md prints what it says."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from conftest import DATABASE_URL, ROOT


def run_demo(tmp_path: Path, **extra: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GATEKEEPER_", "OTEL_"))}
    env |= {"DATABASE_URL": DATABASE_URL, "GATEKEEPER_TRACE_DIR": str(tmp_path), "PYTHONIOENCODING": "utf-8", **extra}
    return subprocess.run(
        [sys.executable, str(ROOT / "examples" / "demo.py")], env=env, capture_output=True, encoding="utf-8", check=True
    )


def test_demo_prints_no_log_lines(tmp_path: Path) -> None:
    done = run_demo(tmp_path)
    assert "SESSION_HALTED" in done.stdout
    assert "telemetry.py" not in done.stdout + done.stderr


def test_demo_prints_json_logs_and_spans_without_sql_when_asked(tmp_path: Path) -> None:
    done = run_demo(tmp_path, GATEKEEPER_OTEL="console", GATEKEEPER_LOG_FORMAT="json")
    assert '"logger": "mcp_gatekeeper.decision"' in done.stderr
    assert '"name": "gatekeeper.execute_sql"' in done.stderr
    assert "UPDATE accounts" not in done.stderr
