"""The load runner must not report an aborted transaction as a success."""

from __future__ import annotations

import importlib.util
from typing import Any

from conftest import ROOT

spec = importlib.util.spec_from_file_location("load_run", ROOT / "load" / "run.py")
assert spec and spec.loader
load_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load_run)


def test_every_transaction_that_did_not_commit_or_conflict_is_a_failure() -> None:
    metrics: dict[str, Any] = {
        "iterations": {"count": 100},
        "http_reqs": {"count": 400, "rate": 6.0},
        "http_req_duration": {"p(95)": 12.34},
        "gk_transactions": {"count": 90, "rate": 1.5},
        # k6 stops a transaction at fail() (an HTTP or tool error) before this rate is written
        "gk_unexpected_verdict": {"passes": 0, "fails": 90},
        "gk_version_conflicts": {"count": 4},
    }
    assert load_run.result("Write", 50, metrics)["failed"] == 6
