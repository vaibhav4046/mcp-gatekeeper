"""Characterisation of the static policy check: replay the committed differential corpus.

The corpus (cpp/tests/golden, built by tools/golden.py) records the decision for every case.
The C++ job compares the C++ port with a live Python run, so before this test a change in the
Python decisions was invisible. No database is needed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_gatekeeper.config import Policy
from mcp_gatekeeper.policy import check

GOLDEN = Path(__file__).resolve().parents[1] / "cpp" / "tests" / "golden"


def _jsonl(name: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (GOLDEN / name).read_text(encoding="utf-8").splitlines() if line]


def _stable(reason: str, rule_id: str | None) -> str:
    # sqlglot's parse-error text depends on the hash seed; the decision does not.
    return reason.split(":", 1)[0] if rule_id == "PARSE_ERROR" else reason


def test_policy_decisions_match_the_golden_corpus() -> None:
    policies = {k: Policy.model_validate(v) for k, v in json.loads((GOLDEN / "policies.json").read_text("utf-8")).items()}
    cases, expected = _jsonl("cases.jsonl"), _jsonl("expected.jsonl")
    assert len(cases) == len(expected) > 6000, "corpus is missing cases"

    changed = []
    for case, want in zip(cases, expected, strict=True):
        policy = policies[case["policy"]]
        got = check(case["sql"], policy, policy.roles[case["role"]], case["known"])
        now = (got.allowed, got.rule_id, _stable(got.reason, got.rule_id), got.is_write, got.is_ddl, sorted(got.tables))
        then = (
            want["allowed"],
            want["rule_id"],
            _stable(want["reason"], want["rule_id"]),
            want["is_write"],
            want["is_ddl"],
            want["tables"],
        )
        if now != then:
            changed.append((case["id"], case["role"], case["sql"], then, now))
    assert not changed, f"{len(changed)} decisions changed; first 5: {changed[:5]}"
