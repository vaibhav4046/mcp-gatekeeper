"""Snapshot tests: the verdict sequence and the audit trace of one scenario per behaviour.

Volatile values (ids, times, latencies, hashes) are normalised; everything else must not change
without a reviewed snapshot update. Together the scenarios produce every Verdict.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import begin, reset_schema
from snapshot import assert_snapshot

from mcp_gatekeeper import Gatekeeper, Result, Settings, Verdict
from mcp_gatekeeper.audit import verify_trace

VOLATILE = {"ts", "latency_ms", "db_ms", "entry_hash", "prev_hash", "hmac"}

Step = Callable[..., Awaitable[Result]]
Scenario = Callable[[Gatekeeper, Step], Awaitable[None]]


async def _lifecycle(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    await step(gk.execute_sql(sid, "SELECT id, balance, version FROM accounts WHERE id = 1"))
    await step(gk.execute_sql(sid, "UPDATE accounts SET balance = balance - 10 WHERE id = 1", 1))
    await step(gk.commit_session(sid))
    await step(gk.rollback_session(sid))


async def _policy_blocks_then_partial_failure(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    await step(gk.execute_sql(sid, "DELETE FROM orders"))
    await step(gk.execute_sql(sid, "SELECT value FROM system_secrets"))
    await step(gk.commit_session(sid))


async def _breaker(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    for _ in range(3):
        await step(gk.execute_sql(sid, "DROP TABLE accounts"))
    await step(gk.execute_sql(sid, "SELECT 1 AS one"))
    await step(gk.commit_session(sid))


async def _conflict(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    await step(gk.execute_sql(sid, "UPDATE accounts SET balance = 1 WHERE id = 2", 99))
    await step(gk.execute_sql(sid, "SELECT 1 AS one"))
    await step(gk.rollback_session(sid))


async def _invariant_and_db_error(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    await step(gk.execute_sql(sid, "UPDATE accounts SET balance = -5 WHERE id = 3", 1))
    await step(gk.rollback_session(sid))
    await step(gk.execute_sql(sid, "SELECT balanse FROM accounts"))


async def _unknown_identities(gk: Gatekeeper, step: Step) -> None:
    await step(gk.begin_session("nobody"))
    await step(gk.execute_sql("0" * 32, "SELECT 1"))
    await step(gk.commit_session("0" * 32))


async def _secrets_are_redacted(gk: Gatekeeper, step: Step) -> None:
    sid = await begin(gk)
    await step(gk.execute_sql(sid, "INSERT INTO orders (account_id, amount, status) VALUES (1, 5, 'mail a.b@corp.io')"))
    await step(gk.commit_session(sid))


SCENARIOS: dict[str, Scenario] = {
    "lifecycle": _lifecycle,
    "policy_blocks_then_partial_failure": _policy_blocks_then_partial_failure,
    "breaker": _breaker,
    "conflict": _conflict,
    "invariant_and_db_error": _invariant_and_db_error,
    "unknown_identities": _unknown_identities,
    "secrets_are_redacted": _secrets_are_redacted,
}


def _normalise(record: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in record.items() if k not in VOLATILE and k != "session_id"}
    pre, post = out.pop("pre_state_hash", None), out.pop("post_state_hash", None)
    if pre or post:
        out["state"] = "not_captured" if post is None else ("unchanged" if pre == post else "changed")
    return out


def _traces(settings: Settings) -> list[list[dict[str, Any]]]:
    traces = []
    for path in sorted(Path(settings.trace_dir).glob("*.jsonl")):
        assert verify_trace(path).ok, path
        traces.append([_normalise(json.loads(line)) for line in path.read_text("utf-8").splitlines()])
    return traces


async def _run(settings: Settings, scenario: Scenario) -> dict[str, Any]:
    reset_schema()
    gk = await Gatekeeper.create(settings)
    results: list[dict[str, Any]] = []

    async def step(call: Awaitable[Result]) -> Result:
        res = await call
        results.append(_normalise(res.model_dump(exclude_none=True)))
        return res

    try:
        await scenario(gk, step)
    finally:
        await gk.aclose()
    return {"results": results, "audit": _traces(settings)}


@pytest.mark.parametrize("name", SCENARIOS)
async def test_scenario_matches_snapshot(name: str, settings: Settings) -> None:
    assert_snapshot(name, await _run(settings, SCENARIOS[name]))


async def test_pool_exhausted_matches_snapshot(settings: Settings) -> None:
    async def scenario(gk: Gatekeeper, step: Step) -> None:
        await begin(gk)
        await step(gk.begin_session())

    small = settings.model_copy(update={"pool_min": 1, "pool_max": 1, "session_acquire_timeout_s": 0.2})
    assert_snapshot("pool_exhausted", await _run(small, scenario))


def test_snapshots_cover_every_verdict() -> None:
    seen = {
        r["verdict"]
        for path in (Path(__file__).parent / "snapshots").glob("*.json")
        for r in json.loads(path.read_text("utf-8"))["results"]
    }
    assert seen == {v.value for v in Verdict}
