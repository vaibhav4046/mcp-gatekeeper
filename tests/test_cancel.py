"""A cancelled tool call leaves a transaction that nobody checked. It must never commit. Real PostgreSQL."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import anyio
import psycopg
import pytest
from conftest import begin, reset_schema

from mcp_gatekeeper import Gatekeeper, Settings, Verdict
from mcp_gatekeeper.config import DEFAULT_POLICY, Invariant
from mcp_gatekeeper.rollback import SessionState

OVERDRAW = "UPDATE accounts SET balance = -1 WHERE id = 1"
# The same rule as the default policy, made slow (about 1 s over 50 rows) so that a cancel can land in it.
SLOW = Invariant(name="non_negative_balance", table="accounts", check="balance >= 0 AND pg_sleep(0.02) IS NOT NULL")


@pytest.fixture
async def slow_gk(settings: Settings) -> AsyncIterator[Gatekeeper]:
    reset_schema()
    policy = DEFAULT_POLICY.model_copy(update={"invariants": (SLOW,)})
    gk = await Gatekeeper.create(settings.model_copy(update={"policy": policy}))
    try:
        yield gk
    finally:
        await gk.aclose()


def balance(admin: psycopg.Connection[Any]) -> int:
    row = admin.execute("SELECT balance FROM accounts WHERE id = 1").fetchone()
    assert row is not None
    return int(row[0])


async def running(admin: psycopg.Connection[Any], pid: int, text: str) -> None:
    query = "SELECT 1 FROM pg_stat_activity WHERE pid = %s AND state = 'active' AND query ILIKE %s"
    for _ in range(500):
        if admin.execute(query, (pid, f"%{text}%")).fetchone():
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"never saw {text!r} running")


async def cancel_when_running(gk: Gatekeeper, admin: psycopg.Connection[Any], sid: str, call: Any, text: str) -> None:
    pid = gk.sessions[sid].db.info.backend_pid
    task = asyncio.create_task(call)
    await running(admin, pid, text)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def assert_refused_then_usable(gk: Gatekeeper, admin: psycopg.Connection[Any], sid: str) -> None:
    res = await gk.commit_session(sid)
    assert res.verdict == Verdict.COMMIT_REFUSED, res
    assert balance(admin) == 1000
    assert (await gk.rollback_session(sid)).verdict == Verdict.ROLLED_BACK
    assert (await gk.execute_sql(sid, "SELECT 1 AS one")).verdict == Verdict.OK
    assert (await gk.commit_session(sid)).verdict == Verdict.COMMITTED
    assert gk.sessions[sid].committed_undo == []  # nothing from the cancelled transaction


async def test_cancel_during_the_invariant_query(slow_gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    sid = await begin(slow_gk)
    await cancel_when_running(slow_gk, admin, sid, slow_gk.execute_sql(sid, OVERDRAW, 1), "pg_sleep")
    assert slow_gk.sessions[sid].state == SessionState.ABORTED
    await assert_refused_then_usable(slow_gk, admin, sid)
    events = slow_gk.get_trace(sid)
    assert events and any(e.get("verdict") == "CANCELLED" and e["sql"] == OVERDRAW for e in events)


async def test_cancel_by_an_anyio_scope(slow_gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    # The MCP server cancels a request this way: every later await in the scope is cancelled again.
    sid = await begin(slow_gk)
    pid = slow_gk.sessions[sid].db.info.backend_pid
    async with anyio.create_task_group() as group:
        group.start_soon(slow_gk.execute_sql, sid, OVERDRAW, 1)
        await running(admin, pid, "pg_sleep")
        group.cancel_scope.cancel()
    await assert_refused_then_usable(slow_gk, admin, sid)


async def test_cancel_after_the_write_before_the_check(
    gk: Gatekeeper, admin: psycopg.Connection[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def cancelled(*_: Any) -> None:  # the write is in the open, healthy transaction
        raise asyncio.CancelledError

    sid = await begin(gk)
    with monkeypatch.context() as m, pytest.raises(asyncio.CancelledError):
        m.setattr(gk, "_check_invariants", cancelled)
        await gk.execute_sql(sid, OVERDRAW, 1)
    await assert_refused_then_usable(gk, admin, sid)


async def test_cancel_during_commit(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    admin.execute(
        "CREATE OR REPLACE FUNCTION rv_slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(1); RETURN NULL; END';"
        "CREATE CONSTRAINT TRIGGER rv_slow AFTER UPDATE ON accounts DEFERRABLE INITIALLY DEFERRED "
        "FOR EACH ROW EXECUTE FUNCTION rv_slow()"
    )
    try:
        sid = await begin(gk)
        assert (await gk.execute_sql(sid, "UPDATE accounts SET balance = 900 WHERE id = 1", 1)).verdict == Verdict.OK
        await cancel_when_running(gk, admin, sid, gk.commit_session(sid), "COMMIT")
        await assert_refused_then_usable(gk, admin, sid)
    finally:
        reset_schema()
        admin.execute("DROP FUNCTION rv_slow()")


async def test_cancel_during_rollback(gk: Gatekeeper, admin: psycopg.Connection[Any], monkeypatch: pytest.MonkeyPatch) -> None:
    async def cancelled() -> None:  # ROLLBACK never reached the server
        raise asyncio.CancelledError

    sid = await begin(gk)
    assert (await gk.execute_sql(sid, "UPDATE accounts SET balance = 900 WHERE id = 1", 1)).verdict == Verdict.OK
    with monkeypatch.context() as m, pytest.raises(asyncio.CancelledError):
        m.setattr(gk.sessions[sid], "rollback_all", cancelled)
        await gk.rollback_session(sid)
    await assert_refused_then_usable(gk, admin, sid)


async def test_cancel_during_a_breaker_trip_still_halts(gk: Gatekeeper, monkeypatch: pytest.MonkeyPatch) -> None:
    async def cancelled() -> None:
        raise asyncio.CancelledError

    sid = await begin(gk)
    for _ in range(2):
        await gk.execute_sql(sid, "DROP TABLE orders")
    with monkeypatch.context() as m, pytest.raises(asyncio.CancelledError):
        m.setattr(gk.sessions[sid], "rollback_all", cancelled)
        await gk.execute_sql(sid, "DROP TABLE orders")
    assert (await gk.rollback_session(sid)).verdict == Verdict.SESSION_HALTED
