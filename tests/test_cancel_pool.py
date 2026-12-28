"""A cancel at any point of a call must not lose a pool slot. Real PostgreSQL."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
import psycopg.waiting
import pytest
from conftest import DATABASE_URL, begin, reset_schema

from mcp_gatekeeper import Gatekeeper, Settings

STEPS = 40  # the event-loop turns after which the cancel lands; more than any of these calls needs to reach its first query


@pytest.fixture(autouse=True)
def busy_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    # On a loop that has been busy for a while, psycopg gives a turn back even where it has nothing to wait for
    # (for example in set_read_only). A cancel can land there. This makes it do so every time.
    monkeypatch.setattr(psycopg.waiting, "MAX_BUSY_TIME", 0.0)


@pytest.fixture
async def one(tmp_path: Path) -> AsyncIterator[Gatekeeper]:
    reset_schema()
    gk = await Gatekeeper.create(
        Settings(
            database_url=DATABASE_URL,
            trace_dir=str(tmp_path / "traces"),
            pool_min=1,
            pool_max=2,
            session_acquire_timeout_s=1,
        )
    )
    try:
        yield gk
    finally:
        await gk.aclose()


async def turns(n: int) -> None:
    for _ in range(n):
        await asyncio.sleep(0)


async def by_task(call: Any, n: int) -> None:
    task = asyncio.create_task(call)
    await turns(n)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def by_scope(call: Any, n: int) -> None:
    # how the MCP server cancels: every later await inside the scope is cancelled again
    async def run() -> None:
        await call

    async with anyio.create_task_group() as group:
        group.start_soon(run)
        await turns(n)
        group.cancel_scope.cancel()


async def held_by_nobody(gk: Gatekeeper) -> int:
    for _ in range(100):  # the pool returns some connections in a background task
        stats = gk.pool.get_stats()
        lost = stats["pool_size"] - stats["pool_available"] - sum(s.conn is not None for s in gk.sessions.values())
        if lost == 0:
            break
        await asyncio.sleep(0.01)
    return lost


async def prepare(gk: Gatekeeper, path: str) -> Any:
    if path == "begin":
        return gk.begin_session()
    sid = await begin(gk)
    if path == "reacquire":
        await gk.commit_session(sid)
        return gk.execute_sql(sid, "SELECT 1 AS one")
    assert (await gk.execute_sql(sid, "SELECT 1 AS one")).ok
    if path == "close":
        return gk.close_session(sid)
    return gk.commit_session(sid) if path == "commit" else gk.rollback_session(sid)


@pytest.mark.parametrize("cancel", [by_task, by_scope])
@pytest.mark.parametrize("path", ["begin", "reacquire", "commit", "rollback", "close"])
async def test_no_slot_is_lost(one: Gatekeeper, path: str, cancel: Any) -> None:
    for n in range(STEPS):
        await cancel(await prepare(one, path), n)
        assert await held_by_nobody(one) == 0, f"slot lost when cancelled after {n} turns"
        for sid in list(one.sessions):
            await one.close_session(sid)
