"""A session holds a database connection only while it has a transaction open."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from conftest import DATABASE_URL, begin, reset_schema

from mcp_gatekeeper import Gatekeeper, Settings, Verdict


@pytest.fixture
async def small(tmp_path: Path) -> AsyncIterator[Gatekeeper]:
    reset_schema()
    settings = Settings(
        database_url=DATABASE_URL,
        trace_dir=str(tmp_path / "traces"),
        pool_min=1,
        pool_max=2,
        session_acquire_timeout_s=0.5,
    )
    gk = await Gatekeeper.create(settings)
    try:
        yield gk
    finally:
        await gk.aclose()


async def test_finished_transactions_free_their_connection(small: Gatekeeper) -> None:
    for _ in range(10):  # five times the pool: fails if commit or rollback keeps the connection
        sid = await begin(small)
        assert (await small.execute_sql(sid, "SELECT count(*) AS n FROM orders")).verdict == Verdict.OK
        assert (await small.commit_session(sid)).verdict == Verdict.COMMITTED
        other = await begin(small)
        assert (await small.rollback_session(other)).verdict == Verdict.ROLLED_BACK


async def test_a_session_can_be_used_again_after_commit(small: Gatekeeper) -> None:
    sid = await begin(small)
    for _ in range(3):
        assert (await small.execute_sql(sid, "SELECT count(*) AS n FROM orders")).verdict == Verdict.OK
        assert (await small.commit_session(sid)).verdict == Verdict.COMMITTED
    assert (await small.commit_session(sid)).verdict == Verdict.COMMITTED  # nothing open: still fine


async def test_reused_read_only_session_stays_read_only(small: Gatekeeper) -> None:
    sid = await begin(small, "analyst")
    await small.commit_session(sid)
    assert (await small.execute_sql(sid, "SELECT 1 AS one")).verdict == Verdict.OK
    conn = small.sessions[sid].conn
    assert conn is not None
    row = await (await conn.execute("SHOW transaction_read_only")).fetchone()
    assert row == ("on",)


async def test_a_reused_session_reports_an_empty_pool(small: Gatekeeper) -> None:
    idle = await begin(small)
    await small.commit_session(idle)
    await begin(small)
    await begin(small)  # both connections are now in use
    res = await small.execute_sql(idle, "SELECT 1")
    assert res.verdict == Verdict.POOL_EXHAUSTED


async def test_a_halted_session_gives_its_connection_back(small: Gatekeeper) -> None:
    for _ in range(3):
        sid = await begin(small)
        for _ in range(3):
            res = await small.execute_sql(sid, "DROP TABLE orders")
        assert res.verdict == Verdict.SESSION_HALTED
        assert small.sessions[sid].conn is None
