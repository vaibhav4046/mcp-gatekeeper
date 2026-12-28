"""A large SELECT: the database produces only the rows that are returned. Real PostgreSQL."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import psycopg
import pytest
from conftest import begin, reset_schema

from mcp_gatekeeper import Gatekeeper, Settings, Verdict
from mcp_gatekeeper.config import DEFAULT_POLICY

DROP = "DROP TABLE IF EXISTS rv_big; DROP SEQUENCE IF EXISTS rv_produced"


@pytest.fixture
async def big(settings: Settings, admin: psycopg.Connection[Any]) -> AsyncIterator[Gatekeeper]:
    reset_schema()
    admin.execute(
        f"{DROP}; CREATE TABLE rv_big AS SELECT generate_series(1, 100000) AS id; CREATE SEQUENCE rv_produced"
    )
    # nextval counts the rows the database really computed: a sequence does not roll back
    role = DEFAULT_POLICY.roles["admin"]
    roles = {**DEFAULT_POLICY.roles, "admin": role.model_copy(update={"allow_functions": role.allow_functions | {"nextval"}})}
    gk = await Gatekeeper.create(settings.model_copy(update={"policy": DEFAULT_POLICY.model_copy(update={"roles": roles})}))
    try:
        yield gk
    finally:
        await gk.aclose()
        admin.execute(DROP)


async def test_only_the_returned_rows_are_fetched(big: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    sid = await begin(big, "dba")
    res = await big.execute_sql(sid, "SELECT id, nextval('rv_produced') AS n FROM rv_big")
    assert res.verdict == Verdict.OK and res.rows is not None, res
    assert len(res.rows) == 200 and res.rowcount == 200
    assert "first 200 rows" in res.reason
    produced = admin.execute("SELECT last_value FROM rv_produced").fetchone()
    assert produced == (201,)  # one more than returned, to know that there are more


@pytest.mark.parametrize(
    "sql, rows",
    [
        ("SELECT id FROM rv_big WHERE id <= 200", 200),
        ("SELECT id FROM rv_big WHERE CAST(id AS text) LIKE '%999' ORDER BY id;", 100),
        ("SELECT id FROM rv_big WHERE id = 1 FOR UPDATE", 1),
        ("SELECT id FROM rv_big WHERE id = 1 UNION SELECT id FROM rv_big WHERE id = 2", 2),
        ("WITH c AS (SELECT id FROM rv_big WHERE id < 4) SELECT count(*) AS n FROM c", 1),
        ("SELECT id FROM rv_big WHERE id < 0", 0),
    ],
)
async def test_a_result_that_fits_is_complete_and_says_nothing(big: Gatekeeper, sql: str, rows: int) -> None:
    sid = await begin(big, "dba")
    res = await big.execute_sql(sid, sql)
    assert res.verdict == Verdict.OK and res.rows is not None, res
    assert len(res.rows) == rows == res.rowcount
    assert res.reason == "allowed" or res.reason == ""


async def test_an_error_part_way_leaves_the_session_usable(big: Gatekeeper) -> None:
    sid = await begin(big, "dba")
    res = await big.execute_sql(sid, "SELECT 1 / (id - 5) AS x FROM rv_big")
    assert res.verdict == Verdict.DB_ERROR, res
    assert (await big.execute_sql(sid, "SELECT id FROM rv_big WHERE id = 1")).rows == [{"id": 1}]
    assert (await big.commit_session(sid)).verdict == Verdict.COMMITTED


async def test_a_select_of_no_columns_is_not_an_error(big: Gatekeeper) -> None:
    sid = await begin(big, "dba")
    res = await big.execute_sql(sid, "SELECT FROM rv_big")
    assert res.verdict == Verdict.OK and res.rows is None, res
