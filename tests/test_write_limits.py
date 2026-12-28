"""The row cap covers INSERT, and the change limit cannot be passed in small steps."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import psycopg
from conftest import begin, read, reset_schema

from mcp_gatekeeper import Gatekeeper, Settings, Verdict
from mcp_gatekeeper.config import DEFAULT_POLICY, Limits
from mcp_gatekeeper.ledger import Change, ChangeLedger


def count_orders(admin: psycopg.Connection[Any]) -> int:
    row = admin.execute("SELECT count(*) FROM orders").fetchone()
    assert row is not None
    return int(row[0])


def balance(admin: psycopg.Connection[Any], account: int = 1) -> Decimal:
    row = admin.execute("SELECT balance FROM accounts WHERE id = %s", (account,)).fetchone()
    assert row is not None
    return Decimal(row[0])


def insert_orders(n: int, returning: str = "") -> str:
    values = ", ".join("(1, 5)" for _ in range(n))
    return f"INSERT INTO orders (account_id, amount) VALUES {values}{returning}"


# ------------------------------------------------------------------ row cap on INSERT
async def test_an_insert_over_the_row_cap_is_refused_and_leaves_nothing(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    before = count_orders(admin)
    sid = await begin(gk)
    for sql in (insert_orders(11), insert_orders(11, " RETURNING id")):
        res = await gk.execute_sql(sid, sql)
        assert (res.verdict, res.rule_id) == (Verdict.POLICY_BLOCKED, "BLAST_RADIUS"), res
        assert res.rows is None
    assert (await gk.commit_session(sid)).verdict == Verdict.COMMIT_REFUSED
    assert count_orders(admin) == before


async def test_insert_from_select_is_capped(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    before = count_orders(admin)
    sid = await begin(gk)
    res = await gk.execute_sql(sid, "INSERT INTO orders (account_id, amount) SELECT account_id, amount FROM orders")
    assert res.rule_id == "BLAST_RADIUS", res
    await gk.rollback_session(sid)
    assert count_orders(admin) == before


async def test_an_insert_at_the_row_cap_passes(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    before = count_orders(admin)
    sid = await begin(gk)
    assert (await gk.execute_sql(sid, insert_orders(10))).verdict == Verdict.OK
    assert (await gk.commit_session(sid)).verdict == Verdict.COMMITTED
    assert count_orders(admin) == before + 10


# ------------------------------------------------------------------ change limit over time
async def add(gk: Gatekeeper, sid: str, amount: int, account: int = 1) -> Any:
    _, version = await read(gk, sid, account)
    sql = f"UPDATE accounts SET balance = balance + ({amount}) WHERE id = {account}"
    return await gk.execute_sql(sid, sql, version)


async def commit(gk: Gatekeeper, sid: str) -> None:
    assert (await gk.commit_session(sid)).verdict == Verdict.COMMITTED


def refused(res: Any) -> bool:
    return (res.verdict, res.rule_id) == (Verdict.POLICY_BLOCKED, "CHANGE_LIMIT_EXCEEDED")


async def test_two_statements_in_one_transaction_cannot_pass_the_limit(gk: Gatekeeper) -> None:
    sid = await begin(gk)
    assert (await add(gk, sid, 6000)).verdict == Verdict.OK
    assert refused(await add(gk, sid, 6000))


async def test_commits_and_new_sessions_do_not_reset_the_limit(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    start = balance(admin)
    first = await begin(gk)
    assert (await add(gk, first, 6000)).verdict == Verdict.OK
    await commit(gk, first)
    assert refused(await add(gk, first, 6000))
    await gk.close_session(first)
    second = await begin(gk)
    assert refused(await add(gk, second, 6000))
    assert (await add(gk, second, 4000)).verdict == Verdict.OK  # exactly at the limit
    assert balance(admin) == start + 6000  # the last step is not committed yet


async def test_the_limit_is_net_so_a_correction_is_allowed(gk: Gatekeeper) -> None:
    sid = await begin(gk)
    for amount in (8000, -8000, 8000):
        assert (await add(gk, sid, amount)).verdict == Verdict.OK


async def test_the_limit_is_per_row_and_per_agent(gk: Gatekeeper) -> None:
    sid = await begin(gk)
    assert (await add(gk, sid, 9000, account=1)).verdict == Verdict.OK
    assert (await add(gk, sid, 9000, account=2)).verdict == Verdict.OK
    await commit(gk, sid)
    other = await begin(gk, "dba")
    assert (await add(gk, other, 9000, account=1)).verdict == Verdict.OK


async def test_a_rolled_back_change_is_not_counted(gk: Gatekeeper) -> None:
    sid = await begin(gk)
    assert (await add(gk, sid, 9000)).verdict == Verdict.OK
    await gk.rollback_session(sid)
    assert (await add(gk, sid, 9000)).verdict == Verdict.OK
    await gk.close_session(sid)  # abandoned: rolled back too
    again = await begin(gk)
    assert (await add(gk, again, 9000)).verdict == Verdict.OK


async def test_a_compensated_change_is_not_counted(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    start = balance(admin)
    sid = await begin(gk)
    assert (await add(gk, sid, 9000)).verdict == Verdict.OK
    await commit(gk, sid)
    for _ in range(3):  # three violations trip the breaker, which reverses the commit
        await gk.execute_sql(sid, "DROP TABLE accounts")
    assert balance(admin) == start
    again = await begin(gk)
    assert (await add(gk, again, 9000)).verdict == Verdict.OK


async def test_the_limit_frees_up_after_the_window(settings: Settings) -> None:
    reset_schema()
    policy = DEFAULT_POLICY.model_copy(update={"limits": Limits(change_window_s=3600)})
    gk = await Gatekeeper.create(settings.model_copy(update={"policy": policy}))
    now = [1000.0]
    gk.ledger.clock = lambda: now[0]
    try:
        sid = await begin(gk)
        assert (await add(gk, sid, 9000)).verdict == Verdict.OK
        await commit(gk, sid)
        now[0] += 3599
        assert refused(await add(gk, sid, 9000))
        await gk.rollback_session(sid)
        now[0] += 2
        assert (await add(gk, sid, 9000)).verdict == Verdict.OK
    finally:
        await gk.aclose()


async def test_a_join_that_repeats_a_row_counts_its_change_once(gk: Gatekeeper, admin: psycopg.Connection[Any]) -> None:
    orders = admin.execute("SELECT count(*) FROM orders WHERE account_id = 1").fetchone()
    assert orders is not None and orders[0] > 1  # the join below meets the account once per order
    sid = await begin(gk)
    _, version = await read(gk, sid, 1)
    sql = "UPDATE accounts SET balance = balance + 3000 FROM orders WHERE orders.account_id = accounts.id AND accounts.id = 1"
    assert (await gk.execute_sql(sid, sql, version)).verdict == Verdict.OK
    assert (await add(gk, sid, 7000)).verdict == Verdict.OK  # 3,000 + 7,000 is exactly the limit


def test_the_ledger_forgets_rows_that_are_never_touched_again() -> None:
    now = [0.0]
    ledger = ChangeLedger(window_s=10, clock=lambda: now[0])
    ledger.add([Change(("a", "accounts", "balance", str(i)), Decimal(1)) for i in range(100)])
    now[0] = 25.0
    ledger.add([Change(("a", "accounts", "balance", "new"), Decimal(1))])
    assert len(ledger) == 1
