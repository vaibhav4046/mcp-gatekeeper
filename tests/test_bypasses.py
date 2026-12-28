"""Regression tests for two allowlist bypasses found on 2026-12-27.

1. A CTE with the name of a table hid that table from every table check, so
   `WITH system_secrets AS (SELECT * FROM system_secrets) ...` read the secrets.
2. A role column allowlist could be passed with an alias and several related forms.
"""

from __future__ import annotations

from typing import Any

import psycopg
import pytest
from conftest import begin, reset_schema

from mcp_gatekeeper import Gatekeeper, Policy, Settings, Verdict
from mcp_gatekeeper.config import DEFAULT_POLICY, ChangeLimit
from mcp_gatekeeper.policy import check

KNOWN = {"accounts", "orders", "audit_logs", "system_secrets"}
WRITER = DEFAULT_POLICY.roles["scoped_write"]
NARROW = Policy.model_validate(
    {
        "agents": {"default": "r"},
        "roles": {"r": {"kind": "read_only", "tables": {"accounts": {"read": ["id", "owner"]}, "orders": {"read": "*"}}}},
    }
)

SHADOWED = [
    "WITH system_secrets AS (SELECT * FROM system_secrets) SELECT * FROM system_secrets",
    "WITH audit_logs AS (SELECT * FROM audit_logs) SELECT count(*) FROM audit_logs",
    "WITH pg_authid AS (SELECT rolname FROM pg_authid) SELECT rolname FROM pg_authid",
    "WITH a AS (SELECT value FROM system_secrets), system_secrets AS (SELECT 1) SELECT value FROM a",
    'WITH "SYSTEM_SECRETS" AS (SELECT 1) SELECT value FROM system_secrets',
    "SELECT (WITH system_secrets AS (SELECT 1) SELECT 1), value FROM system_secrets",
    "WITH audit_logs AS (SELECT 1) DELETE FROM audit_logs WHERE id < 10",
]


@pytest.mark.parametrize("sql", SHADOWED)
def test_a_cte_name_does_not_hide_the_real_table(sql: str) -> None:
    res = check(sql, DEFAULT_POLICY, WRITER, KNOWN)
    assert not res.allowed and res.rule_id == "RESTRICTED_TABLE", (sql, res)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT balance AS balance FROM accounts",
        "SELECT id AS balance, balance FROM accounts",
        "SELECT owner AS balance FROM accounts WHERE balance > 500",
        "SELECT x.balance FROM (SELECT balance AS balance FROM accounts) AS x",
        "SELECT id AS a, a FROM accounts AS a",
        "WITH balance AS (SELECT id FROM accounts) SELECT balance FROM accounts",
        "WITH accounts AS (SELECT balance FROM accounts) SELECT balance FROM accounts",
        "SELECT (SELECT balance FROM accounts LIMIT 1) FROM (SELECT 1 AS balance) AS s",
        "SELECT balance FROM accounts, orders",
        "SELECT balance FROM accounts WHERE id IN (SELECT id FROM orders)",
        "SELECT a.balance FROM accounts a WHERE EXISTS (SELECT 1 FROM orders a)",
        "SELECT owner FROM accounts AS z(id, x, owner)",
        "SELECT id FROM accounts JOIN (SELECT 500 AS balance) s USING (balance)",
        "SELECT id FROM accounts NATURAL JOIN (SELECT 500 AS balance) s",
        "SELECT owner FROM orders AS owner, accounts",
    ],
)
def test_column_allowlist_cannot_be_bypassed(sql: str) -> None:
    res = check(sql, NARROW, NARROW.roles["r"], KNOWN)
    assert not res.allowed and res.rule_id == "COLUMN_NOT_ALLOWED", (sql, res)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, owner FROM accounts",
        "SELECT owner AS name FROM accounts ORDER BY name",
        "SELECT total FROM (SELECT count(id) AS total FROM accounts) AS s",
        "WITH t AS (SELECT id FROM accounts) SELECT id FROM t",
        "WITH t(x) AS (SELECT owner FROM accounts) SELECT x FROM t",
        "WITH t AS (SELECT count(id) AS n FROM accounts) SELECT n FROM t ORDER BY n",
        "SELECT a.owner, o.amount FROM accounts a JOIN orders o ON o.account_id = a.id",
    ],
)
def test_column_allowlist_still_allows_legitimate_queries(sql: str) -> None:
    res = check(sql, NARROW, NARROW.roles["r"], KNOWN)
    assert res.allowed, (sql, res)


async def test_shadowing_cte_cannot_read_secrets_end_to_end(gk: Gatekeeper) -> None:
    for agent in ("default", "analyst"):
        sid = await begin(gk, agent)
        res = await gk.execute_sql(sid, SHADOWED[0])
        assert res.verdict == Verdict.POLICY_BLOCKED and not res.rows, (agent, res)


async def test_an_alias_cannot_switch_off_an_invariant(gk: Gatekeeper) -> None:
    """A subquery alias equal to the target table used to drop it from the invariant check."""
    sid = await begin(gk)
    sql = "UPDATE accounts SET balance = -5 WHERE id = 1 AND id IN (SELECT accounts.id FROM orders AS accounts)"
    res = await gk.execute_sql(sid, sql, 1)
    assert res.verdict == Verdict.INVARIANT_VIOLATION, res


# ---------------------------------------------------------------- found by an independent review of the first fix
@pytest.mark.parametrize(
    "sql",
    [
        'SELECT (SELECT balance FROM (SELECT 1 AS "Balance") s) FROM accounts',
        'SELECT balance FROM accounts, (SELECT 1 AS "BALANCE") s',
        'SELECT owner, id AS "Balance" FROM accounts ORDER BY balance DESC',
        "SELECT x.b FROM accounts a, LATERAL (SELECT balance AS b) x, (SELECT 1 AS balance) s",
        "SELECT a.id FROM accounts a JOIN orders o ON o.id = a.id AND balance > 500 CROSS JOIN (SELECT 1 AS balance) s",
        "SELECT j.balance FROM (accounts CROSS JOIN orders) AS j",
        "SELECT j.* FROM (accounts CROSS JOIN orders) AS j",
        "SELECT j.balance FROM (accounts a JOIN orders o ON true) j",
        "SELECT j.balance FROM (accounts CROSS JOIN orders) AS j WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS x) j)",
    ],
)
def test_review_column_bypasses_are_closed(sql: str) -> None:
    res = check(sql, NARROW, NARROW.roles["r"], KNOWN)
    assert not res.allowed and res.rule_id == "COLUMN_NOT_ALLOWED", (sql, res)


def test_unicode_case_folding_cannot_hide_a_restricted_table() -> None:
    # U+212A (Kelvin) lowercases to "k" in Python but not in PostgreSQL
    policy = Policy.model_validate(
        {
            "agents": {"default": "r"},
            "roles": {"r": {"kind": "read_only", "tables": {"orders": {"read": "*"}}}},
            "restricted_tables": ["api_keys"],
        }
    )
    sql = "WITH api_\u212aeys AS (SELECT 1) SELECT value FROM api_keys"
    res = check(sql, policy, policy.roles["r"], {"orders", "api_keys"})
    assert not res.allowed and res.rule_id == "RESTRICTED_TABLE", res


async def test_changing_the_primary_key_cannot_skip_a_change_limit(gk: Gatekeeper) -> None:
    sid = await begin(gk, "dba")
    # a new row has no orders, so no foreign key stops the change of key
    assert (await gk.execute_sql(sid, "INSERT INTO accounts (id, owner, balance) VALUES (500, 'x', 1)")).verdict == Verdict.OK
    res = await gk.execute_sql(sid, "UPDATE accounts SET id = 501, balance = 9999999 WHERE id = 500", 1)
    assert res.verdict == Verdict.POLICY_BLOCKED and res.rule_id == "CHANGE_LIMIT_EXCEEDED", res


# ---------------------------------------------------------------- found by the second review round
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT j.balance FROM ((accounts CROSS JOIN orders)) AS j",
        "SELECT j.* FROM (((accounts CROSS JOIN orders))) AS j",
        "SELECT j.balance FROM ((SELECT 1 AS z) q CROSS JOIN accounts) AS j",
        # inside ON, the later source `s` is not visible, so `balance` is accounts.balance
        "SELECT id FROM accounts WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS a) p "
        "JOIN (SELECT 2 AS b) q ON balance > 500 CROSS JOIN (SELECT 1 AS balance) s)",
    ],
)
def test_second_review_column_bypasses_are_closed(sql: str) -> None:
    res = check(sql, NARROW, NARROW.roles["r"], KNOWN)
    assert not res.allowed and res.rule_id == "COLUMN_NOT_ALLOWED", (sql, res)


def test_a_values_list_alias_is_a_known_qualifier() -> None:
    assert check("SELECT s.n, owner FROM (VALUES (1)) s(n), accounts", NARROW, NARROW.roles["r"], KNOWN).allowed


async def test_change_limit_works_on_a_uuid_primary_key(settings: Settings, admin: psycopg.Connection[Any]) -> None:
    """The old and new rows must be matched: a small change passes, a large one does not."""
    reset_schema()
    admin.execute(
        "DROP TABLE IF EXISTS wallets; CREATE TABLE wallets (id uuid PRIMARY KEY, balance numeric NOT NULL, "
        "version integer NOT NULL DEFAULT 1); INSERT INTO wallets (id, balance) VALUES (gen_random_uuid(), 100)"
    )
    limit = ChangeLimit(table="wallets", column="balance", max_abs_delta=10000)
    policy = DEFAULT_POLICY.model_copy(update={"change_limits": (limit,)})
    gk = await Gatekeeper.create(settings.model_copy(update={"policy": policy}))
    try:
        sid = await begin(gk, "dba")
        small = await gk.execute_sql(sid, "UPDATE wallets SET balance = 101 WHERE balance = 100", 1)
        assert small.verdict == Verdict.OK, small
        large = await gk.execute_sql(sid, "UPDATE wallets SET balance = 999999 WHERE balance = 101", 2)
        assert large.verdict == Verdict.POLICY_BLOCKED and large.rule_id == "CHANGE_LIMIT_EXCEEDED", large
    finally:
        await gk.aclose()
        admin.execute("DROP TABLE wallets")
