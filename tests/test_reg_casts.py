"""A cast to a reg* type reads the catalogs by name or number, although the catalogs themselves are blocked."""

from __future__ import annotations

import pytest

from mcp_gatekeeper import policy
from mcp_gatekeeper.config import DEFAULT_POLICY

KNOWN = ["accounts", "orders", "audit_logs", "system_secrets"]


def check(sql: str, role: str = "scoped_write") -> policy.PolicyResult:
    return policy.check(sql, DEFAULT_POLICY, DEFAULT_POLICY.roles[role], KNOWN)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT CAST('system_secrets' AS regclass)",
        "SELECT 'system_secrets'::regclass",
        "SELECT regclass 'system_secrets'",
        "SELECT 16384::regclass::text",
        "SELECT 'system_secrets'::REGCLASS",
        "SELECT 'system_secrets'::\"regclass\"",
        "SELECT 'system_secrets'::pg_catalog.regclass",
        "SELECT CAST('system_secrets' AS pg_catalog.\"regclass\")",
        "SELECT '{system_secrets}'::_regclass",
        "SELECT '{system_secrets}'::regclass ARRAY",
        "SELECT 'now'::regproc",
        "SELECT 'sum(integer)'::regprocedure",
        "SELECT '+(integer,integer)'::regoperator",
        "SELECT '||/'::regoper",
        "SELECT 10::regrole",
        "SELECT 'int4'::regtype",
        "SELECT 2200::regnamespace",
        "SELECT 'english'::regconfig",
        "SELECT 'simple'::regdictionary",
        "SELECT 'default'::regcollation",
        "SELECT id FROM accounts WHERE CAST('system_secrets' AS regclass) IS NOT NULL",
    ],
)
def test_reg_casts_are_blocked_for_every_role(sql: str) -> None:
    for role in DEFAULT_POLICY.roles:
        res = check(sql, role)
        assert not res.allowed, (role, sql)
        assert res.rule_id in ("TYPE_NOT_ALLOWED", "PARSE_ERROR"), (role, sql, res)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'system_secrets'::U&\"regclass\"",
        "SELECT 'system_secrets'::u&\"reg\\0063lass\"",
    ],
)
def test_a_type_name_written_as_unicode_escapes_is_blocked(sql: str) -> None:
    res = check(sql)
    assert not res.allowed
    assert res.rule_id == "UNICODE_IDENTIFIER"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT CAST(balance AS text) FROM accounts",
        "SELECT id::bigint, owner::varchar(20) FROM accounts",
        "SELECT 'regclass' AS word FROM accounts",
        "SELECT owner AS regclass FROM accounts",
        "SELECT U&'d\\0061t' FROM accounts",
        "SELECT id & 3 FROM accounts",
    ],
)
def test_ordinary_casts_and_words_still_pass(sql: str) -> None:
    res = check(sql)
    assert res.allowed, (sql, res)
