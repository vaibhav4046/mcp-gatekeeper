"""The start-up check must see every way the login role can get more power. Real PostgreSQL."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from conftest import DATABASE_URL, ROOT, reset_schema
from psycopg.conninfo import make_conninfo

from mcp_gatekeeper import Settings
from mcp_gatekeeper.server import StartupRefused, check_http_startup

TOKEN = "test-token-not-a-secret-0123456789abcdef"
APP_URL = make_conninfo(DATABASE_URL, user="gatekeeper_app", password="gatekeeper_app")
DB = psycopg.conninfo.conninfo_to_dict(DATABASE_URL)["dbname"]

# Each case: SQL that runs before the test. Everything it makes is named rv_*, or is a grant to the app role.
MEMBER = "GRANT rv_extra TO gatekeeper_app;"
FUNCTION = "CREATE FUNCTION rv_fn() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';"

REFUSED = {
    # memberships that NOINHERIT hides from has_*_privilege but SET ROLE reaches
    "set-role-restricted-table": (
        "CREATE ROLE rv_extra; GRANT SELECT ON system_secrets TO rv_extra;" + MEMBER,
        r"restricted table public\.system_secrets \(after SET ROLE rv_extra\)",
    ),
    "set-role-attribute": ("CREATE ROLE rv_extra CREATEDB;" + MEMBER, r"create databases \(after SET ROLE rv_extra\)"),
    "set-role-schema-create": ("CREATE ROLE rv_extra; GRANT CREATE ON SCHEMA public TO rv_extra;" + MEMBER, "create objects"),
    "set-role-owner": ("CREATE ROLE rv_extra; ALTER TABLE orders OWNER TO rv_extra;" + MEMBER, "owns tables"),
    "set-role-two-steps": (
        "CREATE ROLE rv_far; GRANT SELECT ON audit_logs TO rv_far; CREATE ROLE rv_extra; GRANT rv_far TO rv_extra;" + MEMBER,
        r"audit_logs \(after SET ROLE rv_extra, rv_far\)",
    ),
    "database-create": (f'GRANT CREATE ON DATABASE "{DB}" TO gatekeeper_app;', "create schemas in the database"),
    "security-definer": (FUNCTION, r"SECURITY DEFINER function public\.rv_fn"),
    "view": (
        "CREATE VIEW rv_view AS SELECT * FROM system_secrets; GRANT SELECT ON rv_view TO gatekeeper_app;",
        r"view public\.rv_view",
    ),
    "view-on-view": (
        "CREATE VIEW rv_inner AS SELECT value FROM system_secrets; CREATE VIEW rv_view AS SELECT * FROM rv_inner;"
        "GRANT SELECT (value) ON rv_view TO gatekeeper_app;",
        r"view public\.rv_view",
    ),
    "materialized-view": (
        "CREATE MATERIALIZED VIEW rv_mat AS SELECT * FROM system_secrets; GRANT SELECT ON rv_mat TO gatekeeper_app;",
        r"view public\.rv_mat",
    ),
    "owns-sequence": ("CREATE SEQUENCE rv_seq; ALTER SEQUENCE rv_seq OWNER TO gatekeeper_app;", r"owns .*public\.rv_seq"),
    "owns-function": (
        "CREATE FUNCTION rv_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER FUNCTION rv_fn() OWNER TO gatekeeper_app;",
        r"owns function public\.rv_fn",
    ),
    "owns-schema": ("CREATE SCHEMA rv_other AUTHORIZATION gatekeeper_app;", "owns schema rv_other"),
    "owns-table-elsewhere": (
        "CREATE SCHEMA rv_other; CREATE TABLE rv_other.t (i int); ALTER TABLE rv_other.t OWNER TO gatekeeper_app;",
        r"owns table rv_other\.t",
    ),
}

ALLOWED = {
    "harmless-membership": "CREATE ROLE rv_extra; GRANT SELECT ON accounts TO rv_extra;" + MEMBER,
    "definer-function-not-executable": FUNCTION + "REVOKE EXECUTE ON FUNCTION rv_fn() FROM PUBLIC;",
    "invoker-view": "CREATE VIEW rv_view WITH (security_invoker = true) AS SELECT * FROM system_secrets;"
    "GRANT SELECT ON rv_view TO gatekeeper_app;",
    "view-of-business-table": "CREATE VIEW rv_view AS SELECT * FROM accounts; GRANT SELECT ON rv_view TO gatekeeper_app;",
}


def _clean(admin: psycopg.Connection[Any]) -> None:
    admin.execute("DROP VIEW IF EXISTS rv_view, rv_inner CASCADE")
    admin.execute("DROP MATERIALIZED VIEW IF EXISTS rv_mat")
    admin.execute("DROP FUNCTION IF EXISTS rv_fn()")
    admin.execute("DROP SEQUENCE IF EXISTS rv_seq")
    admin.execute("DROP SCHEMA IF EXISTS rv_other CASCADE")
    admin.execute(f'REVOKE CREATE ON DATABASE "{DB}" FROM gatekeeper_app')
    admin.execute("ALTER ROLE gatekeeper_app RESET role")
    reset_schema()  # gives the tables back to the test owner
    for role in ("rv_extra", "rv_far"):
        if admin.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
            admin.execute(f"DROP OWNED BY {role}")
            admin.execute(f"DROP ROLE {role}")


@pytest.fixture
def admin() -> Iterator[psycopg.Connection[Any]]:
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'gatekeeper_app'").fetchone():
            conn.execute((ROOT / "docker" / "init" / "01-roles.sql").read_text(encoding="utf-8"))
        _clean(conn)
        try:
            yield conn
        finally:
            _clean(conn)


@pytest.mark.parametrize(("setup", "expected"), REFUSED.values(), ids=REFUSED.keys())
async def test_startup_refuses_reachable_power(admin: psycopg.Connection[Any], setup: str, expected: str) -> None:
    admin.execute(setup)
    with pytest.raises(StartupRefused, match=expected):
        await check_http_startup(Settings(database_url=APP_URL, auth_token=TOKEN))


@pytest.mark.parametrize("setup", ALLOWED.values(), ids=ALLOWED.keys())
async def test_startup_allows_what_adds_no_power(admin: psycopg.Connection[Any], setup: str) -> None:
    admin.execute(setup)
    assert await check_http_startup(Settings(database_url=APP_URL, auth_token=TOKEN)) == TOKEN


async def test_startup_checks_the_role_that_the_pool_logs_in_as(admin: psycopg.Connection[Any]) -> None:
    # The pool replaces the URL's options. A check that keeps them looks at rv_extra, not at the owner.
    admin.execute("CREATE ROLE rv_extra")
    url = make_conninfo(DATABASE_URL, options="-c role=rv_extra")
    with pytest.raises(StartupRefused, match="superuser"):
        await check_http_startup(Settings(database_url=url, auth_token=TOKEN))


async def test_startup_refuses_a_login_that_switches_role(admin: psycopg.Connection[Any]) -> None:
    admin.execute("CREATE ROLE rv_extra;" + MEMBER + "ALTER ROLE gatekeeper_app SET role = 'rv_extra'")
    with pytest.raises(StartupRefused, match="session_user gatekeeper_app is not current_user rv_extra"):
        await check_http_startup(Settings(database_url=APP_URL, auth_token=TOKEN))
