"""Is the database role we connect as small enough?

The policy engine is the first wall. The database role is the second: if the parser is ever
fooled, the role should still be unable to read secrets, change the schema or manage roles.
`doctor` reports these findings; serving over HTTP refuses to start while any exist.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import psycopg
from psycopg.conninfo import conninfo_to_dict

# Built-in roles (and Azure's admin group) whose members can do far more than edit a few tables.
POWERFUL_ROLES = (
    "pg_read_all_data",
    "pg_write_all_data",
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
    "azure_pg_admin",
)


# Every role this login can become with SET ROLE, itself included. NOINHERIT hides a membership from
# has_*_privilege(current_user, ...), but not from SET ROLE.
REACH = "WITH RECURSIVE reach AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(session_user, oid, 'MEMBER'))"

# Each query adds to REACH and yields (role that has the power, what the power is).
ATTRIBUTES = """
SELECT r.rolname, a.label FROM reach r JOIN pg_roles p ON p.oid = r.oid CROSS JOIN LATERAL (VALUES
    (1, 'is superuser', p.rolsuper), (2, 'can create roles', p.rolcreaterole), (3, 'can create databases', p.rolcreatedb),
    (4, 'bypasses row security', p.rolbypassrls), (5, 'can replicate', p.rolreplication)) a(n, label, held)
WHERE a.held ORDER BY a.n
"""
CREATE_IN_SCHEMA = (
    "SELECT rolname, 'can create objects in the current schema' FROM reach "
    "WHERE coalesce(has_schema_privilege(oid, current_schema(), 'CREATE'), false)"
)
CREATE_IN_DATABASE = (
    "SELECT rolname, 'can create schemas in the database' FROM reach "
    "WHERE has_database_privilege(oid, current_database(), 'CREATE')"
)
OWNED_TABLES = """
SELECT r.rolname, c.relname FROM reach r JOIN pg_class c ON c.relowner = r.oid JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p') AND n.nspname = current_schema() ORDER BY 2
"""
# pg_shdepend records the owner of every kind of object. The tables above are left out.
OWNED_OBJECTS = """
SELECT r.rolname, o.type || ' ' || o.identity FROM reach r
JOIN pg_shdepend d ON d.refclassid = 'pg_authid'::regclass AND d.refobjid = r.oid AND d.deptype = 'o'
    AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
CROSS JOIN LATERAL pg_identify_object(d.classid, d.objid, d.objsubid) o
WHERE coalesce(o.schema, '') !~ '^pg_(temp|toast)' AND NOT (o.type = 'table' AND o.schema = current_schema())
ORDER BY 2
"""
DEFINER_FUNCTIONS = """
SELECT r.rolname, n.nspname || '.' || p.proname FROM reach r CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
    AND has_schema_privilege(r.oid, n.oid, 'USAGE') AND has_function_privilege(r.oid, p.oid, 'EXECUTE')
ORDER BY 2
"""
RESTRICTED_TABLES = """
SELECT r.rolname, n.nspname || '.' || c.relname FROM reach r CROSS JOIN pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname = ANY(%s) AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND has_schema_privilege(r.oid, n.oid, 'USAGE')
    AND (has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE') OR has_table_privilege(r.oid, c.oid, 'DELETE, TRUNCATE'))
ORDER BY 2
"""
# Views and materialized views that read a restricted table, through any number of views. A
# security_invoker view checks the caller's own rights, so it gives nothing away.
# ponytail: a plain view on top of a security_invoker view is also reported (fails closed).
EXPOSING_VIEWS = """, exposed(oid) AS (
    SELECT oid FROM pg_class WHERE relname = ANY(%s)
    UNION
    SELECT v.oid FROM exposed e
    JOIN pg_depend d ON d.refclassid = 'pg_class'::regclass AND d.refobjid = e.oid AND d.classid = 'pg_rewrite'::regclass
    JOIN pg_rewrite w ON w.oid = d.objid JOIN pg_class v ON v.oid = w.ev_class AND v.relkind IN ('v', 'm'))
SELECT r.rolname, n.nspname || '.' || c.relname FROM reach r CROSS JOIN exposed e
JOIN pg_class c ON c.oid = e.oid JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('v', 'm') AND has_schema_privilege(r.oid, n.oid, 'USAGE')
    AND (has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE') OR has_table_privilege(r.oid, c.oid, 'DELETE'))
    AND NOT EXISTS (SELECT 1 FROM pg_options_to_table(c.reloptions)
                    WHERE option_name = 'security_invoker' AND option_value::boolean)
ORDER BY 2
"""


async def privilege_problems(conn: psycopg.AsyncConnection[Any], restricted_tables: Iterable[str]) -> list[str]:
    """Human-readable reasons why the login role is too powerful. Empty means it passed."""

    async def rows(query: str, *params: Any) -> list[tuple[Any, ...]]:
        return await (await conn.execute(query, params or None)).fetchall()

    login, current = (await rows("SELECT session_user, current_user"))[0]

    async def reachable(query: str, *params: Any) -> list[tuple[str, str]]:
        """(power, how) pairs. how is empty when the login role has the power itself."""
        holders: dict[str, list[str]] = {}
        for role, power in await rows(REACH + query, *params):
            holders.setdefault(power, []).append(role)
        return [(p, "" if login in r else f" (after SET ROLE {', '.join(sorted(r))})") for p, r in holders.items()]

    problems: list[str] = []
    if login != current:
        problems.append(f"session_user {login} is not current_user {current}, so RESET ROLE gets {login} back")
    problems += [f"role {power}{how}" for power, how in await reachable(ATTRIBUTES)]

    member_of = await rows(
        "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s) AND pg_has_role(session_user, oid, 'MEMBER') ORDER BY 1",
        list(POWERFUL_ROLES),
    )
    problems += [f"role is a member of {name}" for (name,) in member_of]

    for query in (CREATE_IN_SCHEMA, CREATE_IN_DATABASE):
        problems += [f"role {power}{how}" for power, how in await reachable(query)]

    owned = await reachable(OWNED_TABLES)
    if owned:
        problems.append(f"role owns tables (so it can drop them): {', '.join(t + how for t, how in owned)}")
    problems += [f"role owns {name}{how}" for name, how in await reachable(OWNED_OBJECTS)]
    problems += [f"role can execute SECURITY DEFINER function {name}{how}" for name, how in await reachable(DEFINER_FUNCTIONS)]

    restricted = sorted(restricted_tables)
    problems += [f"role can touch restricted table {name}{how}" for name, how in await reachable(RESTRICTED_TABLES, restricted)]
    problems += [
        f"role can use view {name}, which reads a restricted table{how}"
        for name, how in await reachable(EXPOSING_VIEWS, restricted)
    ]
    return problems


def tls_problems(database_url: str, ssl_in_use: bool) -> list[str]:
    """For deployments that cross a network: encrypted is not enough, the server must be verified."""
    problems = []
    if conninfo_to_dict(database_url).get("sslmode") != "verify-full":
        problems.append("DATABASE_URL must set sslmode=verify-full")
    if not ssl_in_use:
        problems.append("the database connection is not encrypted")
    return problems
