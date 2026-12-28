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


async def privilege_problems(conn: psycopg.AsyncConnection[Any], restricted_tables: Iterable[str]) -> list[str]:
    """Human-readable reasons why the current role is too powerful. Empty means it passed."""

    async def rows(query: str, *params: Any) -> list[tuple[Any, ...]]:
        return await (await conn.execute(query, params or None)).fetchall()

    problems: list[str] = []
    attributes = await rows(
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication FROM pg_roles WHERE rolname = current_user"
    )
    labels = ("superuser", "can create roles", "can create databases", "bypasses row security", "can replicate")
    problems += [f"role is {label}" for label, on in zip(labels, attributes[0], strict=True) if on]

    member_of = await rows(
        "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s) AND pg_has_role(current_user, oid, 'MEMBER') ORDER BY 1",
        list(POWERFUL_ROLES),
    )
    problems += [f"role is a member of {name}" for (name,) in member_of]

    if (await rows("SELECT coalesce(has_schema_privilege(current_user, current_schema(), 'CREATE'), false)"))[0][0]:
        problems.append("role can create objects in the current schema")

    owned = await rows(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind IN ('r', 'p') AND n.nspname = current_schema() "
        "AND pg_has_role(current_user, c.relowner, 'MEMBER') ORDER BY 1"
    )
    if owned:
        problems.append(f"role owns tables (so it can drop them): {', '.join(r[0] for r in owned)}")

    reachable = await rows(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relname = ANY(%s) AND c.relkind IN ('r', 'p', 'v', 'm', 'f') "
        "AND has_schema_privilege(current_user, n.oid, 'USAGE') "
        "AND (has_any_column_privilege(current_user, c.oid, 'SELECT, INSERT, UPDATE') "
        "     OR has_table_privilege(current_user, c.oid, 'DELETE, TRUNCATE')) ORDER BY 1",
        sorted(restricted_tables),
    )
    problems += [f"role can touch restricted table {name}" for (name,) in reachable]
    return problems


def tls_problems(database_url: str, ssl_in_use: bool) -> list[str]:
    """For deployments that cross a network: encrypted is not enough, the server must be verified."""
    problems = []
    if conninfo_to_dict(database_url).get("sslmode") != "verify-full":
        problems.append("DATABASE_URL must set sslmode=verify-full")
    if not ssl_in_use:
        problems.append("the database connection is not encrypted")
    return problems
