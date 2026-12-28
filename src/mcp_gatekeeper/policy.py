"""Static SQL policy built on the sqlglot AST (postgres dialect). No regex.

Fail-closed rules:
- SQL that does not parse, or parses to more or fewer than one statement, is blocked.
- The root statement must be SELECT / set query / INSERT / UPDATE / DELETE (admins may also run
  CREATE and ALTER). Opaque `Command` nodes and statement nodes nested anywhere are blocked.
- Functions must be on an allowlist. Unknown functions are blocked, not guessed about.
- Tables must exist in the gatekeeper's schema snapshot and be allowlisted for the role.
"""

from __future__ import annotations

import logging
import string
from collections.abc import Iterable
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.simplify import simplify

from .config import Policy, Role

logging.getLogger("sqlglot").setLevel(logging.ERROR)

ALWAYS_BLOCKED_DDL: tuple[type[exp.Expr], ...] = (exp.Drop, exp.TruncateTable, exp.Grant, exp.Revoke)
ADMIN_DDL: tuple[type[exp.Expr], ...] = (exp.Create, exp.Alter, exp.Comment)
WRITE_NODES: tuple[type[exp.Expr], ...] = (exp.Insert, exp.Update, exp.Delete, exp.Merge)
# Statement-like nodes that must never appear anywhere in an agent's query.
FOREIGN_STATEMENTS: tuple[type[exp.Expr], ...] = (
    exp.Command,
    exp.Set,
    exp.Copy,
    exp.Use,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Into,
    exp.Merge,
)

OPERATOR_NODES: tuple[type[exp.Expr], ...] = (exp.Binary, exp.Unary, exp.Connector, exp.Predicate)

# A cast to one of these looks a name or number up in the system catalogs, which are otherwise blocked.
CATALOG_TYPES = frozenset(
    {
        "regclass", "regcollation", "regconfig", "regdictionary", "regnamespace",
        "regoper", "regoperator", "regproc", "regprocedure", "regrole", "regtype",
    }
)  # fmt: skip

# sqlglot sql_name() of typed functions, plus names of functions sqlglot leaves anonymous.
DEFAULT_ALLOWED_FUNCTIONS = frozenset(
    {
        "count", "sum", "avg", "min", "max", "coalesce", "nullif", "greatest", "least",
        "upper", "lower", "length", "substring", "trim", "round", "abs", "ceil", "floor",
        "current_timestamp", "current_date", "timestamp_trunc", "date_trunc", "extract",
        "concat", "group_concat", "array_agg", "cast", "try_cast", "case", "if", "exists",
        "time_to_str", "row_number", "rank", "dense_rank",
    }
)  # fmt: skip


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    rule_id: str | None
    reason: str
    statement: exp.Expr | None = None
    # True unless the statement is provably a read. Blocked statements that might have been
    # writes taint the transaction so a half-done unit of work cannot commit.
    is_write: bool = True
    is_ddl: bool = False
    tables: frozenset[str] = field(default_factory=frozenset)


def _block(rule_id: str, reason: str, *, is_write: bool = True, tables: frozenset[str] = frozenset()) -> PolicyResult:
    return PolicyResult(False, rule_id, reason, is_write=is_write, tables=tables)


def parse(sql: str) -> list[exp.Expr]:
    return [s for s in sqlglot.parse(sql, read="postgres") if s is not None]


# PostgreSQL folds only ASCII letters here. str.lower() also maps e.g. U+212A (Kelvin) to "k".
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _fold(ident: exp.Expr | str | None) -> str:
    """Postgres folds unquoted identifiers to lower case and keeps quoted ones as written."""
    if ident is None:
        return ""
    if isinstance(ident, exp.Identifier):
        return str(ident.this) if ident.quoted else str(ident.this).translate(_ASCII_LOWER)
    return str(ident).translate(_ASCII_LOWER)


def table_name(t: exp.Table) -> str:
    return _fold(t.this if isinstance(t.this, exp.Identifier) else t.name)


def _alias_ident(node: exp.Expr) -> exp.Expr | None:
    alias = node.args.get("alias")
    return alias.this if isinstance(alias, exp.TableAlias) else None


def _binding_name(t: exp.Table) -> str:
    """The name other parts of the query use for this table: its alias, else the table name."""
    ident = _alias_ident(t)
    return _fold(ident) if ident is not None else table_name(t)


def _alias_columns(node: exp.Expr) -> set[str]:
    alias = node.args.get("alias")
    return {_fold(c) for c in alias.columns} if isinstance(alias, exp.TableAlias) else set()


def _output_names(query: exp.Expr) -> set[str]:
    names = set()
    for sel in query.selects if isinstance(query, exp.Query) else []:
        ident = sel.args.get("alias") if isinstance(sel, exp.Alias) else (sel.this if isinstance(sel, exp.Column) else None)
        if isinstance(ident, exp.Identifier):
            names.add(_fold(ident))
    return names


def is_tautology(cond: exp.Expr) -> bool:
    """True when a WHERE condition is trivially true for every row."""
    if isinstance(cond, exp.Paren):
        return is_tautology(cond.this)
    if isinstance(cond, exp.Or):
        return is_tautology(cond.left) or is_tautology(cond.right)
    if isinstance(cond, exp.And):
        return is_tautology(cond.left) and is_tautology(cond.right)
    if isinstance(cond, (exp.EQ, exp.GTE, exp.LTE, exp.NullSafeEQ)) and cond.left == cond.right:
        return True  # id = id, x >= x
    if isinstance(cond, exp.Like) and isinstance(cond.expression, exp.Literal) and cond.expression.this == "%":
        return True  # col LIKE '%'
    if cond.find(exp.Column) is None and cond.find(exp.Query) is None:
        folded = simplify(cond.copy())  # constant: 1=1, TRUE, 'a'='a', NOT FALSE, 2>1
        return isinstance(folded, exp.Boolean) and bool(folded.this)
    return False


def function_name(fn: exp.Func) -> str:
    if isinstance(fn, exp.Anonymous):
        return fn.name.lower()
    return fn.sql_name().lower()


def _catalog_type(stmt: exp.Expr) -> str | None:
    """The first reg* type named anywhere: plain, quoted, pg_catalog-qualified or as an array."""
    for node in stmt.find_all(exp.DataType, exp.ObjectIdentifier):
        name = node.sql("postgres").replace('"', "").lower().split("[")[0].rsplit(".", 1)[-1].strip().lstrip("_")
        if name in CATALOG_TYPES:
            return name
    return None


def _has_unicode_identifier(sql: str) -> bool:
    """U&"..." spells a name in escapes. sqlglot reads it as `u & "..."`, so no check would see the real name."""
    tokens = sqlglot.Dialect.get_or_raise("postgres").tokenize(sql)
    return any(
        u.text in ("u", "U") and amp.text == "&" and u.end + 1 == amp.start and sql[amp.end + 1 : amp.end + 2] == '"'
        for u, amp in zip(tokens, tokens[1:], strict=False)
    )


def _cte_name(cte: exp.Expr) -> str:
    return _fold(_alias_ident(cte))


def _cte_reference(t: exp.Table) -> exp.Expr | None:
    """The CTE this table name resolves to, following SQL visibility rules, or None.

    A WITH name is visible in its own query and in later CTEs, not in its own body (unless
    RECURSIVE) and not outside that query. A write target is always a real table.
    """
    parent = t.parent
    if t.db or (isinstance(parent, WRITE_NODES) and t.arg_key == "this"):
        return None
    if isinstance(parent, exp.Schema) and isinstance(parent.parent, exp.Insert):
        return None
    name = table_name(t)
    node: exp.Expr = t
    while node.parent is not None:
        parent = node.parent
        visible: list[exp.Expr] = []
        if isinstance(parent, exp.With):
            end = (node.index or 0) + bool(parent.args.get("recursive"))
            visible = parent.expressions[:end]
        else:
            with_ = parent.args.get("with_")
            if isinstance(with_, exp.With) and node is not with_:
                visible = with_.expressions
        for cte in reversed(visible):
            if _cte_name(cte) == name:
                return cte
        # after a WITH clause, continue above the query that owns it (that WITH is handled)
        node = parent.parent if isinstance(parent, exp.With) and parent.parent is not None else parent
    return None


def _check_tables(stmt: exp.Expr, policy: Policy, role: Role, known: frozenset[str] | None) -> PolicyResult | None:
    for t in stmt.find_all(exp.Table):
        if not t.name or _cte_reference(t) is not None:
            continue
        name, schema = table_name(t), (t.db or "").lower()
        if name.lower() in policy.restricted_tables or schema in policy.restricted_schemas or name.lower().startswith("pg_"):
            return _block("RESTRICTED_TABLE", f"access to {schema + '.' if schema else ''}{name} is not allowed")
        if schema and schema != "public":
            return _block("TABLE_NOT_ALLOWED", f"schema-qualified table {schema}.{name} is outside the allowed schema")
        if known is not None and name not in known:
            return _block("UNKNOWN_TABLE", f"table {name} is not in the gatekeeper's schema snapshot")
        if role.tables is not None and name not in role.tables:
            return _block("TABLE_NOT_ALLOWED", f"role {role.kind} may not use table {name}")
    return None


def _real_tables(stmt: exp.Expr) -> dict[str, set[str]]:
    """alias-or-name -> the tables bound to it anywhere in the statement (CTE references excluded)."""
    out: dict[str, set[str]] = {}
    for t in stmt.find_all(exp.Table):
        if t.name and _cte_reference(t) is None:
            out.setdefault(_binding_name(t), set()).add(table_name(t))
    return out


def _table_set(stmt: exp.Expr) -> frozenset[str]:
    return frozenset().union(*_real_tables(stmt).values())


def _is_order_by_output(col: exp.Column, cname: str) -> bool:
    """`ORDER BY name` refers to an output column of the same query, not to a table column."""
    ordered = col.parent
    order = ordered.parent if isinstance(ordered, exp.Ordered) else None
    query = order.parent if isinstance(order, exp.Order) else None
    return isinstance(query, exp.Query) and cname in _output_names(query)


def _is_query_body(node: exp.Expr | None) -> bool:
    """A real SELECT or set operation. A nested bracket (Subquery) is not one: it may wrap a join."""
    return isinstance(node, (exp.Select, exp.SetOperation))


def _is_derived_column(col: exp.Column, cname: str) -> bool:
    """True when an unqualified name can only come from a subquery or CTE in this query's FROM.

    Every FROM source must be one of those two. The check never looks at an outer query: if this
    query reads anything else (a table, a function, LATERAL, a bracketed join), the name is checked.
    """
    select = col.find_ancestor(exp.Select)
    if select is None:
        return False
    node: exp.Expr | None = col
    while node is not None and node is not select:
        if isinstance(node, exp.Join):  # inside ON only part of the FROM list is visible
            return False
        node = node.parent
    found = False
    for clause in (select.args.get("from_"), *(select.args.get("joins") or [])):
        if clause is None:
            continue
        source = clause.this
        cte = _cte_reference(source) if isinstance(source, exp.Table) else None
        if isinstance(source, exp.Subquery) and _is_query_body(source.this):
            names = _alias_columns(source) or _output_names(source.this)
        elif cte is not None:
            names = _alias_columns(source) or _alias_columns(cte) or _output_names(cte.this)
        else:
            return False
        found = found or cname in names
    return found


def _derived_qualifiers(stmt: exp.Expr) -> set[str]:
    """Aliases that name a subquery or CTE result; their bodies are checked on their own."""
    names = set()
    for sub in stmt.find_all(exp.Subquery, exp.Lateral):
        body = sub.this.this if isinstance(sub, exp.Lateral) and isinstance(sub.this, exp.Subquery) else sub.this
        if _is_query_body(body) and _alias_ident(sub) is not None:
            names.add(_fold(_alias_ident(sub)))
    names |= {_fold(_alias_ident(v)) for v in stmt.find_all(exp.Values) if _alias_ident(v) is not None}
    names |= {_binding_name(t) for t in stmt.find_all(exp.Table) if t.name and _cte_reference(t) is not None}
    return names


def _check_columns(stmt: exp.Expr, role: Role) -> PolicyResult | None:
    if role.tables is None:
        return None
    tables = _real_tables(stmt)
    names = _table_set(stmt)
    if all(role.tables[t].read == "*" for t in names):
        return None  # nothing to hide from this role in this statement

    def refuse(reason: str) -> PolicyResult:
        return _block("COLUMN_NOT_ALLOWED", reason, is_write=False)

    def readable(cname: str, candidates: Iterable[str]) -> bool:
        # fail closed: without column metadata the name could belong to any candidate table
        return all(role.tables is not None and role.tables[t].can_read(cname) for t in candidates)

    for sub in stmt.find_all(exp.Subquery):
        if not _is_query_body(sub.this) and _alias_ident(sub) is not None:
            return refuse("an alias on a bracketed join hides which table a column comes from")
    for t in stmt.find_all(exp.Table):
        alias = t.args.get("alias")
        if _cte_reference(t) is None and isinstance(alias, exp.TableAlias) and alias.columns:
            return refuse(f"column aliases on table {t.name} could rename hidden columns")
    for join in stmt.find_all(exp.Join):
        if join.method == "NATURAL":
            return refuse("NATURAL JOIN matches columns that are not named; use ON")
        for ident in join.args.get("using") or []:
            if not readable(_fold(ident), names):
                return refuse(f"column {_fold(ident)} is not allowlisted on {sorted(names)}")
    derived = _derived_qualifiers(stmt)
    for star in stmt.find_all(exp.Star):
        parent = star.parent
        qualifier = _fold(parent.args.get("table")) if isinstance(parent, exp.Column) and parent.table else None
        if qualifier and qualifier not in tables and qualifier not in derived:
            return refuse(f"unknown qualifier {qualifier}")
        targets = tables.get(qualifier, set()) if qualifier else names
        for tname in sorted(targets):
            if role.tables[tname].read != "*":
                return refuse(f"SELECT * on {tname} would expose columns outside the allowlist")
    for col in stmt.find_all(exp.Column):
        if isinstance(col.this, exp.Star):
            continue
        cname = _fold(col.this if isinstance(col.this, exp.Identifier) else col.name)
        qualifier = _fold(col.args.get("table")) if col.table else None
        if qualifier:
            if qualifier not in tables and qualifier not in derived:
                return refuse(f"unknown qualifier {qualifier}")
            for tname in sorted(tables.get(qualifier, set())):
                if not role.tables[tname].can_read(cname):
                    return refuse(f"column {tname}.{cname} is not allowlisted")
        elif _is_order_by_output(col, cname) or _is_derived_column(col, cname):
            continue
        elif cname in tables or not readable(cname, names):
            return refuse(f"column {cname} is not allowlisted on {sorted(names)}")
    return None


def _check_write(node: exp.Expr, stmt: exp.Expr, policy: Policy, role: Role) -> PolicyResult | None:
    tables = _table_set(stmt)
    if node is not stmt:
        return _block("NESTED_WRITE", "data-modifying statements inside CTEs/subqueries are not allowed", tables=tables)
    if role.kind == "read_only":
        return _block("ROLE_READ_ONLY", "this agent's role is read_only", tables=tables)
    target = node.this if isinstance(node.this, exp.Table) else node.find(exp.Table)
    tname = table_name(target) if isinstance(target, exp.Table) else ""
    access = role.tables.get(tname) if role.tables is not None else None
    if isinstance(node, exp.Insert):
        conflict = node.args.get("conflict")
        if conflict is not None and conflict.args.get("expressions"):
            return _block("UPSERT_UPDATE", "INSERT ... ON CONFLICT DO UPDATE bypasses version checks", tables=tables)
        if role.tables is not None and (access is None or not access.insert):
            return _block("WRITE_NOT_ALLOWED", f"role {role.kind} may not INSERT into {tname}", tables=tables)
        return None
    verb = type(node).__name__.upper()
    if isinstance(node, exp.Delete) and role.tables is not None and (access is None or not access.delete):
        return _block("WRITE_NOT_ALLOWED", f"role {role.kind} may not DELETE from {tname}", tables=tables)
    where = node.args.get("where")
    if where is None:
        return _block("NO_WHERE", f"{verb} without WHERE touches every row", tables=tables)
    if is_tautology(where.this):
        return _block("TAUTOLOGICAL_WHERE", f"{verb} WHERE clause is always true: {where.this.sql('postgres')}", tables=tables)
    if isinstance(node, exp.Update):
        for assignment in node.expressions:
            col = assignment.this
            cname = col.name.lower() if isinstance(col, exp.Column) else ""
            if cname == policy.version_column:
                return _block("VERSION_TAMPER", f"the {policy.version_column} column is managed by the gatekeeper", tables=tables)
            if role.tables is not None and (access is None or not access.can_update(cname)):
                return _block("WRITE_NOT_ALLOWED", f"role {role.kind} may not UPDATE {tname}.{cname or '?'}", tables=tables)
    return None


def check(
    sql: str,
    policy: Policy,
    role: Role,
    known_tables: Iterable[str] | None = None,
    allowed_functions: frozenset[str] = DEFAULT_ALLOWED_FUNCTIONS,
) -> PolicyResult:
    known = frozenset(known_tables) if known_tables is not None else None
    try:
        statements = parse(sql)
    except SqlglotError as e:
        return _block("PARSE_ERROR", f"SQL could not be parsed; refusing to guess: {str(e).splitlines()[0]}")
    if not statements:
        return _block("EMPTY", "no SQL statement found", is_write=False)
    if len(statements) > 1:
        return _block("MULTI_STATEMENT", f"{len(statements)} statements in one call; send exactly one")

    stmt = statements[0]
    tables = _table_set(stmt)
    writes = [n for n in stmt.walk() if isinstance(n, WRITE_NODES)]
    is_read = isinstance(stmt, exp.Query) and not writes

    bad_ddl = next((n for n in stmt.walk() if isinstance(n, ALWAYS_BLOCKED_DDL)), None)
    if bad_ddl is not None:
        return _block("DDL_BLOCKED", f"{type(bad_ddl).__name__.upper()} is never allowed", tables=tables)
    is_ddl = isinstance(stmt, ADMIN_DDL)
    if is_ddl and role.kind != "admin":
        return _block("DDL_BLOCKED", f"{type(stmt).__name__.upper()} needs the admin role", tables=tables)
    if not is_ddl and not isinstance(stmt, (exp.Query, exp.Insert, exp.Update, exp.Delete)):
        return _block("STATEMENT_NOT_ALLOWED", f"{type(stmt).__name__} statements are not allowed", tables=tables)
    foreign = next((n for n in stmt.walk() if isinstance(n, FOREIGN_STATEMENTS)), None)
    if foreign is not None:
        return _block("STATEMENT_NOT_ALLOWED", f"{type(foreign).__name__} is not allowed inside a statement", tables=tables)

    blocked = _check_tables(stmt, policy, role, None if is_ddl else known)
    if blocked:
        return PolicyResult(False, blocked.rule_id, blocked.reason, is_write=not is_read, tables=tables)

    allowed_fns = allowed_functions | role.allow_functions
    for fn in stmt.find_all(exp.Func):
        if isinstance(fn, OPERATOR_NODES):
            continue  # sqlglot models AND/OR/NOT/+/= as Func subclasses; they are operators, not calls
        fname = function_name(fn)
        if fname in role.allow_functions:
            continue
        if fname not in allowed_fns or fname in policy.denied_functions:
            return _block(
                "FUNCTION_NOT_ALLOWED", f"function {fname}() is not on the allowlist", is_write=not is_read, tables=tables
            )

    if _has_unicode_identifier(sql):
        return _block("UNICODE_IDENTIFIER", 'names written as U&"..." are not allowed', is_write=not is_read, tables=tables)
    if catalog_type := _catalog_type(stmt):
        return _block(
            "TYPE_NOT_ALLOWED", f"type {catalog_type} reads the system catalogs", is_write=not is_read, tables=tables
        )

    if not is_ddl:
        blocked = _check_columns(stmt, role)
        if blocked:
            return PolicyResult(False, blocked.rule_id, blocked.reason, is_write=not is_read, tables=tables)
    for node in writes:
        blocked = _check_write(node, stmt, policy, role)
        if blocked:
            return blocked

    return PolicyResult(True, None, "allowed", statement=stmt, is_write=not is_read, is_ddl=is_ddl, tables=tables)


def fingerprint(sql: str) -> str:
    """Normalise a query so retries that differ only in literals compare equal."""
    try:
        statements = parse(sql)
    except SqlglotError:
        return " ".join(sql.lower().split())
    normalised = [
        s.transform(lambda n: exp.Placeholder() if isinstance(n, exp.Literal) else n).sql("postgres") for s in statements
    ]
    return "; ".join(normalised).lower()
