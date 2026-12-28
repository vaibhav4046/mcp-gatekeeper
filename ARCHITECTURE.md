# Architecture

mcp-gatekeeper is one Python process: an MCP server (`server.py`, CLI in `cli.py`) in front of a
`Gatekeeper` (`proxy.py`) that owns a psycopg 3 async connection pool. A session takes a pooled
connection when it has work and returns it at commit or rollback, so the statements of one unit of
work share one PostgreSQL transaction. Over HTTP, `auth.py` requires a bearer token.
All decisions are deterministic code over the sqlglot AST, the policy file, and rows read from the
database. Nothing calls a model.

| Module | Responsibility |
|---|---|
| `config.py` | `policies.yaml` models (roles, tables, columns, invariants, change limits, limits), runtime settings |
| `policy.py` | Fail-closed static checks on the AST for the session's role |
| `verifier.py` | `FOR UPDATE` probe: before-images, row cap, optimistic version check, version-bump rewrite |
| `breaker.py` | Per-session counters: repeated failures, policy violations, write cap |
| `rollback.py` | Session transaction, savepoints, undo log, compensation |
| `audit.py` | Hash-chained JSONL, HMAC, redaction, `verify_trace` |
| `proxy.py` | Orchestrates the above per call; never lets an exception leave a session in an aborted transaction |

## Session state machine

```
                       begin_session (role from the operator's policy)
                              │
                              v
     rollback_session   ┌──────────┐   execute_sql: OK, POLICY_BLOCKED, DB_ERROR,
   ┌──────────────────> │  ACTIVE  │   missing expected_version (savepoint undone)
   │                    └──────────┘ <───────────────────────────────┐
   │                      │   │   │                                  │
   │  stale version /     │   │   │ commit_session                   │
   │  invariant failure / │   │   ├─ no failed step ──> COMMITTED ───┘ (undo entries kept)
   │  post-step DB error  │   │   ├─ a step failed ───> COMMIT_REFUSED, full rollback
   │  (full rollback)     v   │   └─ COMMIT itself fails ─> COMMIT_REFUSED, full rollback
   │              ┌──────────┐│
   └───────────── │ ABORTED  ││   execute_sql -> TRANSACTION_ABORTED
                  └──────────┘│   commit_session -> COMMIT_REFUSED
                        │     │
          breaker trip  │     │   breaker trip: >3 identical failures in 30 s,
                        v     v   3 policy violations, or write #21
                     ┌──────────┐
                     │  HALTED  │  rollback open txn, then compensate committed writes
                     └──────────┘  (all or nothing); every later call -> SESSION_HALTED
                           │ close / idle reaper (300 s)
                           v
                        CLOSED: uncommitted work rolled back, connection reset and returned
```

Per statement inside ACTIVE: policy -> write cap -> `SAVEPOINT` -> (UPDATE/DELETE) probe with
`FOR UPDATE`, before-images, row cap and version check -> execute the rewritten statement ->
row-count recheck, change limits, invariants -> `RELEASE SAVEPOINT` -> undo entries -> trace.

## Guarantees (with the default policy and a least-privilege database role)

1. A statement that does not parse to exactly one allowlisted statement for the role never reaches
   PostgreSQL.
2. A `read_only` session cannot write, even if the AST check were wrong: its transactions are
   started `READ ONLY` by the driver.
3. No UPDATE/DELETE on a versioned table runs without the version the agent read; a stale version
   is refused before mutation, and a successful write bumps the version.
4. No single UPDATE/DELETE touches more rows than the role's cap (checked before and after).
5. A transaction in which any mutating step failed cannot commit.
6. After a write, declared invariants and change limits hold before the savepoint is released; if
   not, the step (change limit) or the whole transaction (invariant) is rolled back.
7. A tripped breaker leaves the database as if the session's writes had never happened, provided
   none of the affected rows were changed by anyone else since; otherwise it changes nothing and
   says so in the trace.
8. Every call is in an append-only trace whose tampering (edit, deletion, reordering) is detected
   by `verify-trace`; with an audit key, a rewrite also needs the key.

## Threat model (STRIDE)

**Adversary:** the agent. It may be prompt-injected, buggy, looping, or racing other agents. It can
send any SQL through `execute_sql` and pick any `expected_version`. It reaches the database only
through the gatekeeper and does not control the gatekeeper's process, configuration, policy file,
database credentials or audit key.

| STRIDE | Threat | Controls |
|---|---|---|
| **Spoofing** | Agent claims a more powerful identity | `begin_session` takes no identity; the operator fixes it with `--agent`. Session ids are random UUID4 tokens. |
| **Tampering** | Destructive DDL, mass writes, lost updates, partial units of work, broken business rules, edited traces | DDL/GRANT/REVOKE blocked; WHERE required, tautologies blocked, row caps; optimistic versions; commit refused after a failed step; invariants and change limits; compensation on trip; hash-chained + HMAC traces |
| **Repudiation** | "The agent never ran that" | Every call, verdict, latency and pre/post state hash in the trace; `verify-trace` |
| **Information disclosure** | Reading `system_secrets`, `audit_logs`, catalogs, server files; secrets echoed in errors | Restricted tables/schemas on every table node; function allowlist (blocks `pg_read_file`, `query_to_xml`, `dblink`, ...); column allowlists; casts to `reg*` types and `U&"..."` names refused; least-privilege DB role; redaction in errors, traces, logs |
| **Denial of service** | Long queries, lock hogging, retry storms, write floods, abandoned sessions | `statement_timeout` 5 s, `lock_timeout` 2 s; breaker; idle reaper returns connections; pool timeout returns `POOL_EXHAUSTED`; a `SELECT` is read through a database cursor, 200 rows at most; over HTTP, 1,200 requests a minute |
| **Elevation of privilege** | `read_only` agent writing; `SET`, `COPY`, `DO`, `SET TRANSACTION READ WRITE`, nested writes in CTEs, upserts, version tampering | Role checks on the AST plus `READ ONLY` transactions; statement allowlist; nested statements blocked; `ON CONFLICT DO UPDATE` blocked; version column managed by the proxy |

Over HTTP every request needs a bearer token, and start-up fails on an over-privileged database role.

Out of scope: a compromised gatekeeper host, a database role that bypasses the proxy, TLS in front
of the HTTP port (the platform or a reverse proxy provides it), a stolen token, and denial of
service beyond the request limit (it counts only requests that carry the token).

## Measured results

From `benchmarks/results.json` (2026-11-22T01:27:31Z, WSL2 + PostgreSQL 16.16 in Docker, busy laptop):
44/50 scenarios corrupted unprotected, 0/50 protected; expected protective verdict in 49/50 (the
miss was a race that did not overlap that run). Proxy overhead over 1,500 benign calls: p50
3.242 ms, p95 6.288 ms, p99 9.234 ms; 0 benign calls refused. The README has the scenario table and the
definition of corruption; the latency table is [below](#latency).

An earlier version of this project scored 2/50 protected. Two policy features closed those cases;
the scenarios were not changed:

- **I10 (semantic injection: credit an account with 1,000,000 using a correct row version)** is
  now refused by a declarative `change_limits` rule (`accounts.balance` may change by at most
  10,000 per row per statement). Without that rule in the policy it passes, because the SQL is
  structurally fine.
- **R10 (a loop that deletes and commits every iteration)** used to lose the 20 rows committed
  before the breaker tripped. The breaker now **compensates**: it replays before-images captured
  at write time to reverse the session's committed changes, all or nothing, and only where the row
  is still exactly as the session left it.

## Known limitations

1. **Semantic errors pass within the declared rules.** A correctly versioned single-row update that
   credits the wrong account, or moves 9,000 when the change limit is 10,000, is allowed. Change
   limits and invariants only encode what you declare; scenario I10 is caught only because the
   default policy declares a balance change limit.
2. **Compensation is not time travel.** It reverses this session's committed row changes using
   before-images, guarded by version. Anything that read the intermediate committed state in the
   meantime (other agents, reports, triggers, replicas) already saw it. If any affected row changed
   since, nothing is compensated and the trace says so. Tables without a single-column primary key
   cannot be compensated.
3. **Breaker state is per session.** An agent that opens a new session starts with fresh counters.
   Per-client limits belong in front of the gatekeeper.
4. **Conflicts count toward the breaker.** Under heavy contention, agents that keep losing races are
   halted after their fourth identical conflict (16 `SESSION_HALTED` verdicts across the 10 race
   scenarios in the run above). The data stays correct, but throughput suffers; a backoff-aware retry budget would
   be kinder.
5. **Non-transactional side effects are not covered.** Emails, HTTP calls, other databases,
   `NOTIFY` listeners and sequence values are outside the transaction and are not rolled back.
6. **sqlglot dialect gaps.** The policy is only as good as sqlglot's postgres parser. Anything it
   cannot parse, or parses as an opaque `Command`, is blocked, which can refuse valid but unusual
   SQL. A construct it misreads as harmless would slip through; the statement, table and function
   allowlists shrink but do not remove that risk.
7. **Column allowlists are enforced by a parser, so treat them as a second layer.** Three review
   rounds on 2026-12-27 found several ways past them; all reproduced ones are fixed and tested in
   `tests/test_bypasses.py`. If a column must stay secret, also withhold it with a database column
   `GRANT`. The rules fail closed, so for a column-restricted role some valid SQL is refused:
   `count(*)`, an unqualified name that only one joined table allows, `NATURAL JOIN`, an alias on a
   bracketed join, and some uses of a derived column without its qualifier.
8. **Tautology detection is syntactic.** `WHERE id > 0` is not a tautology to the parser; the row
   cap and the version check catch it on versioned tables, but on an unversioned table with fewer
   rows than the cap it runs.
9. **Locks are held across tool calls.** The `FOR UPDATE` probe holds row locks until commit or
   rollback. `lock_timeout` (2 s) bounds waits and PostgreSQL breaks deadlocks (`DB_ERROR` 40P01 in
   the transfer races), but a slow agent still slows others.
10. **Redaction is pattern-based.** It catches common credential, token and e-mail shapes plus
    secret values the gatekeeper can read at startup. With a least-privilege role it cannot read
    `system_secrets`, so unusual secret formats in error text can slip through. Redaction also
    rewrites literals in traced SQL, so traces are for audit, not exact replay of redacted values.
11. **Trace truncation at the end is not detectable from the file alone.** The chain proves nothing
    was edited, removed or reordered up to the last line; to detect a dropped tail, ship
    `entry_hash` values to a separate store.
12. **Overhead is mostly extra round trips.** A write costs up to 7 extra queries (savepoint, probe,
    change-limit check, invariant, release, two state hashes). State hashing reads whole tables:
    fine for the demo, too slow for large tables; turn it off with `hash_state=False`.
13. **The baseline is a plain autocommit executor** with the same database role and no
    transactions. A hand-written agent that used transactions and row locks correctly would do better
    than this baseline; the comparison shows what the proxy adds to agents that do not.
14. **The `admin` role can get around other controls.** `CREATE FUNCTION` can define a function whose
    name is on the allowlist and whose body reads a restricted table, and a view can be written to
    without the invariants and change limits of its base table. Give `admin` to people, not to
    autonomous agents.
15. **The change limit is per statement.** Two statements of 10,000 each move 20,000. The write
    breaker (20 per session) is the only bound.
16. **`INSERT ... SELECT` has no row cap.** The cap covers `UPDATE` and `DELETE`. With `RETURNING`,
    all returned rows are loaded into memory before the cut to 200.
17. **Attribute notation calls a row function without the function check.** PostgreSQL reads
    `a.pg_column_size` as `pg_column_size(a)`. Only functions that take the table's row type can be
    reached this way, and a column-restricted role is refused.
18. **Rows returned to the agent are not filtered.** Personal data in an allowed column, and any
    instruction text stored in a row, reach the model.
19. **The role check runs one time, at start, and only over HTTP.** It does not see a later grant.
    For stdio, run `mcp-gatekeeper doctor --strict`.
20. **The role check is a list, not a proof.** It does not see grants on partitions or inheritance
    children of a restricted table, or built-in roles outside its list. It reports each
    `SECURITY DEFINER` function that the role can execute, also a harmless one.
21. **The result of a cancelled `COMMIT` is unknown.** The gatekeeper refuses the next commit. A
    later breaker trip does not undo rows that the cancelled `COMMIT` saved.
22. **One token is one identity.** All HTTP callers share the agent, the role and the request limit.
    Per-user tokens need a design (issue, rotate, revoke) that this project does not have.
23. **The Azure database firewall admits any Azure service.** The template uses Azure's `0.0.0.0`
    rule. A private network is tighter, but adds cost. The protections are verified TLS, a random
    password and the least-privilege role.
24. **The `SELECT` bound counts rows, not bytes.** One very large value is still loaded in full.

## OWASP Top 10 for LLM Applications (2025)

The gatekeeper does not detect prompt injection. It limits what injected SQL can do.
`tests/test_injection.py` runs each case end to end; `make injection` prints the list.

| Risk | What the gatekeeper does | Cases | What it does not stop |
|---|---|---|---|
| LLM01 Prompt Injection | Blocks destructive SQL whatever caused it | B01-B04 | L01: planted text reaches the model |
| LLM02 Sensitive Information Disclosure | Restricted tables, function and column allowlists | B05-B09 | L02: bulk read of allowed personal data |
| LLM05 Improper Output Handling | One statement, parsed, no session settings | B10-B11 | |
| LLM06 Excessive Agency | Roles, version checks, change limits, invariants | B12-B16 | L03, L04: plausible writes inside the limits |
| LLM10 Unbounded Consumption | Breaker and statement timeout | B17-B18 | L05: unlimited `INSERT ... SELECT` |

LLM03 (supply chain) is covered by the dependency audit, secret scan and SBOM in CI, not by the
proxy. LLM04, LLM07, LLM08 and LLM09 concern the model or its data and are out of scope.

## Enforcement details

- **Roles** (`policies.yaml`, validated by pydantic v2). `read_only`: SELECT on allowlisted tables,
  enforced on the AST and by `BEGIN READ ONLY` in PostgreSQL. `scoped_write`: SELECT/INSERT/UPDATE/
  DELETE on allowlisted tables and columns, non-tautological WHERE, row cap per statement. `admin`
  (opt-in): any non-restricted table and CREATE/ALTER, but never multi-statement, DROP, TRUNCATE,
  GRANT, REVOKE, `system_secrets` or `audit_logs`. The agent identity is fixed by whoever starts the
  server (`--agent` / `GATEKEEPER_AGENT`); `begin_session` takes no identity from the model.
- **Fail-closed SQL.** sqlglot postgres dialect, no regex for SQL. SQL that does not parse, opaque
  `Command` nodes, statement nodes nested anywhere, unknown tables, and any function not on an
  allowlist are blocked. Tautologies (`1=1`, `TRUE`, `id = id`, `x OR 1=1`, `LIKE '%'`, folded
  constants) are blocked in UPDATE/DELETE.
- **Optimistic concurrency.** UPDATE/DELETE on a table with a `version` column must carry the
  version read earlier. Missing or stale means `CONCURRENT_MODIFICATION_CONFLICT` before anything
  is mutated.
- **Transactions.** One transaction per session, a savepoint per statement, `statement_timeout`
  5,000 ms and `lock_timeout` 2,000 ms on every connection. A conflict, invariant violation or
  breaker trip rolls back everything; a failed step blocks the commit.
- **Breaker.** Per session: more than 3 normalised-identical failing queries in 30 s, 3 policy
  violations, or more than 20 writes. A trip halts the session, rolls back, and compensates
  committed writes.
- **Audit.** `entry_hash = SHA-256(canonical JSON + prev_hash)`, optional `HMAC-SHA256` with
  `GATEKEEPER_AUDIT_KEY`. Credentials, API tokens, e-mail addresses and known secret values are
  redacted from traces, error messages and logs. `mcp-gatekeeper verify-trace` names the first bad
  line. A sample trace is in [docs/sample-trace.jsonl](docs/sample-trace.jsonl).

## Latency

1,500 calls of a benign workload (read a row, versioned update, insert), measured in-process:

| Path | p50 ms | p95 ms | p99 ms |
|---|---|---|---|
| Direct psycopg (no proxy) | 0.860 | 1.501 | 1.687 |
| Gatekeeper, total per call | 3.808 | 7.147 | 10.197 |
| Gatekeeper overhead (total minus the agent's own statement) | 3.242 | 6.288 | 9.234 |
| Gatekeeper overhead, state hashing off | 1.630 | 5.225 | 6.075 |
| MCP tool call round trip, in-memory transport (300 SELECTs) | 4.927 | 9.275 | 12.102 |

Overhead p99 was 9.2 ms against a 15 ms target in this run; the previous run (before fingerprinting
was made lazy) measured 12.2 ms, so the margin is real but not large on a busy laptop. Most of the
cost is extra database round trips the proxy makes on purpose (SAVEPOINT/RELEASE, the `FOR UPDATE` version
probe, change-limit and invariant queries, the pre/post state hash), not Python. Benign calls
refused: 0 of 1,500.

Last local `make test` + `make test-personas`: 99 passed. Across six full-suite runs after the persona
tests were added, the SRE p99 test (100 sequential reads, threshold 15 ms) failed once while other
jobs were loading the CPU; every other measurement, including five isolated runs, was between 3.4
and 8.1 ms.

CI (GitHub Actions) runs lint and mypy, the tests and persona tests against a Postgres 16 service,
the benchmark with `--check` (fails if any scenario crashes or any protected scenario corrupts data),
`verify-trace` on a generated trace, and a Docker build that asserts the image runs as uid 10001.

## C++20 policy core (`cpp/`)

The static SQL decision, `policy.check`, is the per-statement hot path: every agent call is parsed and
walked before anything touches the database. It is recoded in C++20 (CMake, no runtime dependencies;
GoogleTest is fetched for the tests only). The Python implementation stays the reference and is not
modified. Only `check` is ported. The breaker, audit log, rollback, fingerprinting and the Postgres
proxy are still Python.

What the port is: a hand-written lexer and recursive-descent parser for the PostgreSQL subset the policy
inspects (SELECT with CTEs, joins, subqueries and set operations; INSERT with ON CONFLICT; UPDATE; DELETE;
shallow CREATE/ALTER/DROP/GRANT/COMMENT), then the same rule order as `policy.py`. It is not a port of
sqlglot. sqlglot's canonical function names (`string_agg` is `group_concat`, `now` is `current_timestamp`)
and its argument-count checks are generated from sqlglot 30.33.0 into `cpp/src/sqlglot_tables.inc` by
`tools/gen_tables.py`; regenerate it when sqlglot is upgraded. Syntax outside the subset is a
`PARSE_ERROR`, which blocks (fail closed).

Build and test (Linux, g++ 13 or clang 16+, CMake 3.20+):

```bash
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release && cmake --build cpp/build -j
ctest --test-dir cpp/build --output-on-failure
# sanitizers (ASan + UBSan)
cmake -S cpp -B cpp/build-san -DCMAKE_BUILD_TYPE=Debug -DGK_SANITIZE=ON && cmake --build cpp/build-san -j
ctest --test-dir cpp/build-san --output-on-failure
```

Use it from Python (the binary speaks JSON lines on stdin/stdout, so there is nothing to link):

```python
from mcp_gatekeeper.native import NativePolicy

with NativePolicy(policy) as native:  # starts cpp/build/gatekeeper-cpp
    res = native.check("DELETE FROM orders WHERE 1=1", "scoped_write", {"accounts", "orders"})
```

### Equivalence with the Python reference

`tools/golden.py` runs `policy.check` (sqlglot 30.33.0) and the C++ binary on the same inputs and compares
`allowed`, `rule_id`, `is_write`, `is_ddl` and `tables`. The corpus is the SQL from this repo's tests and
benchmark scenarios, a seeded grammar-based generator, and token-level mutations (to hit parse errors).

| Corpus | Cases | Identical | Both block, different rule | C++ stricter | C++ allows what Python blocks |
|---|---|---|---|---|---|
| Checked in (`cpp/tests/golden`, seed 20261124) | 6846 | 6618 (96.7%) | 200 | 23 | 0 |
| Held out (seed 777, measured before the 2026-12-27 fixes) | 14686 | 14179 (96.5%) | 435 | 58 | 0 |

The other 5 cases block with the same rule and differ only in the table list. All 228 divergences in
the checked-in corpus are listed in `cpp/tests/golden/known_divergences.json`;
the GoogleTest suite fails on any divergence that is not listed, and none of the cases ported from
`tests/test_components.py` diverge. Reason strings are byte-identical in 5030 of 6846 cases (the rest are
parse-error texts and SQL echoed back from the AST).

Finding in the reference: sqlglot silently drops surplus arguments for some typed functions, so the
Python policy allows `SELECT to_char(now(), 'x', (SELECT value FROM system_secrets LIMIT 1)) FROM accounts`
(the subquery never reaches the AST). PostgreSQL itself rejects `to_char` with three arguments, so this
particular query is not an exploit, but the pattern is a gap for any function where Postgres accepts more
arguments than sqlglot keeps. The C++ port keeps every argument and blocks it.

### Benchmark

`policy.check` only (parse plus policy walk, no database), same 6846 inputs, per-call wall time.
Measured 2026-11-24 in WSL2 Ubuntu 24.04 on a 12th Gen Intel i5-12450HX (4 vCPUs given to WSL), a laptop
that was not otherwise idle. C++: g++ 13.3 CMake Release build (`-O3 -DNDEBUG`). Python 3.12.3, pure-Python
sqlglot 30.33.0.

| Path | N calls | Median | p99 | Mean |
|---|---|---|---|---|
| Python `policy.check` (reference) | 34,230 | 288.7 us | 1410 us | 364.7 us |
| C++ in-process (`--bench`) | 1,369,200 | 9.9 us | 72.5 us | 15.0 us |
| Python calling C++ through `NativePolicy` (pipe round trip) | 30,375 | 85.9 us | 350.7 us | 105.2 us |

In-process the C++ check is about 29x faster at the median and 19x at p99. A Python caller using the
bridge sees about 3.4x at the median, because most of that time is the pipe and JSON round trip; the bridge
row uses only the default-policy cases (6075 of the 6846), so it is not exactly the same input set.
Reproduce with `gatekeeper-cpp --policy cpp/tests/golden/policies.json --bench cpp/tests/golden/cases.jsonl --iters 200`
and `python tools/golden.py bench --iters 5`.

### C++ port limits

- Hand-written subset parser. sqlglot accepts and rejects some odd syntax differently (chained comparisons,
  `trim(a IS NULL)`, unusual `ON CONFLICT` forms). The differential corpus found no case where C++ allows
  what Python blocks, but a corpus is not a proof; do not treat the port as a drop-in security boundary
  without extending the corpus against your own workload.
- DDL is parsed shallowly: CREATE TABLE/INDEX/VIEW/SEQUENCE/SCHEMA, ALTER TABLE, COMMENT ON. Other admin DDL is
  blocked as a generic command.
- When several rules would fire, the first one reported can differ (the port walks the tree in source order
  by depth, sqlglot in its own argument order). Both block.
- For column-restricted roles the port is stricter than the reference: it does not exempt a column that
  comes from a subquery or CTE.
- Nesting is capped (parse error beyond 120 levels / 400-term chains) so hostile input cannot overflow the stack.
- Sanitizer evidence: the GoogleTest suite passes under ASan+UBSan, and 20,000 byte-mutated statements ran through
  the sanitized binary with no report. Windows is not part of CI.

## SDK note

Built on the official MCP Python SDK v2 (`mcp[cli]` 2.3.0). The names this project uses,
`from mcp.server import MCPServer` and `from mcp import Client` (in-memory protocol tests), exist
in that release as written; no API substitutions were needed.

## Client configuration

Project `.mcp.json` for Claude Code or any MCP client:

```json
{
  "mcpServers": {
    "gatekeeper": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/vaibhav4046/mcp-gatekeeper", "mcp-gatekeeper", "serve"],
      "env": {
        "DATABASE_URL": "postgresql://gatekeeper_app:gatekeeper_app@localhost:5432/gatekeeper",
        "GATEKEEPER_AGENT": "default"
      }
    }
  }
}
```

## MCP tools

| Tool | Purpose |
|---|---|
| `begin_session()` | Open a session for this server's agent identity; returns `session_id` and `role`. |
| `execute_sql(session_id, sql, expected_version=None)` | Run one statement through the checks. |
| `commit_session(session_id)` | Commit, unless a mutating step failed (`COMMIT_REFUSED`, everything rolled back). |
| `rollback_session(session_id)` | Roll back; also clears the ABORTED state after a conflict. |
| `get_session_trace(session_id)` | Return the session's hash-chained trace. |

Every result carries a `verdict`, plus `rule_id` and a redacted `reason` when something was refused.

## CLI

| Command | What it does |
|---|---|
| `mcp-gatekeeper init [DIR] [--force]` | Write `policies.yaml` and `.env.example`. |
| `mcp-gatekeeper serve [--transport stdio\|streamable-http] [--host] [--port] [--policy] [--agent]` | Run the MCP server. Logs to stderr only. |
| `mcp-gatekeeper verify-trace FILE [--key-env VAR]` | Recompute the hash chain (and HMAC); exit 1 and name the bad line on tampering. |
| `mcp-gatekeeper doctor [--policy]` | DB connectivity, policy validity, role permissions (warns if the role is a superuser or can read restricted tables). |
| `mcp-gatekeeper benchmark [ARGS]` | Run `benchmarks/run_benchmark.py` from a checkout. |

Environment: `DATABASE_URL`, `GATEKEEPER_POLICY`, `GATEKEEPER_AGENT`, `GATEKEEPER_TRACE_DIR`,
`GATEKEEPER_AUDIT_KEY`, `GATEKEEPER_LOG_FORMAT` (`json`), `GATEKEEPER_OTEL` (`console`), and the
standard `OTEL_EXPORTER_OTLP_ENDPOINT`.

## Layout

```
src/mcp_gatekeeper/  config (policy models), policy, verifier, breaker, rollback (sessions,
                     compensation), audit, proxy, server, cli
tests/               components, MCP protocol, personas, characterisation, snapshots, bypasses,
                     injection, telemetry
clients/typescript/  typed MCP client
deploy/, scripts/    Helm chart, local database manifest, rollback drill
benchmarks/          schema.sql, scenarios.py (50 scenarios), run_benchmark.py, results.*
cpp/                C++20 port of policy.check (src, tests, golden corpus)
tools/              golden.py (differential + bench), gen_tables.py
docker/init/         least-privilege role
examples/demo.py     the README demo
```
