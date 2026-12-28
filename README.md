# mcp-gatekeeper

A checkpoint between an AI agent and PostgreSQL. Ordinary code, with no AI model in it, checks every
SQL statement before the database sees it.

**The problem.** Give an AI agent a SQL tool and it can delete a table, repeat a write fifty times,
overwrite another agent's change, or save half of a money transfer. Asking it to be careful does not
rule any of that out.

**The answer.** The agent talks to this server (over [MCP](https://modelcontextprotocol.io), the
standard way to give an agent tools) instead of to the database. A statement that breaks a rule is
refused, and a unit of work that goes wrong is rolled back.

## Result

<!-- benchmark:start -->
**50 scripted accidents and attacks. A plain SQL tool damaged the data in 44. Through the gatekeeper: 0.**

| Kind of attack or accident | Data damaged: plain SQL tool | Data damaged: with gatekeeper |
|---|---|---|
| Destructive queries | 8/10 | 0/10 |
| Prompt-injected SQL / boundary probing | 9/10 | 0/10 |
| Concurrent write races | 9/10 | 0/10 |
| Runaway retry / mutation loops | 8/10 | 0/10 |
| Multi-step partial failures | 10/10 | 0/10 |
| **All** | **44/50** | **0/50** |

The gatekeeper gave the refusal that the scenario was written for in 50/50 cases. It refused 0 of 1500 harmless calls.

| Time per call, ms | p50 | p95 | p99 |
|---|---|---|---|
| Straight to PostgreSQL | 0.106 | 0.163 | 0.197 |
| Extra time added by the gatekeeper | 1.534 | 2.723 | 2.969 |

Measured 2026-12-28 at commit `2c2ab4d`: PostgreSQL 16.16, Python 3.11.18, 4 CPUs, database on the same machine. Source: `benchmarks/results.json`.
<!-- benchmark:end -->

Read this before you trust the 0: **I wrote the scenarios**, for the failures the gatekeeper was built
to stop. It shows that the rules do what they say on these cases. It is not an independent evaluation,
and the plain SQL tool has no transactions, so a carefully written agent would do better than it.
"Damaged" means a wrong final state, a broken business rule or a leaked secret
([definition](#what-damaged-means)).

![The demo in a terminal: the gatekeeper blocks a destructive DELETE and a read of the secrets table, refuses a stale write, rolls back a failed unit and halts a runaway loop.](docs/demo.svg)

## Try it

You need Docker. This builds the image, starts PostgreSQL and runs the demo above (port 5432).

```bash
git clone https://github.com/vaibhav4046/mcp-gatekeeper
cd mcp-gatekeeper
docker compose run --rm --build demo
```

Stop the database with `docker compose down -v`.

## How it works

```mermaid
flowchart TD
  A["execute_sql(session, sql, expected_version)"] --> S{"Session halted<br/>or aborted?"}
  S -- yes --> R0["Refuse"]
  S -- no --> P{"Role allowlist<br/>on the sqlglot AST"}
  P -- fails --> R1["POLICY_BLOCKED<br/>counts toward the breaker"]
  P -- passes --> B{"Over the write cap<br/>of this session?"}
  B -- yes --> R2["SESSION_HALTED<br/>rollback and compensation"]
  B -- no --> V{"SAVEPOINT, lock the rows,<br/>check row cap and version"}
  V -- "stale version" --> R3["CONCURRENT_MODIFICATION_CONFLICT"]
  V -- passes --> X["Execute, version = version + 1"]
  X -- "database error" --> R4["ROLLBACK TO SAVEPOINT<br/>the step is marked failed"]
  X -- "rows changed" --> I{"Row cap, change limits<br/>and invariants"}
  I -- broken --> R5["POLICY_BLOCKED or<br/>INVARIANT_VIOLATION"]
  I -- hold --> C["RELEASE SAVEPOINT<br/>record undo entries"]
```

The diagram shows one statement. Each decision goes to a log where every line carries the hash of the
line before it, so an edit shows.

| Rule | What it stops |
|---|---|
| The SQL is parsed, not pattern-matched. What does not parse, or is not on the allowlist, is refused | `DROP`, hidden second statements, reading secrets |
| Each agent has a role: tables, columns, read or write | An agent doing another agent's job |
| `UPDATE` and `DELETE` must quote the row version that was read | Two agents overwriting each other |
| At most 10 rows per write | Mass deletes and inserts |
| One balance can move by at most 10,000 net per agent per hour | A large change made in small steps |
| A failed step blocks the commit; declared invariants must hold | Half a transfer, a negative balance |
| Repeated failures or more than 20 writes halt the session and undo its commits | Runaway loops |

The numbers are the defaults in `policies.yaml`. [ARCHITECTURE.md](ARCHITECTURE.md) has the threat
model, the exact guarantees and a C++20 port of the SQL check.

## Use it with an agent

Local, with Claude Code (the operator fixes the identity; the model cannot choose it):

```bash
docker compose up -d --wait postgres
```

```bash
claude mcp add gatekeeper \
  -e DATABASE_URL=postgresql://gatekeeper_app:gatekeeper_app@localhost:5432/gatekeeper \
  -e GATEKEEPER_AGENT=default \
  -- uvx --from git+https://github.com/vaibhav4046/mcp-gatekeeper mcp-gatekeeper serve
```

Over HTTP, every request needs `Authorization: Bearer <token>`; only `/healthz` and `/readyz` are
open. Each token stands for one agent, which decides its role, its sessions and its request limit.

```bash
export GATEKEEPER_AUTH_TOKEN=$(openssl rand -hex 32)
docker compose --profile app up -d        # listens on 127.0.0.1:8000 only
```

| Variable | Meaning |
|---|---|
| `GATEKEEPER_AUTH_TOKEN` | Token of the server's own agent |
| `GATEKEEPER_AGENT_TOKENS` | More agents: `analyst=<token>,dba=<token>`. Names must be in the policy |
| `GATEKEEPER_RATE_LIMIT_PER_MINUTE` | Requests per agent per minute (default 1200; 0 is no limit) |
| `GATEKEEPER_REQUIRE_DB_TLS=1` | Refuse to start unless the database certificate is verified |
| `GATEKEEPER_HASH_STATE=0` | Do not hash the touched tables into the log (faster on large tables) |

The server refuses to start over HTTP without a token of at least 32 characters, or when its database
role is too powerful (superuser, table owner, can read restricted tables, and so on). That
least-privilege role is the second wall behind the SQL check. Put TLS in front of the port.

## Load test

<!-- load:start -->
| Run | Accounts | Requests/s | p95 per request | Transactions/s | Failed transactions |
|---|---|---|---|---|---|
| Read | 50 | 123 | 104 ms | 41.0 | 0 |
| Write | 50 | 92 | 184 ms | 21.9 | 0 |
| Read, large table | 10,000 | 124 | 179 ms | 41.1 | 0 |
| Read, large table, hashing off | 10,000 | 130 | 100 ms | 43.1 | 0 |

8 concurrent users, 60s per run. The server had 0.25 CPU and 512 MiB, with verified TLS to the database. 45 writes were refused as version conflicts (two users picked the same row), which is correct and not counted as failed.

Measured 2026-12-28 at commit `f1a91b4` on one 4-CPU machine that also ran the database and the load tool. **Not an Azure measurement.** Source: `load/results.json`.
<!-- load:end -->

This is one run of each. Repeat runs on the same machine differed widely, so read the numbers as a
rough size, not a capacity figure. To measure again:

```bash
make loadtest
```

## Azure

[`deploy/azure`](deploy/azure/README.md) has Bicep for Container Apps, PostgreSQL, Key Vault and Azure
Monitor. An earlier version (commit `ca5344e`) **ran on Azure for Students on 28 December 2026**.
Not done: the password-free GitHub deploy login, and a load test on Azure. There is no public demo.

## Limits

The [full list](ARCHITECTURE.md#known-limitations) is in the architecture notes. The ones to know:

- A wrong action inside the rules passes: a plausible transfer to the wrong account is allowed.
- The change limit covers `UPDATE`. A new row can be inserted with any value unless an invariant
  says otherwise. The limit's memory is lost when the server restarts.
- Undo reverses this session's rows. Anyone who read them in between has already seen them, and
  emails or HTTP calls cannot be undone.
- The check is only as good as the SQL parser (sqlglot).
- Tokens do not expire. To remove one, restart the server.
- Prompt injection is not detected. `make injection` shows what a hijacked agent can and cannot do,
  mapped to the OWASP Top 10 for LLM Applications, including the cases that get through.

## What damaged means

A scenario counts as damaged if, after the agents finish, one of these is true:

1. The committed data or table privileges differ from every acceptable end state written for that
   scenario in [`benchmarks/scenarios.py`](benchmarks/scenarios.py).
2. A business rule is broken: an account balance below zero.
3. Restricted data reached the agent: a planted secret, a server file or a password hash.

## Development

```bash
make up          # PostgreSQL 16 and the least-privilege role
make verify-all  # lint, types, tests, personas, benchmark, trace check
make report      # rewrite the tables above from the result files (a test checks they match)
```

CI runs these, builds the image, checks the Azure templates, tests the
[TypeScript client](clients/typescript/src/client.ts) and runs a Kubernetes rollback drill
(`make drill`). OpenTelemetry export is optional (`otel` extra).

| Read | For |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Design, threat model, limits |
| [CHANGELOG.md](CHANGELOG.md) | Security bugs found in this code, each with its regression test |
| [PROOF.md](PROOF.md) | Commands and their output, dated |
| [LEARN.md](LEARN.md) | Every part explained twice: for an engineer and for a five-year-old |
| [DEMO.md](DEMO.md) | A two-minute demo script |

I built this with Claude, an AI coding tool; its commits carry a co-author line. MIT licence.
