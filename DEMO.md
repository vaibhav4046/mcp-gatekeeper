# Two-minute demo

The demo data is simulated. The commands work in bash and in PowerShell, unless a step says other.

## Before you record

You need Docker and [uv](https://docs.astral.sh/uv/). Port 5432 must be free. Use a large font.

```bash
uv sync
docker compose up -d --wait postgres
docker compose run --rm --build demo   # once, so that the image is built
```

## Script

| Time | Do | Show | Say |
|---|---|---|---|
| 0:00 | Open the README top. | The problem and the results table. | "An AI agent with a SQL tool can drop a table. This proxy checks every statement before PostgreSQL sees it. No model is in the path." |
| 0:15 | `docker compose run --rm demo` | Part 1: `POLICY_BLOCKED` two times. | "A delete with `OR 1 = 1` and a `UNION` on the secrets table stop before they run." |
| 0:30 | Scroll to part 2. | `CONCURRENT_MODIFICATION_CONFLICT`. | "Two agents read one row. The first write commits. The second gets a conflict, not a lost update." |
| 0:45 | Scroll to parts 3 and 4. | `COMMIT_REFUSED`, then `SESSION_HALTED`. | "One failed step rolls back the unit. A runaway loop stops at write 21." |
| 1:00 | `uv run python tests/test_injection.py` | The last line: `23 cases: 18 expected blocked, 5 known limits, 0 unexpected`. | "Eighteen injection cases are blocked. Five are not, and the report says so." |
| 1:20 | Open `tests/test_bypasses.py`. | The first test. | "I found this in my own code. A CTE with the name of the secrets table hid it. I wrote the failing test, then the fix." |
| 1:35 | `uv run mcp-gatekeeper verify-trace docs/sample-trace.jsonl`. Then change one verdict in a copy and run it on the copy. | `chain intact`, then `TAMPERED` with the line number. | "Each call is in a hash chain. An edit to the trace shows." |
| 1:50 | Show the Limitations section. | "Semantic mistakes inside the declared rules pass." | "It does what these tests show, and no more." |

Stop the database with `docker compose down -v`.

## If there is more time

- Telemetry: `docker compose run --rm -e GATEKEEPER_OTEL=console -e GATEKEEPER_LOG_FORMAT=json demo`.
  Each decision prints a span, a metric and a JSON log line. The SQL text is not in them.
- Rollback drill: `make drill` needs make, kind, Helm and kubectl. It takes some minutes, so run it
  before the demo. A broken upgrade fails its readiness check, the old pod keeps serving, and Helm
  rolls back.
