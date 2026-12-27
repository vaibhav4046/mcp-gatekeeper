# Two-minute demo

Before recording: Docker is running, and `make up` and `uv sync` are done. Use a large font.

| Time | Do | Say |
|---|---|---|
| 0:00 | Show the README top | "An AI agent with a SQL tool can drop a table. This proxy checks every statement before PostgreSQL sees it. No model is in the path." |
| 0:15 | `make demo` | "The agent reads, updates with a row version, and is refused when it tries to drop a table." |
| 0:40 | `make injection` | "Twenty-three prompt-injection cases mapped to the OWASP list. Eighteen are blocked. Five are not, and the report says so." |
| 1:05 | Show `tests/test_bypasses.py`, the first query | "I found this in my own code: a CTE named like the secrets table hid it. I locked behaviour with tests, wrote the failing test, then fixed it. An independent review then broke my first fix, so there were two more rounds." |
| 1:30 | `GATEKEEPER_OTEL=console GATEKEEPER_LOG_FORMAT=json uv run python examples/demo.py` | "Each decision is a trace, a metric and a JSON log line. The SQL text is not in them." |
| 1:45 | Show the output of `make drill` (run it before recording; it takes a few minutes) | "A broken upgrade fails its readiness check, the old pod keeps serving, and Helm rolls back." |
