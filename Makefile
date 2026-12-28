.PHONY: up down lint typecheck test test-personas injection benchmark loadtest report demo verify-trace verify-all drill

up:
	docker compose up -d --wait postgres

down:
	docker compose down -v

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy src tests benchmarks examples
	uv run mypy load

test:
	uv run pytest -q --ignore=tests/test_personas.py

test-personas:
	uv run pytest -q -s tests/test_personas.py

# Prompt-injection report: blocked cases and known limits, mapped to the OWASP LLM Top 10.
injection:
	uv run python tests/test_injection.py

# Local kind cluster: install, break an upgrade, roll back, check health.
drill:
	bash scripts/rollback-drill.sh

benchmark:
	uv run python benchmarks/run_benchmark.py --check
	uv run python benchmarks/report.py

# Load test in containers (Docker and openssl); writes load/results.json.
loadtest:
	uv run python load/run.py
	uv run python benchmarks/report.py

# Rewrite the README result tables from the committed result files.
report:
	uv run python benchmarks/report.py

demo:
	GATEKEEPER_TRACE_DIR=traces/demo uv run python examples/demo.py

# Generate a real trace with the demo, then verify its hash chain.
verify-trace: demo
	uv run mcp-gatekeeper verify-trace "$$(ls -t traces/demo/*.jsonl | head -1)"

verify-all: lint typecheck test test-personas benchmark verify-trace
