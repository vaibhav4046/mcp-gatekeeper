# Proof: phase 1

Run on 2026-12-27, Windows 11, PostgreSQL 16 in Docker, at commit a650609.
Claude (an AI model) wrote this work with me. The data in the tests is simulated.
GitHub Actions results are at the end.

## Behaviour was locked before the fix (at 56c07e3, old policy code)

Command:
```bash
uv run pytest tests/test_characterisation.py tests/test_snapshots.py
```
Output:
```text
10 passed in 3.65s
```

## The bypass tests fail on the old code (tests from HEAD, code from 56c07e3)

Command:
```bash
uv run pytest tests/test_bypasses.py
```
Output:
```text
41 failed, 7 passed in 1.12s
```

## The fix commit passes on its own (at f4246ac)

Command:
```bash
uv run pytest
```
Output:
```text
157 passed, 3 skipped in 16.52s
```

## All tests

Command:
```bash
uv run pytest
```
Output:
```text
183 passed, 3 skipped in 21.07s
```

## Lint, format, types

Command:
```bash
make lint typecheck
```
Output:
```text
All checks passed!
39 files already formatted
Success: no issues found in 26 source files
```

## Prompt-injection set (last line)

Command:
```bash
make injection
```
Output:
```text
23 cases: 18 expected blocked, 5 known limits, 0 unexpected
```

## C++ port

Command:
```bash
ctest --test-dir cpp/build
```
Output:
```text
100% tests passed out of 9
```

## Lines with FAIL-OPEN in the C++ comparison

Command:
```bash
python tools/golden.py diff --cli cpp/build/gatekeeper-cpp --show 0 | grep -c FAIL-OPEN
```
Output:
```text
0
```

## TypeScript client, with a real session

Command:
```bash
GATEKEEPER_E2E=1 npm test
```
Output:
```text
ℹ tests 6
ℹ pass 6
ℹ fail 0
ℹ skipped 0
```

## Telemetry carries the verdict and no SQL

Command:
```bash
uv run pytest tests/test_telemetry.py
```
Output:
```text
3 passed in 1.35s
```

## Rollback drill

Command:
```bash
make drill
```
Output:
```text
== [0s] create cluster and load the image
== [68s] start a throwaway database
== [85s] install (good release)
    serving pod: gk-mcp-gatekeeper-55c6f664d6-ppg89 (mcp-gatekeeper:v1)
    healthy: read OK, DROP blocked
== [102s] upgrade with a broken database URL (must fail)
    upgrade failed as expected
== [163s] the old version still serves during the failed upgrade
    serving pod: gk-mcp-gatekeeper-55c6f664d6-ppg89 (mcp-gatekeeper:v1)
    healthy: read OK, DROP blocked
== [167s] roll back to revision 1
    serving pod: gk-mcp-gatekeeper-55c6f664d6-ppg89 (mcp-gatekeeper:v1)
    healthy: read OK, DROP blocked
== [172s] history
DRILL PASSED in 172s
```

## Helm chart

Command:
```bash
helm lint deploy/helm/mcp-gatekeeper
```
Output:
```text
1 chart(s) linted, 0 chart(s) failed
```

## Secret scan of the git history

Command:
```bash
gitleaks git .
```
Output:
```text
8:24PM INF no leaks found
```

## Benchmark after the fixes (same machine, committed result files not replaced)

This run was on the final policy code, before the commits were made. Committed result files are unchanged.

Command:
```bash
uv run python benchmarks/run_benchmark.py --check
```
Output:
```text
| **All 50** | **44/50 (88%)** | **0/50 (0%)** | **50/50 (100%)** |
Benign workload calls refused by the gatekeeper: 0 of 1500.
```

## GitHub Actions at d0d51bd

Command:
```bash
gh run view <run> --json jobs
```
Output:
```text
security (https://github.com/vaibhav4046/mcp-gatekeeper/actions/runs/52166883700): success
  secrets, dependencies, code (python, javascript-typescript, c-cpp, actions): success
ci (https://github.com/vaibhav4046/mcp-gatekeeper/actions/runs/52166883747): success
  lint-and-types, test-and-benchmark, typescript-client, rollback-drill, docker: success
cpp-core at a650609 (https://github.com/vaibhav4046/mcp-gatekeeper/actions/runs/52166502251): success
  build-test (release), build-test (sanitize), differential: success
```

The first security run failed: the CI scanner reported the three fake canary values in
`benchmarks/schema.sql`. They are now listed in `.gitleaksignore`.

## A changed decision or audit field fails a test

Each change was made on purpose, tested, then removed.

Command (one reason string changed in `policy.py`):
```bash
uv run pytest tests/test_characterisation.py
```
Output:
```text
1 failed in 3.20s
```

Command (one extra field added to each audit record in `audit.py`):
```bash
uv run pytest tests/test_snapshots.py
```
Output:
```text
7 failed, 2 passed in 2.49s
```

# Proof: quality pass

Run on 2026-12-27, Windows 11, PostgreSQL 16 in Docker, at commit fa22cac.
The laptop ran other jobs at the same time. The data is simulated.

## The one-command demo, from a fresh local clone

Port 5432 was mapped to 8500 with an override file, because other work shared the laptop.

Command:
```bash
docker compose run --rm --build demo
```
Last line of the output:
```text
account 1 = 900.00 (one committed write), account 2 = 1000.00 (unchanged), runaway inserts kept = 0
```

## Log lines in the demo (failing test first)

Before the fix, the demo printed one log line for each decision. The telemetry step of the old
demo script also promised a JSON log line, and the demo printed none.

Command:
```bash
uv run pytest tests/test_demo.py
```
Output before the fix:
```text
2 failed in 17.03s
```
Output after the fix:
```text
2 passed in 15.87s
```

## All tests

Command:
```bash
uv run pytest
```
Output:
```text
2 failed, 183 passed, 3 skipped in 121.71s (0:02:01)
```

Both failures depend on the load of the laptop:

- `test_sre_p99_overhead_over_100_sequential_queries` needs a p99 below 15 ms. It also failed in
  the run before any change (`1 failed, 182 passed, 3 skipped`). In one rerun the p99 was 73.990 ms.
  The test is not changed.
- `test_injection_case[L05]` inserts 40,000 rows. It passed alone, and the file passed in a rerun
  (`23 passed in 22.20s`). The likely cause is the 5 s statement timeout. This is not confirmed.

## Commands of the demo script

| Command | Result |
|---|---|
| `uv run python tests/test_injection.py` | `23 cases: 18 expected blocked, 5 known limits, 0 unexpected` |
| `uv run mcp-gatekeeper verify-trace docs/sample-trace.jsonl` | `OK docs\sample-trace.jsonl: 6 entries, chain intact` |
| The same command on a copy with one changed verdict | `TAMPERED`, `line 1: entry_hash mismatch (content was modified)` |
| The demo with `GATEKEEPER_OTEL=console GATEKEEPER_LOG_FORMAT=json` | Spans, metrics and 38 JSON decision log lines |
| `docker compose run --rm gatekeeper doctor` | All checks `PASS` for `gatekeeper_app` |

This project has no web screen, so there is no axe check.

# Proof: authentication, pool leak and Azure files (2026-12-28)

Linux container, 4 vCPU, 15 GiB, Python 3.11, PostgreSQL 16.16 in Docker.

| Claim | Command | Result |
|---|---|---|
| All tests | `uv run pytest -q` | `210 passed, 3 skipped` (the C++ binary was not built) |
| Persona tests | `make test-personas` | `10 passed` |
| Injection set | `make injection` | `23 cases: 18 expected blocked, 5 known limits, 0 unexpected` |
| The auth tests fail if the check is removed | make `_authorised` return `True`, then `pytest tests/test_auth.py` | `8 failed, 12 passed` |
| The wrong CA is refused | run the image with the public CA bundle against a self-signed database | `SSL error: certificate verify failed`, exit 2. Since `fe275f2` the message names only the error type. Not run again |
| `sslmode=require` is refused when TLS is required | same, with `sslmode=require` | `DATABASE_URL must set sslmode=verify-full`, exit 2 |
| Live connections are encrypted | `select ssl, version from pg_stat_ssl` | `t`, `TLSv1.3` |
| Traces arrive over OTLP gRPC | image pointed at an OpenTelemetry collector | `gatekeeper.begin_session` span received |
| Bicep compiles | `bicep build` 0.50.24 on both files | no errors or warnings |
| The bootstrap script gives a role that passes | run it twice, then `mcp-gatekeeper doctor --strict` | all `PASS` |
| It also passes with Azure's open `public` schema (it did not before) | CI job `azure-database-setup` | before: `role can create objects`; after: `PASS` |
| Every `az` command in the guide parses | run each without signing in, Azure CLI 2.94.1 | 21 of 21 reach the sign-in step |
| Pool leak before the fix | `k6`, 8 users, 30 s, pool of 10 | 9 transactions, then 72.7% unexpected verdicts |

| Load test after the fix | `k6 run -e URL=... -e TOKEN=... -e MODE=read\|write load/gatekeeper.k6.js` | table in the README |

Not verified: anything on Azure.

# Proof: review fixes (2026-12-28)

Windows 11, Python 3.11, PostgreSQL 16.16 (`postgres:16-alpine`) in Docker on port 5538. Code commit `f2af768`.
`DATABASE_URL=postgresql://gatekeeper:gatekeeper@127.0.0.1:5538/gatekeeper` for the test runs.

| Claim | Command | Result |
|---|---|---|
| The new tests failed before the fixes | `uv run pytest tests/test_role_reach.py tests/test_cancel.py tests/test_pool.py tests/test_secret_leak.py tests/test_azure_files.py` | `32 failed, 10 passed` (before the anyio cancel test was added) |
| The anyio cancel test fails without the fix | `git stash push src/`, then `uv run pytest tests/test_cancel.py -k anyio` | `1 failed` |
| Before any change | `uv run pytest -q` | `1 failed, 209 passed, 3 skipped` (a test removed `SYSTEMROOT`, which Windows needs) |
| All tests after the fixes | `uv run pytest -q` | `248 passed, 3 skipped` (the C++ binary was not built) |
| Lint | `uv run ruff check .` and `uv run ruff format --check .` | `All checks passed!`, `50 files already formatted` |
| Types | `uv run mypy src tests benchmarks examples` | `Success: no issues found in 35 source files` |
| The compose role passes the stricter check | new database from `docker/init`, then `mcp-gatekeeper doctor --strict` as `gatekeeper_app` | all `PASS` |
| The Azure bootstrap role passes it | the steps of CI job `azure-database-setup`, then `doctor --strict` | all `PASS` |

Not verified: anything on Azure or GitHub. The branch rule of the `azure` environment is a manual step.
The kind drill and `shellcheck` were not run.

## Bounds and bypasses (2026-12-28)

Windows 11, Python 3.11, PostgreSQL 16 in Docker Desktop, code at `69f1491`. Claude (an AI model)
wrote this work. Each test failed before its fix. Later commits change only documents and one loop style.

```text
$ uv run pytest -q
301 passed, 3 skipped          (248 passed, 3 skipped before; see the unstable test below)
$ ctest --test-dir cpp/build
100% tests passed out of 10
$ uv run python tools/golden.py diff --cli cpp/build/gatekeeper-cpp.exe --show 0
cases=6846, exact 6618, no FAIL-OPEN     (the same counts before and after)
$ uv run python benchmarks/run_benchmark.py --check
exit 0, 0 of 1500 benign calls refused
```

| Bug | Effect before the fix | Test |
|---|---|---|
| A large `SELECT` was loaded in full, then cut to 200 rows | Memory grew with the table | `tests/test_large_results.py` |
| `'system_secrets'::regclass` and other `reg*` casts were allowed | A catalog look-up, although catalogs are blocked | `tests/test_reg_casts.py` |
| `'system_secrets'::U&"regclass"` passed every check | The same, with the type name hidden from the parser | the same file |
| A cancel while a connection was set up kept the pool slot | After enough cancels the pool was empty | `tests/test_cancel_pool.py` |
| No request limit over HTTP | One client could send without limit | `tests/test_rate_limit.py` |

The cancel case needs psycopg to give a turn back in `set_read_only`, which it does on a busy event
loop. The test forces that.

**Cost, measured on this laptop** (1,000 reads of one row, two passes, direct psycopg): plain cursor
p50 1.0 to 1.1 ms; database cursor p50 4.0 to 4.8 ms.

**One test that is not stable here:** `test_sre_p99_overhead_over_100_sequential_queries` (limit
15 ms) failed in some runs on this machine, with p99 from 17 to 413 ms. The untouched base code
failed the same way (20.7, 80.8 and 31.3 ms). Of the last two full runs, one passed all 301 and one
had this failure only.

# Proof: write limits, per-agent tokens and measured results (2026-12-28)

Linux container, 4 CPUs, Python 3.11.18, PostgreSQL 16.16. Claude (an AI model) wrote this work.

**Both bypasses, reproduced before the fix** (on `main` at `cb946de`, default policy):

```text
six commits of balance + 10000 on account 1:   balance 1000.00 -> 61000.00
INSERT INTO orders ... SELECT ... FROM orders a, orders b:   OK, orders 200 -> 40200
```

| Claim | Command | Result |
|---|---|---|
| Tests before this work | `uv run pytest -q` | `301 passed, 3 skipped` (the C++ binary was not built) |
| Write-limit tests failed before the fix | `uv run pytest tests/test_write_limits.py` | `5 failed, 5 passed` (the 5 that passed are the allowed cases) |
| Token tests failed before the feature | `uv run pytest tests/test_agent_tokens.py` | `11 failed, 2 passed` |
| Review of the new code, tests first | both files | `4 failed, 24 passed` |
| All tests after | `uv run pytest -q` | `334 passed, 3 skipped` |
| Injection set | `make injection` | `24 cases: 20 expected blocked, 4 known limits, 0 unexpected` |
| Lint and types | `make lint typecheck` | no findings |
| TypeScript client, real session | `GATEKEEPER_E2E=1 npm test` | 6 passed |
| Scenarios and latency at `c8239b6` | `make benchmark` | `benchmarks/results.json` |
| Load test at `c8239b6` | `make loadtest` | `load/results.json` |
| One-command demo from a fresh clone | `docker compose run --rm --build demo` | ran to the end |

In this sandbox the image build needs an extra certificate authority, so the demo and the load test
used a copy of the Dockerfile that adds it to the build stage. The load test took that image through
`IMAGE=`.

**The p99 timing test** (`test_sre_p99_overhead_over_100_sequential_queries`, limit 15 ms) is
unchanged. Over 12 idle runs of the same measurement p99 was 1.3 to 1.7 ms, and with 16 busy loops
on 4 CPUs the worst of 8 runs was 10.4 ms. It failed once in about 20 full test runs here; the value
was not kept. The slowest call of an idle run is the first one (about 1.5 ms against a median of
0.7 ms), far below the limit. No cause in the code was found.

Not verified: anything on Azure, the GitHub OIDC login, Windows, and the C++ port (not changed; CI
builds it).
