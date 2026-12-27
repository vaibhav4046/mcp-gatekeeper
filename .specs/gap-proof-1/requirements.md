# Phase 1 requirements

## Problem
The gatekeeper makes safety decisions. Today a change in those decisions can pass unnoticed. Operators cannot see verdict rates. A TypeScript user has no client. There is no security scan or deployment drill.

## Scope
1. Characterisation tests for the policy check.
2. Snapshot tests for verdicts and audit records.
3. Prompt-injection test set mapped to the OWASP LLM Top 10 (2025), and a threat model that links to it.
4. TypeScript MCP client with tests.
5. OpenTelemetry traces, metrics and structured logs.
6. CI: secret scan, dependency audit, code scan, software bill of materials, full test run.
7. Helm chart on a local kind cluster, health checks, rollback drill.

## Non-goals
Cloud deployment. A web interface. A change to any policy decision, except to fix a bug.

## Acceptance criteria
- [x] A changed policy decision fails a test.
- [x] A changed verdict or audit field fails a test.
- [x] Each prompt-injection case has an OWASP ID and an expected result (blocked or known limit). A command prints the counts.
- [x] The TypeScript client runs a session against the real server.
- [x] A test reads a span and a metric that carry the verdict. No SQL text is in telemetry.
- [x] CI runs all scans on the branch and passes.
- [x] The drill script installs, breaks, rolls back and checks health.
- [x] All tests that passed before still pass.

Evidence for each box is in `PROOF.md`.
