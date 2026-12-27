# Plan

## Phase 0 spikes
| Spike | Question | Result |
|---|---|---|
| S1 | Does the code still match the committed golden results? | 6,846 cases. 3 differ in parser message text only (hash seed). |
| S2 | Can uv export an SBOM? | Yes, CycloneDX 1.5 (marked experimental by uv). |
| S3 | Are there known dependency vulnerabilities? | `pip-audit`: none found on 2026-12-27. |
| S4 | Does a secret scan pass? | 3 findings, all fake values in tests. |
| S5 | Do tests run on Windows? | No. psycopg refuses the default event loop. |

## Order
Tests, injection set and threat model, TypeScript client, telemetry, CI, Helm, documents, review, push.

## Phase 0 findings (added during work)
- CRITICAL: a CTE that has the name of a restricted table skips every table check.
- HIGH: several forms bypass a role column allowlist (output alias, mixed-table unqualified name, alias reuse, column alias list, USING, NATURAL, whole row).
Both are fixed after the characterisation tests, each with a failing test first.
