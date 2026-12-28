# Changelog: security bugs found and fixed

Each was found in this project's own code and has a test that failed before the fix, except where a
table says other.

## Write limits and callers, 2026-12-28

| Bug | Effect before the fix | Test |
|---|---|---|
| The change limit was checked for one statement only | Six steps of 10,000 moved one balance by 60,000 | `tests/test_write_limits.py` |
| `INSERT` had no row cap | One `INSERT ... SELECT` added 40,000 rows under a cap of 10 | `tests/test_write_limits.py` |

In the same change, each HTTP token now stands for one agent, and a session belongs to the agent that
opened it (`tests/test_agent_tokens.py`).

## Review fixes, 2026-12-28

Found by a code review before the merge. Each has a regression test against a real PostgreSQL,
except the two Azure file rows, which test the text of the files.

| Bug | Effect before the fix | Test |
|---|---|---|
| A cancelled call left its transaction usable | `commit` reported `COMMITTED`; a write that broke an invariant could be saved | `tests/test_cancel.py` |
| `NOINHERIT` memberships were not checked | A role could `SET ROLE` to read restricted tables and still pass the start-up check | `tests/test_role_reach.py` |
| No check of database `CREATE`, `SECURITY DEFINER` functions, views or other ownership | An over-powered role passed | `tests/test_role_reach.py` |
| The start-up check and the pool used different connection options | The checked role was not always the role in use | `tests/test_role_reach.py` |
| A lost connection made `rollback` raise | The pool slot stayed taken | `tests/test_pool.py` |
| Start-up errors printed libpq messages | Part of the database password could reach the log | `tests/test_secret_leak.py` |
| The GitHub environment was not limited to `main` (a set-up step) | Any branch could deploy | `tests/test_azure_files.py` |
| `azure/login` used a tag that can move | A changed tag could run with the deploy token | `tests/test_azure_files.py` |

## Security fixes, 2026-12-28

Found by testing the HTTP server; each has a regression test.

| Bug | Effect before the fix | Test |
|---|---|---|
| No authentication over HTTP | Anyone who could reach the port could write and commit | `tests/test_auth.py` |
| No check on the database role at start-up | The server ran happily as a superuser | `tests/test_auth.py` |
| `commit` and `rollback` kept the pooled connection for 5 minutes | After about as many sessions as the pool size, new work failed | `tests/test_pool.py` |
| One open trace file per finished session | Open files grew with traffic | covered by the change in `audit.py` |

## Security fixes, 2026-12-27

Versions before this date have these bugs. Each has a regression test in `tests/test_bypasses.py`.

| Bug | Effect with the default policy |
|---|---|
| A CTE with the name of a restricted table hid it from the table checks | Any agent could read `system_secrets` through the gatekeeper |
| A subquery alias equal to the target table removed it from the invariant check | A balance could go negative |
| Role column allowlists could be passed with aliases and related forms | None: the default roles read every column |
| Changing the primary key skipped the change limit (`admin`) | An `admin` agent could set any balance |

The least-privilege database role in `docker/init/01-roles.sql` still refused the restricted tables.
Keep it: it is the second layer.
