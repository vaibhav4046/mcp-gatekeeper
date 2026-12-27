# Technical notes

## Existing parts (verified by reading)
- `policy.check` is a pure function. `Gatekeeper.execute_sql` writes one audit record for each call.
- The MCP SDK 2.3.0 adds `OpenTelemetryMiddleware` by default. It has no exporter and no verdict data.
- ARCHITECTURE.md has a STRIDE threat model. The benchmark has 10 injection scenarios.

## Plug-in points
| Change | File |
|---|---|
| Event loop for tests on Windows | `tests/conftest.py` |
| Characterisation, snapshots, injection | `tests/test_characterisation.py`, `test_snapshots.py`, `test_injection.py` |
| Telemetry | `src/mcp_gatekeeper/telemetry.py`, calls from `proxy.py`, setup in `server.py` |
| Client | `clients/typescript/` |
| Scans and SBOM | `.github/workflows/ci.yml`, `security.yml` |
| Cluster | `deploy/helm/`, `scripts/rollback-drill.sh` |

## Withheld until proven
| Feature | Proof needed |
|---|---|
| CI scans | A green run on GitHub |
| Helm and rollback | Output of the drill on this machine |
