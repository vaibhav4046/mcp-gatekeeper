# Decisions

1. **Golden files, no snapshot library.** A small compare helper is enough. `UPDATE_SNAPSHOTS=1` rewrites them.
2. **Reuse the 6,846-case corpus.** The C++ job uses it. No Python test read the committed results.
3. **Lock parser decisions, not parser wording.** sqlglot error text changes with the hash seed.
4. **Use `opentelemetry-api` only in the library.** The MCP SDK already needs it. The SDK and the OTLP exporter are an optional extra.
5. **No SQL text in telemetry.** The audit trace keeps the redacted SQL. Telemetry keeps verdict, rule and role.
6. **Official TypeScript SDK** (`@modelcontextprotocol/client` 2.x, the same protocol generation as the Python server).
7. **The injection set reports misses.** A case that the gatekeeper cannot stop is a test too.
