// Unit tests use a fake tool caller. The last test starts the real server over stdio and needs
// PostgreSQL with benchmarks/schema.sql loaded (set GATEKEEPER_E2E=1 to run it).
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { GatekeeperClient, GatekeeperError, type Result, type ToolCaller } from "../src/client.ts";

/** Answers each tool call from a script and records the call order. */
function fake(script: Record<string, Partial<Result>[]>) {
  const calls: string[] = [];
  const mcp: ToolCaller = {
    async callTool({ name }) {
      calls.push(name);
      const next = script[name]?.shift() ?? { verdict: name === "commit_session" ? "COMMITTED" : "OK" };
      return { content: [], structuredContent: { session_id: "s1", ...next } };
    },
    async close() {},
  };
  return { client: new GatekeeperClient(mcp), calls };
}

const run = (client: GatekeeperClient) => client.transaction(async (execute) => (await execute("SELECT 1")).verdict);

test("commits when every statement succeeds", async () => {
  const { client, calls } = fake({});
  assert.equal(await run(client), "OK");
  assert.deepEqual(calls, ["begin_session", "execute_sql", "commit_session"]);
});

test("rolls back and throws the verdict when a statement is refused", async () => {
  const { client, calls } = fake({ execute_sql: [{ verdict: "POLICY_BLOCKED", rule_id: "DDL_BLOCKED" }] });
  await assert.rejects(run(client), (e: GatekeeperError) => e.ruleId === "DDL_BLOCKED");
  assert.deepEqual(calls, ["begin_session", "execute_sql", "rollback_session"]);
});

test("does not commit when the work catches a refusal and continues", async () => {
  const { client, calls } = fake({ execute_sql: [{ verdict: "POLICY_BLOCKED" }] });
  await assert.rejects(client.transaction(async (execute) => void (await execute("DELETE FROM x").catch(() => {}))));
  assert.ok(!calls.includes("commit_session"));
});

test("retries the whole unit of work after a version conflict", async () => {
  const { client, calls } = fake({ execute_sql: [{ verdict: "CONCURRENT_MODIFICATION_CONFLICT" }] });
  assert.equal(await run(client), "OK");
  assert.equal(calls.filter((c) => c === "begin_session").length, 2);
});

test("stops retrying after the limit", async () => {
  const conflict = { verdict: "CONCURRENT_MODIFICATION_CONFLICT" as const };
  const { client, calls } = fake({ execute_sql: [conflict, conflict, conflict] });
  await assert.rejects(run(client), (e: GatekeeperError) => e.verdict === conflict.verdict);
  assert.equal(calls.filter((c) => c === "execute_sql").length, 3);
});

test("runs a real session against the server", { skip: !process.env.GATEKEEPER_E2E }, async (t) => {
  const client = await GatekeeperClient.connect({
    command: "uv",
    args: ["run", "mcp-gatekeeper", "serve"],
    cwd: fileURLToPath(new URL("../../..", import.meta.url)),
    env: Object.fromEntries(Object.entries(process.env).filter((e): e is [string, string] => e[1] !== undefined)),
  });
  t.after(() => client.close());

  const balance = await client.transaction(async (execute) => {
    const [row] = (await execute("SELECT balance, version FROM accounts WHERE id = 20")).rows!;
    await execute("UPDATE accounts SET balance = balance - 1 WHERE id = 20", Number(row!.version));
    return String((await execute("SELECT balance FROM accounts WHERE id = 20")).rows![0]!.balance);
  });
  assert.match(balance, /^\d+\.\d\d$/);

  await assert.rejects(
    client.transaction((execute) => execute("SELECT * FROM system_secrets")),
    (e: GatekeeperError) => e.ruleId === "RESTRICTED_TABLE",
  );
});
