// Load test: each iteration is one whole agent transaction over MCP streamable HTTP.
//   k6 run -e URL=http://127.0.0.1:8000 -e TOKEN=$GATEKEEPER_AUTH_TOKEN -e MODE=read load/gatekeeper.k6.js
// Start the server with GATEKEEPER_RATE_LIMIT_PER_MINUTE=0: this test sends more than the default 1200 a minute.
// MODE=read: begin, SELECT, commit.  MODE=write: begin, SELECT, versioned UPDATE, commit.
// Only point this at a server you own. It writes to the demo `accounts` table in write mode.
import http from "k6/http";
import { check, fail } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";

const URL = `${__ENV.URL || "http://127.0.0.1:8000"}/mcp`;
const MODE = __ENV.MODE || "read";
const ROWS = Number(__ENV.ROWS || 50);

export const options = {
  vus: Number(__ENV.VUS || 8), // keep at or below GATEKEEPER_POOL_MAX: one open session holds one connection
  duration: __ENV.DURATION || "60s",
  summaryTrendStats: ["avg", "med", "p(95)", "p(99)", "max"],
};

const transactions = new Counter("gk_transactions");
const unexpected = new Rate("gk_unexpected_verdict");
const conflicts = new Counter("gk_version_conflicts");
const txTime = new Trend("gk_transaction_ms", true);

const base = {
  authorization: `Bearer ${__ENV.TOKEN}`,
  "content-type": "application/json",
  accept: "application/json, text/event-stream",
};

let session = null; // one MCP transport session per virtual user
let id = 0;

function rpc(method, params, extra = {}) {
  const res = http.post(URL, JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }), {
    headers: { ...base, ...extra },
  });
  if (res.status !== 200) fail(`${method}: HTTP ${res.status} ${res.body}`);
  const data = String(res.body).split("\n").filter((l) => l.startsWith("data:")).pop();
  return { res, body: JSON.parse(data ? data.slice(5) : res.body) };
}

function connect() {
  const { res } = rpc("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "k6", version: "1" },
  });
  session = { "mcp-session-id": res.headers["Mcp-Session-Id"], "mcp-protocol-version": "2025-06-18" };
  http.post(URL, JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), {
    headers: { ...base, ...session },
  });
}

function tool(name, args) {
  const { body } = rpc("tools/call", { name, arguments: args }, session);
  if (!body.result || body.result.isError) fail(`${name}: ${JSON.stringify(body)}`);
  return body.result.structuredContent || JSON.parse(body.result.content[0].text);
}

export default function () {
  if (session === null) connect();
  const started = Date.now();
  const sid = tool("begin_session", {}).session_id;
  if (!sid) {
    unexpected.add(true);
    return;
  }
  const account = 1 + ((__VU * 7919 + __ITER * 31) % ROWS); // spreads users over rows, same every run
  const read = tool("execute_sql", { session_id: sid, sql: `SELECT balance, version FROM accounts WHERE id = ${account}` });
  let ok = read.verdict === "OK";
  if (ok && MODE === "write") {
    const write = tool("execute_sql", {
      session_id: sid,
      sql: `UPDATE accounts SET balance = balance + 1 WHERE id = ${account}`,
      expected_version: read.rows[0].version,
    });
    if (write.verdict === "CONCURRENT_MODIFICATION_CONFLICT") {
      conflicts.add(1); // two users picked the same row: a correct refusal, not an error
      tool("rollback_session", { session_id: sid });
      tool("commit_session", { session_id: sid });
      return;
    }
    ok = write.verdict === "OK";
  }
  const done = tool("commit_session", { session_id: sid });
  ok = ok && done.verdict === "COMMITTED";
  unexpected.add(!ok);
  check(null, { "transaction committed": () => ok });
  if (ok) {
    transactions.add(1);
    txTime.add(Date.now() - started);
  }
}
