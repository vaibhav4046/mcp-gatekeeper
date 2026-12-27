// Typed MCP client for mcp-gatekeeper. It runs one unit of work as one gatekeeper session:
// commit on success, roll back on failure, and retry from the start after a version conflict.
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, type StdioServerParameters } from "@modelcontextprotocol/client/stdio";

export type Verdict =
  | "OK"
  | "POLICY_BLOCKED"
  | "CONCURRENT_MODIFICATION_CONFLICT"
  | "INVARIANT_VIOLATION"
  | "DB_ERROR"
  | "SESSION_HALTED"
  | "TRANSACTION_ABORTED"
  | "UNKNOWN_SESSION"
  | "UNKNOWN_AGENT"
  | "POOL_EXHAUSTED"
  | "COMMITTED"
  | "COMMIT_REFUSED"
  | "ROLLED_BACK";

export interface Result {
  verdict: Verdict;
  session_id: string;
  rule_id?: string;
  reason?: string;
  rows?: Record<string, unknown>[];
  rowcount?: number;
}

/** The gatekeeper refused a step. `verdict` and `ruleId` say why. */
export class GatekeeperError extends Error {
  readonly verdict: Verdict;
  readonly ruleId: string | undefined;

  constructor(result: Result) {
    super(`${result.verdict}${result.rule_id ? ` (${result.rule_id})` : ""}: ${result.reason ?? ""}`);
    this.name = "GatekeeperError";
    this.verdict = result.verdict;
    this.ruleId = result.rule_id;
  }
}

/** The part of the MCP client that this class needs, so tests can use a fake. */
export interface ToolCaller {
  callTool(params: { name: string; arguments: Record<string, unknown> }): Promise<{
    isError?: boolean;
    structuredContent?: unknown;
    content: { type: string; text?: string }[];
  }>;
  close(): Promise<void>;
}

export type Execute = (sql: string, expectedVersion?: number) => Promise<Result>;

export class GatekeeperClient {
  readonly #mcp: ToolCaller;

  constructor(mcp: ToolCaller) {
    this.#mcp = mcp;
  }

  static async connect(server: StdioServerParameters): Promise<GatekeeperClient> {
    const mcp = new Client({ name: "mcp-gatekeeper-ts", version: "0.1.0" });
    await mcp.connect(new StdioClientTransport(server));
    return new GatekeeperClient(mcp as unknown as ToolCaller);
  }

  close(): Promise<void> {
    return this.#mcp.close();
  }

  async #call(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await this.#mcp.callTool({ name, arguments: args });
    const text = res.content[0]?.text;
    if (res.isError) throw new Error(`tool ${name} failed: ${text ?? "no detail"}`);
    const data = res.structuredContent ?? (text === undefined ? undefined : JSON.parse(text));
    if (typeof data !== "object" || data === null) throw new Error(`tool ${name} returned no object`);
    return data as Record<string, unknown>;
  }

  async #result(name: string, args: Record<string, unknown>): Promise<Result> {
    const data = await this.#call(name, args);
    if (typeof data.verdict !== "string") throw new Error(`tool ${name} returned no verdict`);
    return data as unknown as Result;
  }

  async trace(sessionId: string): Promise<Record<string, unknown>[]> {
    const data = await this.#call("get_session_trace", { session_id: sessionId });
    return (data.events ?? []) as Record<string, unknown>[];
  }

  /**
   * Run `work` in one session. Every statement must succeed, or nothing is committed.
   * A version conflict restarts `work` (it must read its versions again), up to `retries` times.
   */
  async transaction<T>(work: (execute: Execute) => Promise<T>, { retries = 2 } = {}): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const begin = await this.#result("begin_session", {});
      if (begin.verdict !== "OK") throw new GatekeeperError(begin);
      const session_id = begin.session_id;
      let failed: GatekeeperError | undefined;
      const execute: Execute = async (sql, expectedVersion) => {
        const args = { session_id, sql, ...(expectedVersion === undefined ? {} : { expected_version: expectedVersion }) };
        const res = await this.#result("execute_sql", args);
        if (res.verdict !== "OK") throw (failed = new GatekeeperError(res));
        return res;
      };
      try {
        const value = await work(execute);
        if (failed) throw failed; // `work` swallowed a refusal: do not commit a partial unit of work
        const committed = await this.#result("commit_session", { session_id });
        if (committed.verdict !== "COMMITTED") throw new GatekeeperError(committed);
        return value;
      } catch (error) {
        await this.#result("rollback_session", { session_id });
        const conflict = error instanceof GatekeeperError && error.verdict === "CONCURRENT_MODIFICATION_CONFLICT";
        if (!conflict || attempt >= retries) throw error;
      }
    }
  }
}
