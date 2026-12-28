"""One real MCP session against a running gatekeeper. Exits non-zero unless it behaves."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

from mcp import Client


async def main(url: str) -> None:
    async with Client(url) as client:

        async def call(name: str, **args: Any) -> dict[str, Any]:
            data = (await client.call_tool(name, args)).structured_content
            assert data is not None, name
            return data

        sid = (await call("begin_session"))["session_id"]
        read = await call("execute_sql", session_id=sid, sql="SELECT count(*) AS n FROM accounts")
        assert read["verdict"] == "OK" and read["rows"][0]["n"] == 50, read
        drop = await call("execute_sql", session_id=sid, sql="DROP TABLE accounts")
        assert drop["verdict"] == "POLICY_BLOCKED", drop
        await call("rollback_session", session_id=sid)
    print("    healthy: read OK, DROP blocked")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
