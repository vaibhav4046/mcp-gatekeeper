"""One real MCP session against a running gatekeeper. Exits non-zero unless it behaves."""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client


async def main(url: str) -> None:
    async with httpx2.AsyncClient() as anonymous:
        status = (await anonymous.post(url, json={})).status_code
        assert status == 401, f"anonymous request got {status}, expected 401"
    http = create_mcp_http_client(headers={"authorization": f"Bearer {os.environ['GATEKEEPER_AUTH_TOKEN']}"})
    async with http, Client(streamable_http_client(url, http_client=http)) as client:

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
    print("    healthy: anonymous refused, read OK, DROP blocked")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
