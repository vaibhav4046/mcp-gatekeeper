"""One token per agent: each caller gets its own role, sessions and request limit."""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from conftest import reset_schema
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from test_auth import APP_URL, INITIALIZE, MCP_HEADERS, app_role  # noqa: F401 (module fixture: the small role)
from test_rate_limit import Clock, ok_app, status

from mcp_gatekeeper import Gatekeeper, Settings
from mcp_gatekeeper.auth import BearerAuth
from mcp_gatekeeper.server import StartupRefused, check_http_startup, http_app

WRITER = "writer-token-not-a-secret-0123456789abcdef"
READER = "reader-token-not-a-secret-0123456789abcdef"
BOTH = f"default={WRITER},analyst={READER}"


# ------------------------------------------------------------------ configuration
def test_tokens_map_to_agents(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEKEEPER_AGENT_TOKENS", f" default={WRITER}, analyst={READER} ")
    assert Settings.from_env().token_agents() == {WRITER: "default", READER: "analyst"}
    assert Settings(auth_token=WRITER).token_agents() == {WRITER: "default"}
    assert Settings(auth_token=WRITER, agent="analyst").token_agents() == {WRITER: "analyst"}
    assert Settings(auth_token=WRITER, agent_tokens=f"analyst={READER}").token_agents() == {WRITER: "default", READER: "analyst"}


@pytest.mark.parametrize(
    ("value", "complaint"),
    [
        (f"nobody={READER}", "not in the policy"),
        ("analyst=tooshort", "at least 32"),
        (f"default={WRITER},analyst={WRITER}", "same token"),
        (f"analyst={WRITER},analyst={READER}", "more than one token"),
        (READER, "agent=token"),
        (f"={READER}", "agent=token"),
    ],
)
async def test_startup_refuses_a_bad_token_list_without_printing_a_token(value: str, complaint: str) -> None:
    with pytest.raises(StartupRefused, match=complaint) as refused:
        await check_http_startup(Settings(database_url=APP_URL, agent_tokens=value))
    for secret in (WRITER, READER, "tooshort"):
        assert secret not in str(refused.value)


async def test_a_token_list_alone_is_enough_to_start() -> None:
    await check_http_startup(Settings(database_url=APP_URL, agent_tokens=BOTH))


async def test_an_empty_token_list_refuses_to_start_instead_of_crashing() -> None:
    with pytest.raises(StartupRefused, match="GATEKEEPER_AUTH_TOKEN"):
        await check_http_startup(Settings(database_url=APP_URL, agent_tokens=" , "))


async def test_stdio_does_not_care_about_an_http_token(settings: Settings) -> None:
    """A short or wrong token in the environment must not stop a server that never uses it."""
    for bad in ({"auth_token": "short"}, {"agent_tokens": "nobody=short"}, {"agent_tokens": "junk"}):
        gk = await Gatekeeper.create(settings.model_copy(update=bad))
        await gk.aclose()


async def test_every_http_token_is_redacted(settings: Settings) -> None:
    reset_schema()
    gk = await Gatekeeper.create(settings.model_copy(update={"agent_tokens": BOTH}))
    try:
        sid = (await gk.begin_session()).session_id
        await gk.execute_sql(sid, f"SELECT '{READER}' AS t FROM accounts WHERE id = 1")
        assert READER not in gk.trace_path(sid).read_text(encoding="utf-8")
    finally:
        await gk.aclose()


def test_the_token_list_is_not_in_the_settings_repr() -> None:
    assert WRITER not in repr(Settings(agent_tokens=BOTH))


async def test_each_token_has_its_own_request_limit() -> None:
    app = BearerAuth(ok_app, {WRITER: "default", READER: "analyst"}, per_minute=1, clock=Clock())
    assert (await status(app, token=WRITER))[0] == 200
    assert (await status(app, token=WRITER))[0] == 429
    assert (await status(app, token=READER))[0] == 200  # the other agent is not starved


# ------------------------------------------------------------------ over a real socket
@asynccontextmanager
async def two_agent_server(monkeypatch: pytest.MonkeyPatch, trace_dir: Path) -> AsyncIterator[str]:
    reset_schema()
    monkeypatch.setenv("DATABASE_URL", APP_URL)
    monkeypatch.setenv("GATEKEEPER_TRACE_DIR", str(trace_dir))
    monkeypatch.setenv("GATEKEEPER_AGENT_TOKENS", BOTH)
    monkeypatch.delenv("GATEKEEPER_AGENT", raising=False)
    monkeypatch.delenv("GATEKEEPER_AUTH_TOKEN", raising=False)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = http_app(Settings.from_env().token_agents())
    web = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", log_config=None))
    task = asyncio.create_task(web.serve())
    try:
        for _ in range(200):
            if web.started:
                break
            await asyncio.sleep(0.05)
        assert web.started, "server did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        web.should_exit = True
        await task


@asynccontextmanager
async def agent_client(base: str, token: str) -> AsyncIterator[Any]:
    http = create_mcp_http_client(headers={"authorization": f"Bearer {token}"})
    async with http, Client(streamable_http_client(f"{base}/mcp", http_client=http)) as client:

        async def call(tool: str, **args: Any) -> dict[str, Any]:
            data = (await client.call_tool(tool, args)).structured_content
            assert isinstance(data, dict)
            return data

        yield call


async def test_the_token_decides_the_role(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with two_agent_server(monkeypatch, tmp_path) as base, agent_client(base, READER) as analyst:
        begun = await analyst("begin_session")
        assert begun["role"] == "read_only"
        sid = begun["session_id"]
        write = await analyst("execute_sql", session_id=sid, sql="DELETE FROM orders WHERE id = 1", expected_version=1)
        assert write["verdict"] == "POLICY_BLOCKED"


async def test_another_agent_cannot_touch_a_session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with (
        two_agent_server(monkeypatch, tmp_path) as base,
        agent_client(base, WRITER) as writer,
        agent_client(base, READER) as analyst,
    ):
        sid = (await writer("begin_session"))["session_id"]
        seen = await writer("execute_sql", session_id=sid, sql="SELECT version FROM accounts WHERE id = 1")
        version = seen["rows"][0]["version"]
        await writer("execute_sql", session_id=sid, sql="UPDATE accounts SET balance = 1 WHERE id = 1", expected_version=version)

        unknown = "0" * 32
        for tool, extra in (
            ("execute_sql", {"sql": "SELECT balance FROM accounts WHERE id = 1"}),
            ("commit_session", {}),
            ("rollback_session", {}),
            ("get_session_trace", {}),
        ):
            theirs = await analyst(tool, session_id=sid, **extra)
            nothing = await analyst(tool, session_id=unknown, **extra)
            assert theirs["verdict"] == "UNKNOWN_SESSION", (tool, theirs)
            # the answer must not say whether the session exists
            drop = ("session_id", "latency_ms")
            assert {k: v for k, v in theirs.items() if k not in drop} == {k: v for k, v in nothing.items() if k not in drop}

        assert (await writer("commit_session", session_id=sid))["verdict"] == "COMMITTED"
        assert (await writer("get_session_trace", session_id=sid))["events"][0]["agent"] == "default"


async def test_a_stolen_transport_session_keeps_the_callers_identity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The MCP session id is not a credential: the token on each request decides who is asking."""
    async with two_agent_server(monkeypatch, tmp_path) as base, httpx2.AsyncClient() as http:

        def headers(token: str, mcp_session: str = "") -> dict[str, str]:
            extra = {"mcp-session-id": mcp_session, "mcp-protocol-version": "2025-06-18"} if mcp_session else {}
            return {**MCP_HEADERS, "authorization": f"Bearer {token}", **extra}

        opened = await http.post(f"{base}/mcp", headers=headers(WRITER), json=INITIALIZE)
        transport = opened.headers["mcp-session-id"]
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        await http.post(f"{base}/mcp", headers=headers(WRITER, transport), json=ready)

        async def call(token: str, tool: str, **args: Any) -> dict[str, Any]:
            body = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}}
            res = await http.post(f"{base}/mcp", headers=headers(token, transport), json=body)
            data = [line[5:] for line in res.text.splitlines() if line.startswith("data:")]
            result = json.loads(data[-1] if data else res.text)["result"]["structuredContent"]
            assert isinstance(result, dict)
            return result

        sid = (await call(WRITER, "begin_session"))["session_id"]
        assert (await call(READER, "commit_session", session_id=sid))["verdict"] == "UNKNOWN_SESSION"
        assert (await call(READER, "begin_session"))["role"] == "read_only"
        assert (await call(WRITER, "commit_session", session_id=sid))["verdict"] == "COMMITTED"
