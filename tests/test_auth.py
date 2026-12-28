"""Over HTTP: no token, no service. Real server, real socket, real PostgreSQL."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import psycopg
import pytest
import uvicorn
from conftest import DATABASE_URL, ROOT, reset_schema
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from psycopg.conninfo import make_conninfo

from mcp_gatekeeper import Settings, server
from mcp_gatekeeper.audit import AuditLog, Redactor, verify_trace
from mcp_gatekeeper.auth import BearerAuth
from mcp_gatekeeper.server import StartupRefused, check_http_startup, http_app

TOKEN = "test-token-not-a-secret-0123456789abcdef"
APP_URL = make_conninfo(DATABASE_URL, user="gatekeeper_app", password="gatekeeper_app")
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
}
MCP_HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


@pytest.fixture(scope="module", autouse=True)
def app_role() -> None:
    """The least-privilege role from docker/init, so this runs on a bare CI database too."""
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'gatekeeper_app'").fetchone():
            conn.execute((ROOT / "docker" / "init" / "01-roles.sql").read_text(encoding="utf-8"))
    reset_schema()  # schema.sql grants the business tables to the role


@asynccontextmanager
async def running_server(monkeypatch: pytest.MonkeyPatch, trace_dir: Path) -> AsyncIterator[str]:
    reset_schema()
    monkeypatch.setenv("DATABASE_URL", APP_URL)
    monkeypatch.setenv("GATEKEEPER_TRACE_DIR", str(trace_dir))
    monkeypatch.delenv("GATEKEEPER_AGENT", raising=False)
    monkeypatch.setattr(server, "_ready", (float("-inf"), False))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    web = uvicorn.Server(uvicorn.Config(http_app(TOKEN), host="127.0.0.1", port=port, log_level="warning", log_config=None))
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


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"authorization": "Bearer wrong-token-wrong-token-wrong-token-xx"},
        {"authorization": f"Bearer {TOKEN[:-1]}"},
        {"authorization": f"Basic {TOKEN}"},
        {"authorization": TOKEN},
        {"authorization": "Bearer"},
    ],
    ids=["anonymous", "wrong", "prefix", "wrong-scheme", "no-scheme", "empty"],
)
async def test_mcp_is_refused_without_the_token(headers: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with running_server(monkeypatch, tmp_path) as base, httpx2.AsyncClient() as http:
        for method in ("POST", "GET", "DELETE"):
            res = await http.request(method, f"{base}/mcp", headers={**MCP_HEADERS, **headers}, json=INITIALIZE)
            assert res.status_code == 401, (method, res.text)
            assert res.headers["www-authenticate"].startswith("Bearer")
    assert list(tmp_path.glob("*.jsonl")) == []  # nothing reached the gatekeeper


async def test_duplicate_authorization_headers_are_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with running_server(monkeypatch, tmp_path) as base, httpx2.AsyncClient() as http:
        headers = [*MCP_HEADERS.items(), ("authorization", f"Bearer {TOKEN}"), ("authorization", "Bearer other")]
        res = await http.post(f"{base}/mcp", headers=headers, json=INITIALIZE)
        assert res.status_code == 401


async def test_only_the_two_probes_are_open(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with running_server(monkeypatch, tmp_path) as base, httpx2.AsyncClient() as http:
        assert (await http.get(f"{base}/healthz")).status_code == 200
        assert (await http.get(f"{base}/readyz")).status_code == 200
        for path in ("/healthz/", "/", "/mcp/../secret", "/readyz/x"):
            assert (await http.get(f"{base}{path}")).status_code == 401, path
        assert (await http.post(f"{base}/healthz")).status_code == 401


async def test_readiness_fails_when_the_database_is_gone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with running_server(monkeypatch, tmp_path) as base, httpx2.AsyncClient() as http:
        gk = server._gatekeeper
        assert gk is not None
        bad = gk.s.model_copy(update={"database_url": "postgresql://nobody@127.0.0.1:1/none"})
        monkeypatch.setattr(gk, "s", bad)
        assert (await http.get(f"{base}/readyz", timeout=10)).status_code == 503
        assert (await http.get(f"{base}/healthz")).status_code == 200  # alive, just not ready


async def test_a_full_session_works_with_the_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    async with running_server(monkeypatch, tmp_path) as base:
        http = create_mcp_http_client(headers={"authorization": f"Bearer {TOKEN}"})
        async with http, Client(streamable_http_client(f"{base}/mcp", http_client=http)) as client:

            async def call(name: str, **args: Any) -> dict[str, Any]:
                data = (await client.call_tool(name, args)).structured_content
                assert isinstance(data, dict)
                return data

            sid = (await call("begin_session"))["session_id"]
            read = await call("execute_sql", session_id=sid, sql="SELECT count(*) AS n FROM accounts")
            assert read["rows"] == [{"n": 50}]
            secret = await call("execute_sql", session_id=sid, sql="SELECT value FROM system_secrets")
            assert secret["verdict"] == "POLICY_BLOCKED"
            assert (await call("commit_session", session_id=sid))["verdict"] == "COMMITTED"


async def test_startup_needs_a_long_token() -> None:
    for token in (None, "", "short"):
        with pytest.raises(StartupRefused, match="GATEKEEPER_AUTH_TOKEN"):
            await check_http_startup(Settings(database_url=APP_URL, auth_token=token))
    with pytest.raises(ValueError, match="at least"):
        BearerAuth(http_app(TOKEN), "short")


async def test_startup_refuses_an_owner_or_superuser_role() -> None:
    with pytest.raises(StartupRefused) as refused:
        await check_http_startup(Settings(database_url=DATABASE_URL, auth_token=TOKEN))
    message = str(refused.value)
    assert "superuser" in message and "owns tables" in message and "restricted table public.system_secrets" in message


@pytest.mark.parametrize(
    ("grant", "revoke", "expected"),
    [
        ("GRANT SELECT (value) ON system_secrets TO {r}", "REVOKE SELECT (value) ON system_secrets FROM {r}", "restricted"),
        ("GRANT DELETE ON audit_logs TO {r}", "REVOKE DELETE ON audit_logs FROM {r}", "restricted"),
        ("GRANT CREATE ON SCHEMA public TO {r}", "REVOKE CREATE ON SCHEMA public FROM {r}", "create objects"),
        ("GRANT pg_read_all_data TO {r}", "REVOKE pg_read_all_data FROM {r}", "pg_read_all_data"),
        ("ALTER ROLE {r} CREATEDB", "ALTER ROLE {r} NOCREATEDB", "create databases"),
    ],
)
async def test_startup_refuses_one_extra_privilege(grant: str, revoke: str, expected: str) -> None:
    settings = Settings(database_url=APP_URL, auth_token=TOKEN)
    assert await check_http_startup(settings) == TOKEN
    with psycopg.connect(DATABASE_URL, autocommit=True) as admin:
        admin.execute(grant.format(r="gatekeeper_app"))
        try:
            with pytest.raises(StartupRefused, match=expected):
                await check_http_startup(settings)
        finally:
            admin.execute(revoke.format(r="gatekeeper_app"))


async def test_startup_can_insist_on_verified_tls() -> None:
    with pytest.raises(StartupRefused, match="verify-full"):
        await check_http_startup(Settings(database_url=APP_URL, auth_token=TOKEN, require_db_tls=True))


def test_the_command_line_refuses_to_serve_without_a_token() -> None:
    # Windows cannot open a socket without SYSTEMROOT
    env = {"PATH": "", "DATABASE_URL": APP_URL, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    run = subprocess.run(
        [sys.executable, "-c", "from mcp_gatekeeper.cli import main; main()", "serve", "--transport", "streamable-http"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run.returncode == 2, run.stderr
    assert "refusing to serve over HTTP" in run.stderr


def test_trace_lines_can_be_mirrored_to_the_log(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="mcp_gatekeeper.audit")
    trace = AuditLog(tmp_path / "t.jsonl", Redactor([TOKEN]), to_logs=True)
    trace.write({"event": "execute_sql", "sql": f"SELECT '{TOKEN}'"})
    trace.write({"event": "commit_session"})
    mirrored = [r.getMessage() for r in caplog.records if r.name == "mcp_gatekeeper.audit"]
    assert len(mirrored) == 2 and TOKEN not in "".join(mirrored)
    assert json.loads(mirrored[0])["event"] == "execute_sql"
    rebuilt = tmp_path / "from-logs.jsonl"
    rebuilt.write_text("".join(f"{line}\n" for line in mirrored), encoding="utf-8")
    assert verify_trace(rebuilt).ok  # the log copy is as tamper-evident as the file
