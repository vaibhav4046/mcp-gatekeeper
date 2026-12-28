"""MCP server exposing the gatekeeper. Logs go to stderr only (stdout carries the protocol)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import psycopg
import uvicorn
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp

from .auth import AGENT_KEY, BearerAuth
from .config import MIN_TOKEN_LENGTH, Settings
from .privileges import privilege_problems, tls_problems
from .proxy import Gatekeeper, Result, connection_options
from .telemetry import JsonFormatter
from .telemetry import setup as setup_telemetry

log = logging.getLogger("mcp_gatekeeper.server")

_gatekeeper: Gatekeeper | None = None

INSTRUCTIONS = """\
Safety proxy in front of PostgreSQL. Workflow: begin_session -> execute_sql (one statement per
call) -> commit_session or rollback_session. To UPDATE/DELETE a versioned row, first SELECT its
`version` column and pass it as expected_version. If you get CONCURRENT_MODIFICATION_CONFLICT,
call rollback_session, re-read, and retry. A session whose mutating step failed cannot commit.
"""


def _error_type_only(record: logging.LogRecord) -> bool:
    """The pool logs libpq messages, and those can quote part of the password."""
    if isinstance(record.args, tuple):
        record.args = tuple(type(a).__name__ if isinstance(a, BaseException) else a for a in record.args)
    return True


def configure_logging() -> None:
    handler = logging.StreamHandler(sys.stderr)
    if os.environ.get("GATEKEEPER_LOG_FORMAT") == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    # force: the MCP SDK configures logging when MCPServer is created, which would win otherwise
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    logging.getLogger("psycopg.pool").addFilter(_error_type_only)


async def _reaper(gk: Gatekeeper) -> None:
    while True:
        await asyncio.sleep(30)
        closed = await gk.reap_idle()
        if closed:
            log.info("closed %d idle session(s)", len(closed))


@asynccontextmanager
async def lifespan(_server: MCPServer[Any]) -> AsyncIterator[dict[str, Any]]:
    global _gatekeeper
    _gatekeeper = await Gatekeeper.create(Settings.from_env())
    reaper = asyncio.create_task(_reaper(_gatekeeper))
    log.info("gatekeeper ready (agent=%s)", _gatekeeper.s.agent or _gatekeeper.p.default_agent)
    try:
        yield {}
    finally:
        reaper.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reaper
        await _gatekeeper.aclose()
        _gatekeeper = None


mcp: MCPServer[Any] = MCPServer("mcp-gatekeeper", instructions=INSTRUCTIONS, lifespan=lifespan)


def _gk() -> Gatekeeper:
    if _gatekeeper is None:
        raise RuntimeError("gatekeeper not initialised")
    return _gatekeeper


def _out(res: Result) -> dict[str, Any]:
    # default=str turns Decimal/datetime into strings so the result is plain JSON.
    data: dict[str, Any] = json.loads(json.dumps(res.model_dump(exclude_none=True), default=str))
    return data


def _caller(ctx: Context) -> str | None:
    """The agent of the token that sent this request. None over stdio, where the operator is the caller."""
    request = ctx.request_context.request
    agent = request.scope.get(AGENT_KEY) if request is not None else None
    return str(agent) if agent is not None else None


class StartupRefused(RuntimeError):
    """The HTTP server will not start in an unsafe configuration."""


_ready: tuple[float, bool] = (float("-inf"), False)
_ready_lock = asyncio.Lock()
READY_CACHE_S = 10.0


async def _database_answers() -> bool:
    """Cached, and on its own connection: probes are anonymous, and a busy pool is not an outage."""
    global _ready
    async with _ready_lock:
        if time.monotonic() - _ready[0] < READY_CACHE_S:
            return _ready[1]
        ok = False
        if _gatekeeper is not None:
            try:
                async with await psycopg.AsyncConnection.connect(_gatekeeper.s.database_url, connect_timeout=3) as conn:
                    await conn.execute("SELECT 1")
                ok = True
            except psycopg.Error as e:
                log.warning("readiness check failed: %s", type(e).__name__)
        _ready = (time.monotonic(), ok)
        return ok


@mcp.custom_route("/healthz", methods=["GET"])  # type: ignore[untyped-decorator]
async def healthz(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


@mcp.custom_route("/readyz", methods=["GET"])  # type: ignore[untyped-decorator]
async def readyz(_request: Request) -> PlainTextResponse:
    ok = await _database_answers()
    return PlainTextResponse("ready" if ok else "not ready", status_code=200 if ok else 503)


def http_app(tokens: str | dict[str, str], host: str = "127.0.0.1", per_minute: int = 0) -> ASGIApp:
    """The streamable HTTP app behind the token check. The only way this server is put on a network.

    `tokens` is one token (the server's own agent) or a map of token to agent."""
    return BearerAuth(mcp.streamable_http_app(host=host), tokens, per_minute)


async def check_http_startup(settings: Settings) -> str:
    """Return the token, or raise with every reason at once."""
    token = settings.auth_token or ""
    problems = []
    if len(token) < MIN_TOKEN_LENGTH and (token or not settings.agent_tokens):
        problems.append(f"set GATEKEEPER_AUTH_TOKEN to a random string of at least {MIN_TOKEN_LENGTH} characters")
    else:
        try:
            if not settings.token_agents():
                problems.append("set GATEKEEPER_AUTH_TOKEN or GATEKEEPER_AGENT_TOKENS: the token list is empty")
        except ValueError as e:
            problems.append(str(e))
    try:
        options = connection_options(settings.policy.limits)  # check the role that the pool will use
        async with await psycopg.AsyncConnection.connect(settings.database_url, connect_timeout=10, options=options) as conn:
            problems += await privilege_problems(conn, settings.policy.restricted_tables)
            if settings.require_db_tls:
                problems += tls_problems(settings.database_url, conn.pgconn.ssl_in_use)
    except psycopg.Error as e:
        # type only: libpq quotes what it cannot parse in the URL, and that can be the password
        problems.append(f"cannot connect to the database: {type(e).__name__}")
    if problems:
        raise StartupRefused("; ".join(problems))
    return token


async def _serve_http(host: str, port: int) -> None:
    settings = Settings.from_env()
    token = await check_http_startup(settings)
    app = http_app(settings.token_agents() or token, host, settings.rate_limit_per_minute)
    config = uvicorn.Config(app, host=host, port=port, log_level="info", log_config=None)
    await uvicorn.Server(config).serve()


@mcp.tool()
async def begin_session(ctx: Context) -> dict[str, Any]:
    """Open a gatekeeper session (one database transaction at a time). Returns session_id and role.

    The agent identity and role are fixed by the operator (the server's agent, or the HTTP token)."""
    return _out(await _gk().begin_session(_caller(ctx)))


@mcp.tool()
async def execute_sql(session_id: str, sql: str, ctx: Context, expected_version: int | None = None) -> dict[str, Any]:
    """Run one SQL statement inside the session. UPDATE/DELETE on versioned tables need expected_version."""
    return _out(await _gk().execute_sql(session_id, sql, expected_version, _caller(ctx)))


@mcp.tool()
async def commit_session(session_id: str, ctx: Context) -> dict[str, Any]:
    """Commit the session transaction. Refused if any mutating step failed."""
    return _out(await _gk().commit_session(session_id, _caller(ctx)))


@mcp.tool()
async def rollback_session(session_id: str, ctx: Context) -> dict[str, Any]:
    """Roll back the session transaction and clear an ABORTED state."""
    return _out(await _gk().rollback_session(session_id, _caller(ctx)))


@mcp.tool()
async def get_session_trace(session_id: str, ctx: Context) -> dict[str, Any]:
    """Return the hash-chained JSONL replay trace of a session as a list of events."""
    events = _gk().get_trace(session_id, _caller(ctx))
    if events is None:
        return {"verdict": "UNKNOWN_SESSION", "session_id": session_id}
    return {"session_id": session_id, "events": events}


def serve(transport: str = "stdio", host: str = "127.0.0.1", port: int = 8000) -> None:
    configure_logging()
    if setup_telemetry():
        log.info("OpenTelemetry export enabled")
    if sys.platform == "win32":
        # psycopg's async driver needs a selector event loop on Windows.
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # type: ignore[attr-defined,unused-ignore]
    if transport == "stdio":
        mcp.run("stdio")
    else:
        asyncio.run(_serve_http(host, port))
