"""Bearer-token gate for the streamable HTTP transport.

stdio needs none of this: whoever started the process is the caller. Over HTTP anyone who can
reach the port can send SQL, so every request except the two health probes must carry
`Authorization: Bearer <token>`.

Each token stands for one agent identity, which decides the role and owns the sessions it opens.
The identity comes from the token of the request, never from the MCP session or the model. Each
agent has its own request limit, so one cannot use up another's.

Only requests that carry a token use a limit: a caller without one cannot lock an agent out. The
limit does not slow down guessing or a flood of refused requests; put that limit in front of the
server.
"""

from __future__ import annotations

import hmac
import math
import time
from collections.abc import Callable, Mapping
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

from .config import MIN_TOKEN_LENGTH

AGENT_KEY = "gatekeeper.agent"  # where the caller's identity is put on the request scope
PUBLIC_PATHS = frozenset({"/healthz", "/readyz"})


class _Bucket:
    def __init__(self, per_minute: int, clock: Callable[[], float]) -> None:
        self.per_minute = per_minute
        self._clock = clock
        self._left = float(per_minute)
        self._seen = clock()

    def wait_s(self) -> int:
        """Take one request. 0 when it may pass, else the seconds until one may."""
        if not self.per_minute:
            return 0
        now = self._clock()
        self._left = min(self.per_minute, self._left + (now - self._seen) * self.per_minute / 60)
        self._seen = now
        if self._left < 1:
            return math.ceil((1 - self._left) * 60 / self.per_minute)
        self._left -= 1
        return 0


class BearerAuth:
    """Pure ASGI middleware, so streaming responses pass through untouched."""

    def __init__(
        self,
        app: ASGIApp,
        tokens: str | Mapping[str, str],
        per_minute: int = 0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # a single token names no agent: the server's own identity applies
        agents: dict[str, str | None] = {tokens: None} if isinstance(tokens, str) else dict(tokens)
        if not agents or any(len(t) < MIN_TOKEN_LENGTH for t in agents):
            raise ValueError(f"the auth token must be at least {MIN_TOKEN_LENGTH} characters")
        self.app = app
        self.per_minute = per_minute  # 0: no limit
        self._callers = [(t.encode(), agent, _Bucket(per_minute, clock)) for t, agent in agents.items()]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or (scope["type"] == "http" and _is_probe(scope)):
            await self.app(scope, receive, send)
        elif scope["type"] == "http" and (caller := self._caller(scope)):
            agent, bucket = caller
            if wait_s := bucket.wait_s():
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [(b"content-type", b"text/plain"), (b"retry-after", str(wait_s).encode())],
                    }
                )
                await send({"type": "http.response.body", "body": b"too many requests"})
            else:
                await self.app({**scope, AGENT_KEY: agent}, receive, send)
        elif scope["type"] == "http":
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b'Bearer realm="mcp-gatekeeper"')],
                }
            )
            await send({"type": "http.response.body", "body": b"unauthorised"})
        else:  # websocket or anything new: refuse rather than guess
            await send({"type": "websocket.close", "code": 1008})

    def _caller(self, scope: Scope) -> tuple[str | None, _Bucket] | None:
        headers: list[tuple[bytes, Any]] = scope.get("headers", [])
        values = [v for k, v in headers if k.lower() == b"authorization"]
        if len(values) != 1:
            return None
        scheme, _, token = values[0].partition(b" ")
        if scheme.lower() != b"bearer":
            return None
        found = None
        for known, agent, bucket in self._callers:  # compare with all of them: no early exit to time
            if hmac.compare_digest(token.strip(), known):
                found = agent, bucket
        return found


def _is_probe(scope: Scope) -> bool:
    return scope.get("method") in ("GET", "HEAD") and scope.get("path") in PUBLIC_PATHS
