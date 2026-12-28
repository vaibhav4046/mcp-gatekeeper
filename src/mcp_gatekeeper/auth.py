"""Bearer-token gate for the streamable HTTP transport.

stdio needs none of this: whoever started the process is the caller. Over HTTP anyone who can
reach the port can send SQL, so every request except the two health probes must carry
`Authorization: Bearer <GATEKEEPER_AUTH_TOKEN>`.

One token stands for one agent identity (the one the server was started with). Run one server
per agent; do not share a token between agents whose sessions must be kept apart.

So the request limit is one bucket for the server. Only requests that carry the token use it: a
caller without the token cannot lock the agent out. It does not slow down guessing or a flood of
refused requests; put that limit in front of the server.
"""

from __future__ import annotations

import hmac
import math
import time
from collections.abc import Callable
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

MIN_TOKEN_LENGTH = 32
PUBLIC_PATHS = frozenset({"/healthz", "/readyz"})


class BearerAuth:
    """Pure ASGI middleware, so streaming responses pass through untouched."""

    def __init__(
        self, app: ASGIApp, token: str, per_minute: int = 0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"the auth token must be at least {MIN_TOKEN_LENGTH} characters")
        self.app = app
        self._token = token.encode()
        self.per_minute = per_minute  # 0: no limit
        self._clock = clock
        self._left = float(per_minute)
        self._seen = clock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or (scope["type"] == "http" and _is_probe(scope)):
            await self.app(scope, receive, send)
        elif scope["type"] == "http" and self._authorised(scope):
            if wait_s := self._wait_s():
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [(b"content-type", b"text/plain"), (b"retry-after", str(wait_s).encode())],
                    }
                )
                await send({"type": "http.response.body", "body": b"too many requests"})
            else:
                await self.app(scope, receive, send)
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

    def _wait_s(self) -> int:
        """Take one request from the bucket. 0 when it may pass, else the seconds until one may."""
        if not self.per_minute:
            return 0
        now = self._clock()
        self._left = min(self.per_minute, self._left + (now - self._seen) * self.per_minute / 60)
        self._seen = now
        if self._left < 1:
            return math.ceil((1 - self._left) * 60 / self.per_minute)
        self._left -= 1
        return 0

    def _authorised(self, scope: Scope) -> bool:
        headers: list[tuple[bytes, Any]] = scope.get("headers", [])
        values = [v for k, v in headers if k.lower() == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, token = values[0].partition(b" ")
        return scheme.lower() == b"bearer" and hmac.compare_digest(token.strip(), self._token)


def _is_probe(scope: Scope) -> bool:
    return scope.get("method") in ("GET", "HEAD") and scope.get("path") in PUBLIC_PATHS
