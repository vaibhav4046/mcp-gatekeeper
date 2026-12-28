"""Bearer-token gate for the streamable HTTP transport.

stdio needs none of this: whoever started the process is the caller. Over HTTP anyone who can
reach the port can send SQL, so every request except the two health probes must carry
`Authorization: Bearer <GATEKEEPER_AUTH_TOKEN>`.

One token stands for one agent identity (the one the server was started with). Run one server
per agent; do not share a token between agents whose sessions must be kept apart.
"""

from __future__ import annotations

import hmac
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

MIN_TOKEN_LENGTH = 32
PUBLIC_PATHS = frozenset({"/healthz", "/readyz"})


class BearerAuth:
    """Pure ASGI middleware, so streaming responses pass through untouched."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        if len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"the auth token must be at least {MIN_TOKEN_LENGTH} characters")
        self.app = app
        self._token = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or (scope["type"] == "http" and (_is_probe(scope) or self._authorised(scope))):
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

    def _authorised(self, scope: Scope) -> bool:
        headers: list[tuple[bytes, Any]] = scope.get("headers", [])
        values = [v for k, v in headers if k.lower() == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, token = values[0].partition(b" ")
        return scheme.lower() == b"bearer" and hmac.compare_digest(token.strip(), self._token)


def _is_probe(scope: Scope) -> bool:
    return scope.get("method") in ("GET", "HEAD") and scope.get("path") in PUBLIC_PATHS
