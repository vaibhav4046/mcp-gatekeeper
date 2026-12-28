"""Over HTTP, one token may send only so many requests a minute."""

from __future__ import annotations

from collections.abc import MutableMapping
from typing import Any

import pytest
import uvicorn
from conftest import DATABASE_URL
from pydantic import ValidationError

from mcp_gatekeeper import Settings, server
from mcp_gatekeeper.auth import BearerAuth

TOKEN = "test-token-not-a-secret-0123456789abcdef"


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


async def ok_app(_scope: Any, _receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})


async def status(
    app: BearerAuth, *, token: str = TOKEN, method: str = "POST", path: str = "/mcp"
) -> tuple[int, dict[bytes, bytes]]:
    sent: list[dict[str, Any]] = []

    async def send(message: MutableMapping[str, Any]) -> None:
        sent.append(dict(message))

    async def receive() -> dict[str, Any]:
        return {"type": "http.request"}

    headers = [(b"authorization", f"Bearer {token}".encode())]
    await app({"type": "http", "method": method, "path": path, "headers": headers}, receive, send)
    return sent[0]["status"], dict(sent[0].get("headers", []))


async def test_requests_over_the_limit_are_refused_until_time_passes() -> None:
    clock = Clock()
    app = BearerAuth(ok_app, TOKEN, per_minute=2, clock=clock)
    assert [(await status(app))[0] for _ in range(2)] == [200, 200]
    code, headers = await status(app)
    assert code == 429 and headers[b"retry-after"] == b"30"
    clock.now += 30  # one more is earned every 30 s
    assert [(await status(app))[0] for _ in range(2)] == [200, 429]
    clock.now += 3600  # an idle hour does not save up more than one minute's worth
    assert [(await status(app))[0] for _ in range(3)] == [200, 200, 429]


async def test_probes_and_refused_tokens_use_none_of_the_limit() -> None:
    app = BearerAuth(ok_app, TOKEN, per_minute=1, clock=Clock())
    for _ in range(5):
        assert (await status(app, token="wrong"))[0] == 401
        assert (await status(app, method="GET", path="/healthz"))[0] == 200
    assert (await status(app))[0] == 200
    assert (await status(app))[0] == 429
    assert (await status(app, method="GET", path="/readyz"))[0] == 200


async def test_zero_switches_the_limit_off() -> None:
    app = BearerAuth(ok_app, TOKEN, per_minute=0)
    assert {(await status(app))[0] for _ in range(3000)} == {200}


def test_the_limit_is_a_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().rate_limit_per_minute == 1200
    monkeypatch.setenv("GATEKEEPER_RATE_LIMIT_PER_MINUTE", "90")
    assert Settings.from_env().rate_limit_per_minute == 90
    monkeypatch.setenv("GATEKEEPER_RATE_LIMIT_PER_MINUTE", "-1")
    with pytest.raises(ValidationError):
        Settings.from_env()


async def test_the_served_app_has_the_configured_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    served: list[Any] = []

    class FakeServer:
        def __init__(self, config: Any) -> None:
            served.append(config.app)

        async def serve(self) -> None:
            return None

    async def token_ok(_settings: Settings) -> str:
        return TOKEN

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(server, "check_http_startup", token_ok)
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.setenv("GATEKEEPER_RATE_LIMIT_PER_MINUTE", "7")
    await server._serve_http("127.0.0.1", 0)
    assert served[0].per_minute == 7
