"""libpq quotes the piece of a bad connection string that it could not parse. That piece can be the password."""

from __future__ import annotations

import logging

import psycopg
import pytest
from conftest import DATABASE_URL
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from mcp_gatekeeper import Settings, server
from mcp_gatekeeper.cli import _doctor
from mcp_gatekeeper.server import StartupRefused, check_http_startup

TOKEN = "test-token-not-a-secret-0123456789abcdef"
PIECE = "Tail4321Secret"
_D = conninfo_to_dict(DATABASE_URL)
HOST = f"{_D.get('host', 'localhost')}:{_D.get('port', 5432)}/{_D['dbname']}"
BAD_URLS = {
    "unencoded-at": f"postgresql://app:abc@{PIECE}@{HOST}",  # the tail becomes part of the host name
    "bad-percent": f"postgresql://app:%zz{PIECE}@{HOST}",
    "keyword-space": make_conninfo(DATABASE_URL, password="x") + f" password=abc {PIECE}",
}


@pytest.mark.parametrize("url", BAD_URLS.values(), ids=BAD_URLS.keys())
async def test_startup_and_doctor_do_not_print_libpq_messages(url: str) -> None:
    with pytest.raises(StartupRefused, match=r"cannot connect to the database: (Operational|Programming)Error") as refused:
        await check_http_startup(Settings(database_url=url, auth_token=TOKEN))
    assert PIECE not in str(refused.value)
    assert PIECE not in str(await _doctor(Settings(database_url=url)))


def test_pool_log_lines_name_the_error_type_only(capsys: pytest.CaptureFixture[str]) -> None:
    root = logging.getLogger()
    saved, level = root.handlers[:], root.level
    try:
        server.configure_logging()
        logging.getLogger("psycopg.pool").warning("error connecting in %r: %s", "pool-1", psycopg.OperationalError(PIECE))
    finally:
        root.handlers[:] = saved
        root.setLevel(level)
    logged = capsys.readouterr().err
    assert "error connecting in 'pool-1': OperationalError" in logged and PIECE not in logged
