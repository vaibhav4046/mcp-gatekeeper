"""Run the load test and save its numbers. Needs Docker and openssl.

    uv run python load/run.py

It builds the image (or uses the one named in IMAGE), starts PostgreSQL with TLS and the server
in a small container, runs k6 four times and writes load/results.json. Everything it starts is
removed at the end. Each run gets a new database and a new server.
"""

from __future__ import annotations

import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
POSTGRES = "postgres:16-alpine"
K6 = "grafana/k6:1.3.0"
NET, DB, SERVER = "gk-load", "gk-load-db", "gk-load-server"
CPUS, MEMORY, USERS = "0.25", "512m", 8
DURATION = os.environ.get("DURATION", "60s")
# name, k6 mode, accounts in the table, table hashing
RUNS = (
    ("Read", "read", 50, True),
    ("Write", "write", 50, True),
    ("Read, large table", "read", 10_000, True),
    ("Read, large table, hashing off", "read", 10_000, False),
)


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run(args, capture_output=True, text=True, input=stdin, check=False)  # noqa: S603 (fixed commands)
    if check and done.returncode:
        sys.exit(f"{' '.join(args[:3])} failed:\n{done.stderr[-2000:]}")
    return done.stdout.strip()


def wait_for(what: str, *args: str) -> None:
    for _ in range(120):
        if subprocess.run(args, capture_output=True, check=False).returncode == 0:  # noqa: S603 (fixed commands)
            return
        time.sleep(0.5)
    sys.exit(f"{what} did not become ready:\n{run('docker', 'logs', '--tail', '30', SERVER, check=False)}")


def make_certificates(directory: Path) -> None:
    """A private CA and a server certificate for the name the database has on the network."""
    ca_key, ca, key, request, cert, extensions = (
        str(directory / n) for n in ("ca.key", "ca.crt", "server.key", "server.csr", "server.crt", "san")
    )
    Path(extensions).write_text(f"subjectAltName=DNS:{DB}\n", encoding="utf-8")
    new_key = ("-newkey", "rsa:2048", "-nodes")
    run("openssl", "req", "-x509", *new_key, "-days", "2", "-subj", "/CN=gk-load-ca", "-keyout", ca_key, "-out", ca)
    run("openssl", "req", *new_key, "-subj", f"/CN={DB}", "-keyout", key, "-out", request)
    run(
        "openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "2",
        "-extfile", extensions, "-out", cert,
    )  # fmt: skip
    directory.chmod(0o755)
    for path in (ca, cert, key):
        Path(path).chmod(0o644)  # a throwaway key; the containers run as other users


def start_database(certs: Path, accounts: int) -> None:
    start = (
        "cp /certs/server.* /tmp/ && chown postgres /tmp/server.* && chmod 600 /tmp/server.key && "
        "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key"
    )
    run(
        "docker", "run", "-d", "--name", DB, "--network", NET,
        "-e", "POSTGRES_USER=gatekeeper", "-e", "POSTGRES_PASSWORD=gatekeeper", "-e", "POSTGRES_DB=gatekeeper",
        "-v", f"{certs}:/certs:ro",
        "-v", f"{ROOT / 'docker' / 'init' / '01-roles.sql'}:/docker-entrypoint-initdb.d/01-roles.sql:ro",
        "-v", f"{ROOT / 'benchmarks' / 'schema.sql'}:/docker-entrypoint-initdb.d/02-schema.sql:ro",
        "--entrypoint", "sh", POSTGRES, "-c", start,
    )  # fmt: skip
    wait_for("the database", "docker", "exec", DB, "pg_isready", "-h", "127.0.0.1", "-U", "gatekeeper")
    if accounts > 50:
        sql = f"INSERT INTO accounts (owner, balance) SELECT 'load_' || g, 1000 FROM generate_series(51, {accounts}) g;"
        run("docker", "exec", "-i", DB, "psql", "-v", "ON_ERROR_STOP=1", "-U", "gatekeeper", stdin=sql)


def start_server(image: str, certs: Path, token: str, hashing: bool) -> None:
    url = f"postgresql://gatekeeper_app:gatekeeper_app@{DB}:5432/gatekeeper?sslmode=verify-full&sslrootcert=/certs/ca.crt"
    settings = {
        "DATABASE_URL": url,
        "GATEKEEPER_AUTH_TOKEN": token,
        "GATEKEEPER_REQUIRE_DB_TLS": "1",
        "GATEKEEPER_RATE_LIMIT_PER_MINUTE": "0",
        "GATEKEEPER_AUDIT_LOG": "1",
        "GATEKEEPER_HASH_STATE": "1" if hashing else "0",
    }
    env = [part for name, value in settings.items() for part in ("-e", f"{name}={value}")]
    run(
        "docker", "run", "-d", "--name", SERVER, "--network", NET, "--cpus", CPUS, "--memory", MEMORY,
        "--log-opt", "max-size=10m", "-v", f"{certs / 'ca.crt'}:/certs/ca.crt:ro", *env, image,
    )  # fmt: skip
    probe = "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=3)"
    wait_for("the server", "docker", "exec", SERVER, "python", "-c", probe)


def k6_run(out: Path, token: str, mode: str, accounts: int) -> dict[str, Any]:
    run(
        "docker", "run", "--rm", "--network", NET, "-v", f"{ROOT / 'load'}:/scripts:ro", "-v", f"{out}:/out",
        K6, "run", "--quiet", "-e", f"URL=http://{SERVER}:8000", "-e", f"TOKEN={token}", "-e", f"MODE={mode}",
        "-e", f"ROWS={accounts}", "-e", f"VUS={USERS}", "-e", f"DURATION={DURATION}",
        "--summary-export=/out/summary.json", "/scripts/gatekeeper.k6.js",
    )  # fmt: skip
    metrics: dict[str, Any] = json.loads((out / "summary.json").read_text(encoding="utf-8"))["metrics"]
    return metrics


def result(name: str, accounts: int, m: dict[str, Any]) -> dict[str, Any]:
    conflicts = m.get("gk_version_conflicts", {}).get("count", 0)
    # Counted from what did finish: an HTTP or tool error stops the script before it can count itself.
    failed = m["iterations"]["count"] - m["gk_transactions"]["count"] - conflicts
    return {
        "name": name,
        "accounts": accounts,
        "requests": m["http_reqs"]["count"],
        "requests_per_s": round(m["http_reqs"]["rate"], 1),
        "p95_ms": round(m["http_req_duration"]["p(95)"], 1),
        "transactions": m["gk_transactions"]["count"],
        "transactions_per_s": round(m["gk_transactions"]["rate"], 2),
        "failed": failed,
        "version_conflicts": conflicts,
    }


def commit_id() -> str:
    head = run("git", "-C", str(ROOT), "rev-parse", "--short", "HEAD", check=False) or "unknown"
    dirty = run("git", "-C", str(ROOT), "status", "--porcelain", "--", "src", "load/run.py", "load/gatekeeper.k6.js", check=False)
    return f"{head}+changes" if dirty else head


def clean_up() -> None:
    run("docker", "rm", "-f", SERVER, DB, check=False)
    run("docker", "network", "rm", NET, check=False)


def main() -> None:
    for tool in ("docker", "openssl"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is needed")
    commit = commit_id()
    image = os.environ.get("IMAGE", "")
    if not image:
        image = "mcp-gatekeeper:load"
        run("docker", "build", "-q", "-t", image, str(ROOT))
    token = secrets.token_hex(32)
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        certs, out = Path(tmp) / "certs", Path(tmp) / "out"
        certs.mkdir()
        out.mkdir()
        out.chmod(0o777)  # k6 runs as its own user
        make_certificates(certs)
        try:
            for name, mode, accounts, hashing in RUNS:
                clean_up()
                run("docker", "network", "create", NET)
                start_database(certs, accounts)
                start_server(image, certs, token, hashing)
                results.append(result(name, accounts, k6_run(out, token, mode, accounts)))
                print(json.dumps(results[-1]), flush=True)
        finally:
            clean_up()
    environment = {
        "timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "commit": commit,
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "postgres": POSTGRES,
        "k6": K6,
        "server_cpus": CPUS,
        "server_memory": MEMORY.replace("m", " MiB"),
        "users": USERS,
        "duration": DURATION,
    }
    payload = {"environment": environment, "runs": results}
    (ROOT / "load" / "results.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
