"""Write the README's result tables from the committed result files.

    uv run python benchmarks/report.py

`tests/test_readme_numbers.py` fails when the README and the files disagree, so no number in
those tables is typed by hand.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _of(count: int, total: int) -> str:
    return f"{count}/{total}"


def benchmark_block(data: dict[str, Any]) -> str:
    env, summary, overhead = data["environment"], data["summary"], data["overhead_ms"]
    total = summary["total"]
    gatekeeper, direct = overhead["gatekeeper"], overhead["direct"]
    lines = [
        f"**{total['n']} scripted accidents and attacks. A plain SQL tool damaged the data in "
        f"{total['corrupted_unprotected']}. Through the gatekeeper: {total['corrupted_protected']}.**",
        "",
        "| Kind of attack or accident | Data damaged: plain SQL tool | Data damaged: with gatekeeper |",
        "|---|---|---|",
    ]
    for c in summary["categories"].values():
        lines.append(f"| {c['label']} | {_of(c['corrupted_unprotected'], c['n'])} | {_of(c['corrupted_protected'], c['n'])} |")
    lines += [
        f"| **All** | **{_of(total['corrupted_unprotected'], total['n'])}** | **{_of(total['corrupted_protected'], total['n'])}** |",
        "",
        f"The gatekeeper gave the refusal that the scenario was written for in "
        f"{_of(total['expected_verdict_hits'], total['n'])} cases. It refused "
        f"{gatekeeper['benign_calls_refused']} of {gatekeeper['total']['n']} harmless calls.",
        "",
        "| Time per call, ms | p50 | p95 | p99 |",
        "|---|---|---|---|",
        f"| Straight to PostgreSQL | {direct['p50']} | {direct['p95']} | {direct['p99']} |",
        f"| Extra time added by the gatekeeper | {gatekeeper['overhead']['p50']} | {gatekeeper['overhead']['p95']} | "
        f"{gatekeeper['overhead']['p99']} |",
        "",
        f"Measured {env['timestamp_utc'][:10]} at commit `{env['commit']}`: PostgreSQL {env['postgres'].split()[0]}, "
        f"Python {env['python']}, {env['cpus']} CPUs, database on the same machine. Source: `benchmarks/results.json`.",
    ]
    return "\n".join(lines) + "\n"


def load_block(data: dict[str, Any]) -> str:
    env = data["environment"]
    lines = [
        "| Run | Accounts | Requests/s | p95 per request | Transactions/s | Failed transactions |",
        "|---|---|---|---|---|---|",
    ]
    for r in data["runs"]:
        lines.append(
            f"| {r['name']} | {r['accounts']:,} | {r['requests_per_s']:.0f} | {r['p95_ms']:.0f} ms | "
            f"{r['transactions_per_s']:.1f} | {r['failed']} |"
        )
    conflicts = sum(r["version_conflicts"] for r in data["runs"])
    lines += [
        "",
        f"{env['users']} concurrent users, {env['duration']} per run. The server had {env['server_cpus']} CPU and "
        f"{env['server_memory']}, with verified TLS to the database. {conflicts} writes were refused as version "
        "conflicts (two users picked the same row), which is correct and not counted as failed.",
        "",
        f"Measured {env['timestamp_utc'][:10]} at commit `{env['commit']}` on one {env['cpus']}-CPU machine that also "
        "ran the database and the load tool. **Not an Azure measurement.** Source: `load/results.json`.",
    ]
    return "\n".join(lines) + "\n"


def replace_block(text: str, name: str, body: str) -> str:
    start, end = f"<!-- {name}:start -->\n", f"<!-- {name}:end -->"
    head, rest = text.split(start)
    _, tail = rest.split(end)
    return head + start + body + end + tail


def main() -> None:
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    for name, path, render in (
        ("benchmark", "benchmarks/results.json", benchmark_block),
        ("load", "load/results.json", load_block),
    ):
        text = replace_block(text, name, render(json.loads((ROOT / path).read_text(encoding="utf-8"))))
    readme.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
