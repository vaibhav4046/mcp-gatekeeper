"""The result tables in the README are generated from the committed result files, never typed."""

from __future__ import annotations

import json
import sys

from conftest import ROOT

sys.path.insert(0, str(ROOT / "benchmarks"))

import report as reports

README = (ROOT / "README.md").read_text(encoding="utf-8")


def saved(path: str) -> dict[str, object]:
    data: dict[str, object] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    return data


def block(name: str) -> str:
    start, end = f"<!-- {name}:start -->\n", f"<!-- {name}:end -->"
    assert README.count(start) == 1 and README.count(end) == 1, name
    return README.split(start)[1].split(end)[0]


def test_the_scenario_and_latency_tables_match_the_benchmark_file() -> None:
    assert block("benchmark") == reports.benchmark_block(saved("benchmarks/results.json")), "run make report"


def test_the_load_table_matches_the_load_file() -> None:
    assert block("load") == reports.load_block(saved("load/results.json")), "run make report"


def test_replace_block_changes_only_the_named_block() -> None:
    text = "a\n<!-- x:start -->\nold\n<!-- x:end -->\nb\n"
    assert reports.replace_block(text, "x", "new\n") == "a\n<!-- x:start -->\nnew\n<!-- x:end -->\nb\n"
