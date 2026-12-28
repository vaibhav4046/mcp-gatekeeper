"""Checks on the deployment files that need no Azure subscription."""

from __future__ import annotations

import re

import pytest
from conftest import ROOT


def test_azure_actions_are_pinned_to_a_commit() -> None:
    used = [
        ref
        for workflow in (ROOT / ".github" / "workflows").glob("*.yml")
        for ref in re.findall(r"uses:\s*(azure/\S+)", workflow.read_text(encoding="utf-8"), re.IGNORECASE)
    ]
    assert used
    assert [ref for ref in used if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref)] == []


@pytest.mark.parametrize("name", ["github-oidc.sh", "README.md"])
def test_the_azure_environment_is_restricted_to_main(name: str) -> None:
    text = (ROOT / "deploy" / "azure" / name).read_text(encoding="utf-8")
    assert "environments/azure/deployment-branch-policies -f name=main" in text
