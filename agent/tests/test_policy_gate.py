"""zerra.yml: what it blocks, what it accepts, and mistakes in it."""

from datetime import datetime, timezone

import pytest

from agent.policy_engine import PolicyEngine
from agent.scanner.models import Finding, ScanMode, ScanResult, ScanStatus, Severity, VulnerabilityType


def evaluate(tmp_path, text, **finding):
    (tmp_path / "zerra.yml").write_text(text, encoding="utf-8")
    details = {"cwe_id": "CWE-798", "file_path": "src/app.py", "rule_id": "zerra/python/example", **finding}
    result = ScanResult(
        repo_url="x", mode=ScanMode.STANDARD, status=ScanStatus.COMPLETED, started_at=datetime.now(timezone.utc),
        findings=[Finding(
            title="t", description="", severity=Severity.LOW, vulnerability_type=VulnerabilityType.SAST, **details,
        )],
    )
    return [violation.rule for violation in PolicyEngine(tmp_path / "zerra.yml").evaluate(result).errors]


def test_blocking_a_weakness_does_not_block_longer_numbers(tmp_path):
    rule = "block_rules: [{cwe: CWE-79}]"
    assert evaluate(tmp_path, rule) == []
    assert evaluate(tmp_path, rule, cwe_id="CWE-79") == ["block:CWE-79"]


@pytest.mark.parametrize(("suppression", "accepted"), [
    ("{file_path: src/app.py}", True),
    ("{file_path: src/}", True),
    ("{file_path: src}", True),
    ("{file_path: src/ap}", False),
    ("{rule_id: example, expires: 2999-01-01}", True),
    ("{rule_id: example, expires: 2020-01-01}", False),
])
def test_suppressions(tmp_path, suppression, accepted):
    text = f"block_rules: [{{cwe: CWE-798}}]\nsuppressions: [{suppression}]"
    assert evaluate(tmp_path, text) == ([] if accepted else ["block:CWE-798"])


def test_empty_sections_are_allowed(tmp_path):
    assert evaluate(tmp_path, "policy:\nblock_rules:\nsuppressions:\n") == []
    assert evaluate(tmp_path, "") == []


@pytest.mark.parametrize("text", [
    "policy: [", "- a", "policy: strict", "block_rules: CWE-79", "policy: {min_grade: E}",
    "policy: {max_high: none}", "suppressions: [{rule_id: example, expires: 31-12-2026}]",
])
def test_a_mistake_in_the_file_fails_the_gate(tmp_path, text):
    assert evaluate(tmp_path, text) == ["policy_file"]
