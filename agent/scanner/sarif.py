"""SARIF 2.1.0 export for scan results."""

from __future__ import annotations

from typing import Any

_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def scan_to_sarif(scan: dict[str, Any]) -> dict[str, Any]:
    """Convert a stored scan into a SARIF log.

    ``region`` is only emitted for findings with a real line number. Dependency
    findings have none, and a made-up line would point reviewers at the wrong
    code.
    """
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for finding in scan.get("findings", []):
        rule_id = finding.get("rule_id") or finding.get("id") or "zerra/unknown"
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "shortDescription": {"text": finding.get("title") or "Security finding"},
                "fullDescription": {"text": (finding.get("description") or "")[:1000]},
                "properties": {"security-severity": str(finding.get("cvss_score") or "5.0")},
            })

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": _LEVELS.get(str(finding.get("severity", "medium")).lower(), "warning"),
            "message": {"text": (finding.get("description") or finding.get("title") or "")[:500]},
            "locations": [],
        }
        if finding.get("file_path"):
            location: dict[str, Any] = {"artifactLocation": {"uri": finding["file_path"]}}
            start = finding.get("line_start")
            if start:
                location["region"] = {
                    "startLine": start,
                    "endLine": finding.get("line_end") or start,
                }
            result["locations"].append({"physicalLocation": location})
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Zerra",
                "version": "0.3.0",
                "informationUri": "https://github.com/sjsreehari/zerra",
                "rules": rules,
            }},
            "results": results,
        }],
    }
