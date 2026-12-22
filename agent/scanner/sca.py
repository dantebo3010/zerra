"""Check dependencies against the OSV.dev vulnerability database.

Only package names and versions leave the machine.
"""

from __future__ import annotations

import json
import math
import re
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from agent.scanner.files import ProjectFiles, collect_files
from agent.scanner.manifests import Dependency, collect_dependencies
from agent.scanner.models import Finding, Severity, VulnerabilityType

_OSV = "https://api.osv.dev/v1"
_BATCH_SIZE = 500
_MAX_RESPONSE = 32 * 1024 * 1024
_LABELS = {
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
}
_advisories: dict[str, dict[str, Any]] = {}
_advisories_lock = threading.Lock()


class OSVUnavailable(RuntimeError):
    """OSV.dev could not be reached."""


def _request(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{_OSV}{path}",
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json", "User-Agent": "zerra-scanner"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read(_MAX_RESPONSE))
    except (OSError, ValueError) as error:
        raise OSVUnavailable(str(error)) from error


def _advisory(advisory_id: str) -> dict[str, Any]:
    with _advisories_lock:
        cached = _advisories.get(advisory_id)
    if cached is None:
        cached = _request(f"/vulns/{advisory_id}")
        with _advisories_lock:
            if len(_advisories) > 5000:
                _advisories.clear()
            _advisories[advisory_id] = cached
    return cached


def query_osv(dependencies: list[Dependency]) -> dict[Dependency, list[dict[str, Any]]]:
    """Look up every dependency and return its advisories."""
    matches: dict[Dependency, list[str]] = {}
    for start in range(0, len(dependencies), _BATCH_SIZE):
        chunk = dependencies[start:start + _BATCH_SIZE]
        answer = _request("/querybatch", {"queries": [
            {"version": d.version, "package": {"name": d.name, "ecosystem": d.ecosystem}} for d in chunk
        ]})
        for dependency, result in zip(chunk, answer.get("results", []), strict=False):
            ids = [vuln["id"] for vuln in (result or {}).get("vulns", [])]
            if ids:
                matches[dependency] = ids
    with ThreadPoolExecutor(max_workers=24) as pool:
        unique = sorted({advisory_id for ids in matches.values() for advisory_id in ids})
        details = dict(zip(unique, pool.map(_advisory, unique), strict=True))
    return {dependency: [details[i] for i in ids] for dependency, ids in matches.items()}


def cvss3_score(vector: str) -> float | None:
    """Compute the base score of a CVSS 3.x vector string."""
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        changed = metrics["S"] == "C"
        impact_weight = {"H": 0.56, "L": 0.22, "N": 0.0}
        remaining = math.prod(1 - impact_weight[metrics[key]] for key in "CIA")
        base = 1 - remaining
        impact = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 if changed else 6.42 * base
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}
        exploitability = (
            8.22
            * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
            * {"L": 0.77, "H": 0.44}[metrics["AC"]]
            * privileges[metrics["PR"]]
            * {"N": 0.85, "R": 0.62}[metrics["UI"]]
        )
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    total = min((impact + exploitability) * (1.08 if changed else 1), 10)
    # The specification's round-up, done in integers to avoid float error.
    scaled = round(total * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (scaled // 10_000 + 1) / 10


def _severity(advisory: dict[str, Any]) -> tuple[Severity, float | None]:
    vectors = [item.get("score", "") for item in advisory.get("severity", []) if item.get("type") == "CVSS_V3"]
    score = next((value for vector in vectors if (value := cvss3_score(vector)) is not None), None)
    label = str((advisory.get("database_specific") or {}).get("severity", "")).upper()
    if label in _LABELS:
        return _LABELS[label], score
    if score is None:
        return Severity.MEDIUM, None
    if score >= 9:
        return Severity.CRITICAL, score
    if score >= 7:
        return Severity.HIGH, score
    return (Severity.MEDIUM if score >= 4 else Severity.LOW), score


def version_key(version: str) -> tuple[tuple[int, ...], bool]:
    """Order versions numerically, with pre-releases before their release."""
    main, _, suffix = version.lstrip("v").partition("-")
    numbers = [int(part) for part in re.findall(r"\d+", main)[:6]]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    is_final = not suffix and not re.search(r"\d(?:a|b|rc|dev|alpha|beta)", main, re.IGNORECASE)
    return tuple(numbers), is_final


def _fixed_version(advisory: dict[str, Any], dependency: Dependency) -> str | None:
    """The first release after the installed one that fixes the advisory."""
    current = version_key(dependency.version)
    candidates = [
        event["fixed"]
        for affected in advisory.get("affected", [])
        if (affected.get("package") or {}).get("name", "").lower() == dependency.name.lower()
        for item in affected.get("ranges", []) if item.get("type") != "GIT"
        for event in item.get("events", []) if "fixed" in event
    ]
    newer = [version for version in candidates if version_key(version) > current]
    return min(newer, key=version_key) if newer else None


def build_finding(dependency: Dependency, advisories: list[dict[str, Any]]) -> Finding:
    """Combine every advisory for one package, since one upgrade fixes them."""
    details = []
    seen: set[str] = set()
    for advisory in advisories:
        names = {advisory["id"], *advisory.get("aliases", [])}
        if names & seen or advisory.get("withdrawn"):
            continue
        seen |= names
        severity, score = _severity(advisory)
        details.append({
            "id": advisory["id"],
            "cve": next((name for name in sorted(names) if name.startswith("CVE-")), None),
            "summary": advisory.get("summary") or (advisory.get("details") or "")[:160],
            "severity": severity.value,
            "cvss_score": score,
            "fixed_version": _fixed_version(advisory, dependency),
            "cwe_ids": (advisory.get("database_specific") or {}).get("cwe_ids") or [],
        })
    details.sort(key=lambda item: (Severity(item["severity"]).rank, -(item["cvss_score"] or 0)))
    worst = details[0]
    fixes = [item["fixed_version"] for item in details if item["fixed_version"]]
    fixed = max(fixes, key=version_key) if fixes else None
    count = len(details)
    noun = "vulnerability" if count == 1 else "vulnerabilities"
    listing = "\n".join(f"- {item['cve'] or item['id']} ({item['severity']}): {item['summary']}" for item in details[:10])
    if count > 10:
        listing += f"\n- and {count - 10} more"
    qualifier = "" if dependency.pinned else (
        f"\n\nThe manifest allows a range, so {dependency.version} is the oldest version it permits. "
        "The installed version may be newer."
    )
    return Finding(
        title=f"{dependency.name} {dependency.version} has {count} known {noun}",
        description=f"{worst['summary']}\n\n{listing}{qualifier}",
        severity=Severity(worst["severity"]),
        vulnerability_type=VulnerabilityType.SCA,
        cwe_id=worst["cwe_ids"][0] if worst["cwe_ids"] else "CWE-1395",
        cvss_score=worst["cvss_score"],
        owasp_category="A06:2021 Vulnerable and Outdated Components",
        file_path=dependency.manifest,
        line_start=dependency.line,
        line_end=dependency.line,
        code_snippet=dependency.snippet,
        rule_id=f"zerra/sca/{dependency.ecosystem.lower()}/{dependency.name.lower()}",
        confidence=0.95 if dependency.pinned else 0.6,
        package_name=dependency.name,
        package_version=dependency.version,
        fixed_version=fixed,
        cve_id=worst["cve"],
        references=[f"https://osv.dev/vulnerability/{item['id']}" for item in details[:5]],
        metadata={
            "ecosystem": dependency.ecosystem,
            "advisories": details,
            "fix_hint": f"Upgrade {dependency.name} to {fixed} or later." if fixed
                        else f"No fixed release exists yet. Consider replacing {dependency.name}.",
        },
    )


def _imported(project: ProjectFiles, names: dict[str, set[str]]) -> set[tuple[str, str]]:
    """Which npm and Go packages the project's own source imports."""
    used: set[tuple[str, str]] = set()
    patterns = {
        "npm": (re.compile(r"""(?:from|require\(|import\(|import)\s*['"]([^'"./][^'"]*)['"]"""),
                {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}),
        "Go": (re.compile(r"""^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"\s]+/[^"\s]+)"\s*$""", re.M), {".go"}),
    }
    for path, _ in project:
        for ecosystem, (pattern, suffixes) in patterns.items():
            if path.suffix not in suffixes or not names.get(ecosystem):
                continue
            try:
                if path.stat().st_size > 500 * 1024:
                    continue
                modules = pattern.findall(path.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
            for module in modules:
                parts = module.split("/")
                for length in range(1, len(parts) + 1):
                    name = "/".join(parts[:length])
                    if name in names[ecosystem]:
                        used.add((ecosystem, name))
    return used


def scan_dependencies(project: ProjectFiles) -> tuple[list[Finding], list[Dependency], list[str]]:
    """Return ``(findings, dependencies, warnings)`` for a project."""
    dependencies, warnings = collect_dependencies(project)
    versioned = [item for item in dependencies if item.version]
    if not versioned:
        return [], dependencies, warnings
    try:
        matches = query_osv(versioned)
    except OSVUnavailable:
        warnings.append("Dependencies were not checked: OSV.dev could not be reached.")
        return [], dependencies, warnings

    names: dict[str, set[str]] = {}
    for item in matches:
        names.setdefault(item.ecosystem, set()).add(item.name)
    used = _imported(project, names)
    findings = []
    for item, advisories in matches.items():
        if all(advisory.get("withdrawn") for advisory in advisories):
            continue
        finding = build_finding(item, advisories)
        if item.ecosystem in ("npm", "Go"):
            finding.is_reachable = (item.ecosystem, item.name) in used
        findings.append(finding)
    return findings, dependencies, warnings


def scan_manifests(repo_path: str | Path, excluded_dirs: list[str] | None = None) -> list[Finding]:
    """Scan every manifest in a folder for known vulnerabilities."""
    return scan_dependencies(collect_files(repo_path, excluded_dirs))[0]
