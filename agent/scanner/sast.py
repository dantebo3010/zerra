"""Pattern rule engine.

Rules live in ``agent/scanner/rules/*.yaml`` and are matched line by line. A rule
with a ``source`` also follows values: it reports ``pattern`` only where its
``{value}`` is the source itself or a variable set from it in the same function.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

import yaml

from agent.scanner.files import collect_files
from agent.scanner.models import Finding, Severity, VulnerabilityType
from agent.scanner.secrets import redact

MAX_LINE_LENGTH = 2000

_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".rb": "ruby", ".java": "java",
    ".php": "php", ".rs": "rust", ".cs": "csharp", ".html": "html", ".sql": "sql",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".xml": "xml",
    ".tf": "terraform", ".hcl": "terraform", ".sh": "shell", ".dockerfile": "docker",
}
_HASH_COMMENTS = {"python", "yaml", "shell", "ruby", "docker", "terraform"}
_SLASH_COMMENTS = {
    "javascript", "typescript", "go", "java", "php", "rust", "csharp", "terraform",
}


@dataclass(frozen=True)
class SASTRule:
    """A single pattern-based security rule."""

    id: str
    title: str
    description: str
    severity: Severity
    pattern: re.Pattern[str]
    languages: list[str]
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    fix_hint: Optional[str] = None
    confidence: float = 0.8
    file_patterns: list[str] = field(default_factory=list)
    # Suppresses the rule for a whole file when it matches anywhere in it.
    negative_pattern: Optional[re.Pattern[str]] = None
    vulnerability_type: VulnerabilityType = VulnerabilityType.SAST
    # Report at most one match per file, for rules about something missing.
    once: bool = False
    # For flow rules: where untrusted values come from, and the sink template.
    source: Optional[str] = None
    template: str = ""


def load_rules_from_yaml(yaml_path: Path) -> list[SASTRule]:
    """Parse a rule file. An invalid rule raises, so a typo cannot silently
    disable a check."""
    flags = re.IGNORECASE | re.MULTILINE
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    rules = []
    for raw in (data or {}).get("rules", []):
        try:
            negative = raw.get("negative_pattern")
            source, template = raw.get("source"), raw["pattern"]
            if source and "{value}" not in template:
                raise ValueError("a rule with a source needs {value} in its pattern")
            rules.append(SASTRule(
                id=raw["id"],
                title=raw["title"],
                description=raw.get("description", ""),
                severity=Severity(raw.get("severity", "medium").lower()),
                pattern=re.compile(template.replace("{value}", f"(?:{source})") if source else template, flags),
                languages=raw.get("languages", []),
                cwe_id=raw.get("cwe_id"),
                owasp_category=raw.get("owasp_category"),
                fix_hint=raw.get("fix_hint"),
                confidence=float(raw.get("confidence", 0.8)),
                file_patterns=raw.get("file_patterns", []),
                negative_pattern=re.compile(negative, flags) if negative else None,
                vulnerability_type=VulnerabilityType(raw.get("type", "sast")),
                once=bool(raw.get("once", False)),
                source=source,
                template=template,
            ))
        except (KeyError, ValueError, re.error) as error:
            raise ValueError(f"Invalid rule {raw.get('id', '?')} in {yaml_path.name}: {error}") from error
    return rules


@lru_cache(maxsize=8)
def load_all_rules(rules_dir: Path | None = None) -> list[SASTRule]:
    """Load every rule file, sorted by name."""
    folder = rules_dir or Path(__file__).parent / "rules"
    return [rule for path in sorted(folder.glob("*.y*ml")) for rule in load_rules_from_yaml(path)]


def language_of(path: Path) -> str | None:
    """Return the rule language for a file, or None when no rules apply."""
    if path.name.lower() == "dockerfile" or path.name.lower().startswith("dockerfile."):
        return "docker"
    return _LANGUAGES.get(path.suffix.lower())


def _is_comment(line: str, language: str) -> bool:
    if language in _HASH_COMMENTS and line.startswith("#"):
        return True
    return language in _SLASH_COMMENTS and line.startswith(("//", "/*", "* "))


_FUNCTION_EDGE = re.compile(r"(?:func|def|async def|class|function|async function|export)\b|\}")
_ASSIGNMENT = re.compile(r"\s*(?:(?:const|let|var)\s+)?(\w+)(?:\s*,\s*\w+)*\s*(?::=|=(?!=))(.*)")


def _flow_matches(rule: SASTRule, lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Lines where a value from the rule's source reaches its sink.

    This follows plain assignments inside one function. It does not see calls
    into other functions, so it misses some flows rather than guessing.
    """
    source = re.compile(rule.source or "", re.IGNORECASE)
    tainted: set[str] = set()
    matches = []
    for number, line in lines:
        if _FUNCTION_EDGE.match(line):
            tainted = set()
        names = "|".join(sorted(map(re.escape, tainted)))
        value = f"(?:{rule.source}" + (rf"|\b(?:{names})\b" if names else "") + ")"
        reached = re.search(rule.template.replace("{value}", value), line, re.IGNORECASE)
        if reached:
            matches.append((number, line))
        assignment = _ASSIGNMENT.match(line)
        if assignment:
            target, expression = assignment.groups()
            used = names and re.search(rf"\b(?:{names})\b", expression)
            if not reached and (source.search(expression) or used):
                tainted.add(target)
            else:
                tainted.discard(target)
    return matches


def scan_file_with_rules(
    file_path: Path,
    repo_root: Path,
    rules: list[SASTRule],
    *,
    max_file_size_kb: int = 500,
) -> list[Finding]:
    """Scan one file against every applicable rule."""
    language = language_of(file_path)
    if language is None:
        return []
    try:
        if file_path.stat().st_size > max_file_size_kb * 1024:
            return []
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    relative = file_path.relative_to(repo_root).as_posix()
    lines = [
        (number, line) for number, line in enumerate(content.splitlines(), start=1)
        if len(line) <= MAX_LINE_LENGTH and not _is_comment(line.strip(), language)
    ]
    findings: list[Finding] = []
    for rule in rules:
        if rule.languages and language not in rule.languages:
            continue
        if rule.file_patterns and not any(file_path.match(pattern) for pattern in rule.file_patterns):
            continue
        if rule.negative_pattern and rule.negative_pattern.search(content):
            continue
        matches = (
            _flow_matches(rule, lines) if rule.source
            else [(number, line) for number, line in lines if rule.pattern.search(line)]
        )
        for number, line in matches:
            findings.append(Finding(
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                vulnerability_type=rule.vulnerability_type,
                cwe_id=rule.cwe_id,
                owasp_category=rule.owasp_category,
                file_path=relative,
                line_start=number,
                line_end=number,
                code_snippet=redact(line.strip())[:300],
                rule_id=rule.id,
                confidence=rule.confidence,
                metadata={"fix_hint": rule.fix_hint} if rule.fix_hint else {},
            ))
            if rule.once:
                break
    return findings


def scan_directory_with_rules(
    repo_path: str | Path,
    rules: list[SASTRule] | None = None,
    excluded_dirs: list[str] | None = None,
    max_file_size_kb: int = 500,
) -> list[Finding]:
    """Scan a folder with the pattern rules."""
    project = collect_files(repo_path, excluded_dirs)
    active = load_all_rules() if rules is None else rules
    return [
        finding for path, _ in project
        for finding in scan_file_with_rules(path, project.root, active, max_file_size_kb=max_file_size_kb)
    ]
