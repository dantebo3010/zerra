"""Secrets detection engine for Zerra scanner.

Uses regex patterns for known credential formats and Shannon entropy
analysis for high-entropy strings that may be secrets.
"""

from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent.scanner.files import collect_files
from agent.scanner.models import Finding, Severity, VulnerabilityType


@dataclass
class SecretPattern:
    """A regex-based pattern for detecting a specific type of secret."""
    name: str
    pattern: re.Pattern[str]
    severity: Severity = Severity.HIGH
    description: str = ""
    cwe_id: str = "CWE-798"  # Use of Hard-coded Credentials


# Built-in patterns for common secret types
_PATTERNS: list[SecretPattern] = [
    # AWS
    SecretPattern(
        name="AWS Access Key ID",
        pattern=re.compile(r"(?<![A-Za-z0-9/+])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9/+=])"),
        severity=Severity.CRITICAL,
        description="AWS access key ID detected — can provide access to AWS resources",
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        pattern=re.compile(r"""(?:aws_secret_access_key|secret_key|aws_secret)\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?""", re.IGNORECASE),
        severity=Severity.CRITICAL,
        description="AWS secret access key — provides full programmatic access to AWS",
    ),
    # GitHub
    SecretPattern(
        name="GitHub Token",
        pattern=re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}"),
        severity=Severity.CRITICAL,
        description="GitHub personal access token or OAuth token",
    ),
    SecretPattern(
        name="GitHub Fine-Grained Token",
        pattern=re.compile(r"github_pat_[A-Za-z0-9_]{22,255}"),
        severity=Severity.CRITICAL,
        description="GitHub fine-grained personal access token",
    ),
    # Google
    SecretPattern(
        name="Google API Key",
        pattern=re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        severity=Severity.HIGH,
        description="Google API key — may provide access to Google Cloud services",
    ),
    # Stripe
    SecretPattern(
        name="Stripe Secret Key",
        pattern=re.compile(r"(?:sk_live_|sk_test_)[0-9a-zA-Z]{24,99}"),
        severity=Severity.CRITICAL,
        description="Stripe secret API key — provides full access to payment operations",
    ),
    SecretPattern(
        name="Stripe Publishable Key",
        pattern=re.compile(r"(?:pk_live_|pk_test_)[0-9a-zA-Z]{24,99}"),
        severity=Severity.LOW,
        description="Stripe publishable key — typically safe but confirms Stripe usage",
    ),
    # Slack
    SecretPattern(
        name="Slack Webhook URL",
        pattern=re.compile(r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24,}"),
        severity=Severity.MEDIUM,
        description="Slack incoming webhook URL",
    ),
    SecretPattern(
        name="Slack Bot Token",
        pattern=re.compile(r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}"),
        severity=Severity.HIGH,
        description="Slack bot user OAuth token",
    ),
    # Database connection strings
    SecretPattern(
        name="Database Connection String",
        pattern=re.compile(r"(?:mongodb\+srv|postgres(?:ql)?|mysql|mssql)://[^\s'\"<>]+:[^\s'\"<>]+@[^\s'\"<>]+", re.IGNORECASE),
        severity=Severity.CRITICAL,
        description="Database connection string with embedded credentials",
    ),
    # Private keys
    SecretPattern(
        name="Private Key",
        pattern=re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="Private key file content embedded in source code",
    ),
    # JWT
    SecretPattern(
        name="JWT Secret",
        pattern=re.compile(r"""(?:jwt[_-]?secret|jwt[_-]?key|token[_-]?secret)\s*[=:]\s*['"]([^'"]{8,})['"]""", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Hardcoded JWT secret — allows forging authentication tokens",
    ),
    # Generic API keys
    SecretPattern(
        name="Generic API Key",
        pattern=re.compile(r"""(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?key)\s*[=:]\s*['"]([A-Za-z0-9_\-]{16,64})['"]""", re.IGNORECASE),
        severity=Severity.MEDIUM,
        description="Potential hardcoded API key",
    ),
    # Discord
    SecretPattern(
        name="Discord Bot Token",
        pattern=re.compile(r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}"),
        severity=Severity.HIGH,
        description="Discord bot authentication token",
    ),
    SecretPattern(
        name="Discord Webhook URL",
        pattern=re.compile(r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+"),
        severity=Severity.MEDIUM,
        description="Discord webhook URL",
    ),
    # SendGrid
    SecretPattern(
        name="SendGrid API Key",
        pattern=re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
        severity=Severity.HIGH,
        description="SendGrid API key for email services",
    ),
    # Twilio
    SecretPattern(
        name="Twilio Auth Token",
        pattern=re.compile(r"""(?:twilio[_-]?auth[_-]?token)\s*[=:]\s*['"]([a-f0-9]{32})['"]""", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Twilio authentication token",
    ),
    # OpenAI
    SecretPattern(
        name="OpenAI API Key",
        pattern=re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}"),
        severity=Severity.HIGH,
        description="OpenAI API key",
    ),
    # Passwords in config
    SecretPattern(
        name="Hardcoded Password",
        pattern=re.compile(r"""(?:password|passwd|pwd)["']?\s*[=:]\s*['"](?![{$%<])([^'"]{4,})['"]""", re.IGNORECASE),
        severity=Severity.HIGH,
        description="Hardcoded password in configuration or source code",
        cwe_id="CWE-259",
    ),
]

# Files to always skip during secret scanning
_SKIP_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".avi", ".zip", ".tar", ".gz",
    ".bz2", ".7z", ".pdf", ".lock", ".min.js", ".min.css",
    ".map", ".pyc", ".pyo", ".class", ".o", ".so", ".dll", ".exe",
})

_SKIP_FILENAMES: frozenset[str] = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Cargo.lock", "Gemfile.lock", "go.sum",
    "composer.lock", "uv.lock",
})


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_high_entropy(token: str, threshold: float = 4.5) -> bool:
    """Check if a token has suspiciously high entropy (likely a secret)."""
    if len(token) < 16:
        return False
    return _shannon_entropy(token) >= threshold


def _looks_generated(token: str) -> bool:
    """Whether a token mixes cases and digits the way generated keys do."""
    return (
        len(token) >= 20 and _is_high_entropy(token, 3.8)
        and any(c.isdigit() for c in token) and any(c.isupper() for c in token) and any(c.islower() for c in token)
    )


_QUOTED_TOKEN = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{16,})['"]""")
_UUID = re.compile(r"[0-9a-f]{8}(?:-?[0-9a-f]{4}){3}-?[0-9a-f]{12}", re.IGNORECASE)
_SECRET_WORD = re.compile(r"key|secret|token|passw|credential|auth", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"your[-_ ]|placeholder|xxxx|<[^>]*>", re.IGNORECASE)
# Quoted values assigned to a credential-like name. Values that are clearly
# interpolated ("{pw}", "%s", "$VAR") hold no secret.
_NAMED_SECRET = re.compile(
    r"""((?:password|passwd|pwd|secret|token|api_?key|access_?key|signing_?key|credential)[\w-]*["']?\]?\s*[:=]+\s*(?:\[\]byte\()?["'])"""
    r"""(?![{$%<])([^"']{4,})""",
    re.IGNORECASE,
)
_UNQUOTED_SECRET = re.compile(
    r"""^(\s*(?:export\s+)?-?\s*[\w.-]*(?:password|passwd|secret|token|api_?key)[\w-]*\s*[:=]\s*)(?![{$%<"'\s])([^\s#]{4,})\s*$""",
    re.IGNORECASE,
)


def _is_encoded_uuid(token: str) -> bool:
    """Whether a token is a UUID, plain or base64 encoded."""
    if _UUID.fullmatch(token):
        return True
    padded = token.rstrip("=").replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except ValueError:
        return False
    if len(raw) == 16:
        # Version 4 or 7 with the RFC 9562 variant bits.
        return raw[6] >> 4 in (4, 7) and raw[8] >> 6 == 0b10
    return bool(_UUID.fullmatch(raw.decode("ascii", errors="ignore")))


def _extract_high_entropy_strings(line: str) -> list[str]:
    """Extract quoted tokens random enough to be secrets."""
    named = bool(_SECRET_WORD.search(line))
    # A credential-like name lets shorter random values count too.
    assigned = {match.group(2) for match in _NAMED_SECRET.finditer(line)}
    return [
        token for token in _QUOTED_TOKEN.findall(line)
        if (_is_high_entropy(token) or (token in assigned and _looks_generated(token)))
        and not token.startswith(("sha256-", "sha384-", "sha512-"))
        and (named or not _is_encoded_uuid(token))
    ]


def _is_settings_file(path: Path) -> bool:
    """Whether a file holds ``NAME=value`` lines without quotes, like .env."""
    return path.name.startswith(".env") or path.suffix.lower() in (".env", ".ini", ".cfg", ".conf", ".properties")


def _unquoted_secrets(line: str) -> list[str]:
    """The generated-looking value of a credential in a settings file."""
    match = _UNQUOTED_SECRET.match(line)
    value = match.group(2) if match else ""
    if not _looks_generated(value) or value.startswith("/") or "://" in value or _PLACEHOLDER.search(value):
        return []
    return [value]


def _mask(value: str) -> str:
    return f"{value[:4]}…[redacted]" if len(value) > 8 else "[redacted]"


def redact(text: str) -> str:
    """Mask every credential in a line, so results are safe to store and share."""
    for item in _PATTERNS:
        def hide(match: re.Match[str]) -> str:
            value = match.group(1) if match.re.groups else match.group(0)
            return match.group(0).replace(value, _mask(value))
        text = item.pattern.sub(hide, text)
    text = _NAMED_SECRET.sub(lambda m: m.group(1) + ("" if "[redacted]" in m.group(2) else "[redacted]")
                             + (m.group(2) if "[redacted]" in m.group(2) else ""), text)
    text = _UNQUOTED_SECRET.sub(lambda m: m.group(1) + "[redacted]", text)
    for token in _extract_high_entropy_strings(text):
        text = text.replace(token, _mask(token))
    return text


def scan_file_for_secrets(
    file_path: Path,
    repo_root: Path,
    *,
    max_line_length: int = 1000,
    max_file_size_kb: int = 1000,
    use_entropy: bool = True,
) -> list[Finding]:
    """Scan one file for credentials. Snippets in the results are redacted."""
    if file_path.suffix.lower() in _SKIP_EXTENSIONS or file_path.name in _SKIP_FILENAMES:
        return []
    if file_path.name.endswith((".min.js", ".min.css")):
        return []
    try:
        if file_path.stat().st_size > max_file_size_kb * 1024:
            return []
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    relative = file_path.relative_to(repo_root).as_posix()
    settings_file = _is_settings_file(file_path)
    findings: list[Finding] = []

    def report(number: int, line: str, **details: Any) -> None:
        findings.append(Finding(
            vulnerability_type=VulnerabilityType.SECRET,
            file_path=relative,
            line_start=number,
            line_end=number,
            code_snippet=redact(line.strip())[:200],
            references=["https://cwe.mitre.org/data/definitions/798.html"],
            metadata={"fix_hint": "Revoke this credential, then load it from the environment or a secrets manager."},
            **details,
        ))

    for number, line in enumerate(content.splitlines(), start=1):
        if len(line) > max_line_length:
            continue
        match = next(((item, found) for item in _PATTERNS if (found := item.pattern.search(line))), None)
        if match:
            item, found = match
            if not _PLACEHOLDER.search(found.group(0)):
                report(
                    number, line, title=f"{item.name} Detected", description=item.description,
                    severity=item.severity, cwe_id=item.cwe_id, confidence=0.9,
                    rule_id=f"zerra/secrets/{item.name.lower().replace(' ', '-')}",
                )
            continue
        tokens = _extract_high_entropy_strings(line) if use_entropy else []
        if use_entropy and not tokens and settings_file:
            tokens = _unquoted_secrets(line)
        if tokens:
            report(
                number, line, title="High-Entropy Secret Candidate", severity=Severity.MEDIUM,
                description="A random-looking string may be a hardcoded secret or API key "
                            f"(entropy: {_shannon_entropy(tokens[0]):.2f}).",
                cwe_id="CWE-798", confidence=0.6, rule_id="zerra/secrets/high-entropy",
            )
    return findings


def scan_directory_for_secrets(
    repo_path: str | Path,
    excluded_dirs: list[str] | None = None,
) -> list[Finding]:
    """Scan a folder for credentials."""
    project = collect_files(repo_path, excluded_dirs)
    return [finding for path, _ in project for finding in scan_file_for_secrets(path, project.root)]
