"""Report a scan on its pull request: one comment, a status and code scanning."""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING

from agent.integrations.github_client import GitHubClient
from agent.policy_engine import get_policy_engine
from agent.scanner.models import Finding, ScanResult, ScanStatus
from agent.scanner.sarif import scan_to_sarif

if TYPE_CHECKING:
    from agent.core.scanning import PullRequestRef

logger = logging.getLogger(__name__)
MARKER = "<!-- zerra-scan-summary -->"
MAX_DETAILS = 15
_BADGES = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}


def _inline(text: str) -> str:
    """Make repository text safe inside a Markdown line: no HTML, no mentions."""
    text = re.sub(r"\s+", " ", text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@\u200b").replace("|", "\\|").replace("`", "'")


def _block(code: str) -> str:
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", code)), default=0))
    return f"{fence}\n{code}\n{fence}"


def _details(finding: Finding) -> str:
    severity = finding.severity.value
    where = _inline(f"{finding.file_path}:{finding.line_start}" if finding.line_start else finding.file_path or "")
    cwe = f" ({finding.cwe_id})" if finding.cwe_id else ""
    body = [
        f"<details>\n<summary>{_BADGES[severity]} <b>{severity.capitalize()}: {_inline(finding.title)}</b>{cwe} "
        f"in <code>{where}</code></summary>\n",
        _inline(finding.description)[:1200],
    ]
    if finding.code_snippet:
        body += ["\n**Code**\n", _block(finding.code_snippet)]
    fix = finding.fix_suggestion
    if fix:
        body += [f"\n**{'Suggested fix' if fix.auto_applicable else 'How to fix it'}**\n",
                 _inline(fix.explanation), "", _block(fix.fixed_code)]
    elif finding.metadata.get("fix_hint"):
        body += ["\n**How to fix it**\n", _inline(str(finding.metadata["fix_hint"]))]
    return "\n".join([*body, "\n</details>"])


def format_scan_comment(result: ScanResult) -> str:
    """Write the summary comment for a pull request."""
    if result.status == ScanStatus.FAILED:
        return (f"{MARKER}\n## Zerra security scan\n\nThe scan did not finish, so this pull request was "
                f"**not checked**.\n\n> {_inline(result.error_message or 'Unknown error')}")
    findings = sorted(result.open_findings, key=lambda f: (f.metadata.get("is_new") is False, f.severity.rank))
    policy = get_policy_engine().evaluate(result)
    commit = f" at commit `{result.commit_sha[:7]}`" if result.commit_sha else ""
    lines = [
        MARKER,
        f"## Zerra security scan: grade {result.security_score}",
        f"Checked {result.files_scanned} files in {result.duration_seconds or 0:.1f}s{commit}.",
        "",
        "| 🔴 Critical | 🟠 High | 🟡 Medium | 🟢 Low | Policy |",
        "|:---:|:---:|:---:|:---:|:---:|",
        f"| {result.critical_count} | {result.high_count} | {result.medium_count} | {result.low_count} "
        f"| {'✅ Passed' if policy.passed else '❌ Failed'} |",
        "",
    ]
    if not findings:
        lines.append("No open findings.")
    new = sum(1 for finding in findings if finding.metadata.get("is_new"))
    if any(finding.metadata.get("is_new") is not None for finding in findings):
        lines.append(f"**{new} new** and {len(findings) - new} already on the scanned branch.\n")
    lines += [_details(finding) for finding in findings[:MAX_DETAILS]]
    if len(findings) > MAX_DETAILS:
        lines.append(f"\nand {len(findings) - MAX_DETAILS} more. Open the Zerra dashboard to see them all.")
    dismissed = len(result.findings) - len(result.open_findings)
    if dismissed:
        lines.append(f"\n{dismissed} dismissed as false positives.")
    if result.files_ignored:
        lines.append(f"\n{result.files_ignored} files skipped by `.zerraignore`.")
    lines += [f"\n> ⚠️ {_inline(warning)}" for warning in result.warnings]
    lines.append("\n<sub>[Zerra](https://github.com/sjsreehari/zerra)</sub>")
    return "\n".join(lines)[:65_000]


def publish_pull_request_result(result: ScanResult, pull_request: PullRequestRef, token: str) -> None:
    """Create or update the summary comment, then set the commit status."""
    client = GitHubClient(token)
    owner, _, repo = pull_request.full_name.partition("/")
    client.upsert_pr_comment(owner, repo, pull_request.number, MARKER, format_scan_comment(result))

    if result.status == ScanStatus.FAILED:
        state, text = "error", "The scan did not finish"
    else:
        policy = get_policy_engine().evaluate(result)
        state = "success" if policy.passed else "failure"
        text = f"Grade {result.security_score}, {len(result.open_findings)} open findings"
    client.set_commit_status(owner, repo, pull_request.head_sha, state, text)
    if result.status == ScanStatus.FAILED:
        return
    try:
        sarif = json.dumps(scan_to_sarif(result.model_dump(mode="json")))
        client.upload_sarif(owner, repo, pull_request.head_sha, f"refs/pull/{pull_request.number}/head", sarif)
    except RuntimeError:
        # Private repositories need GitHub Code Security for this endpoint.
        logger.info("Code scanning is not available for %s", pull_request.full_name)
