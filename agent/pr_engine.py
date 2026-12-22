"""Turn findings into reviewed changes.

For each finding with a complete fix: apply it in a throwaway git worktree,
rescan the file, run the project's tests, then push a branch and open a pull
request. Other findings can become GitHub issues. The developer's own working
tree and the default branch are never changed.
"""

from __future__ import annotations

import logging
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from agent.integrations.fix_generator import generate_fix
from agent.integrations.git_auth import run_git
from agent.integrations.github_client import GitHubClient
from agent.integrations.patching import PatchError, apply_fix_to_text
from agent.sandbox import TestOutcome, TestStatus, run_tests
from agent.scanner.models import Finding, FindingStatus, FixSuggestion, ScanResult, VulnerabilityType
from agent.scanner.repo_scanner import remove_tree
from agent.scanner.sast import load_all_rules, scan_file_with_rules

logger = logging.getLogger(__name__)
MAX_ISSUES = 25


@dataclass
class PRResult:
    finding_id: str
    finding_title: str
    branch: str
    pr_url: str
    pr_number: int
    file_path: str
    success: bool = True
    error: str = ""


@dataclass
class IssueResult:
    finding_id: str
    finding_title: str
    issue_url: str
    issue_number: int
    success: bool = True
    error: str = ""


@dataclass
class EngineReport:
    scan_id: str
    repo_path: str
    repo_url: str
    total_findings: int
    prs_opened: list[PRResult] = field(default_factory=list)
    issues_opened: list[IssueResult] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str = ""

    def summary(self) -> str:
        return (
            f"Scan {self.scan_id}: {self.total_findings} findings | "
            f"{len(self.prs_opened)} PRs opened | "
            f"{len(self.issues_opened)} issues opened | "
            f"{len(self.skipped)} skipped"
        )


def _parse_owner_repo(repo_url: str) -> tuple[str, str]:
    """Extract owner and repository name from a GitHub URL or ``owner/repo``."""
    match = re.fullmatch(
        r"(?:https?://github\.com/|git@github\.com:)?([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,104})/?", repo_url.strip(),
    )
    name = match.group(2).removesuffix(".git") if match else ""
    if not match or not name:
        raise ValueError(f"Not a GitHub repository: {repo_url}")
    return match.group(1), name


def _apply_patch_locally(repo_path: Path, fix: FixSuggestion) -> tuple[bool, str]:
    """Apply a fix to a file inside the repo. Returns (success, error_message)."""
    root = repo_path.resolve()
    target = (root / fix.file_path).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return False, f"File not found: {fix.file_path}"
    try:
        # newline="" keeps the file's own line endings.
        with target.open(encoding="utf-8", newline="") as handle:
            patched = apply_fix_to_text(handle.read(), fix)
        with target.open("w", encoding="utf-8", newline="") as handle:
            handle.write(patched)
    except (OSError, UnicodeDecodeError, PatchError) as exc:
        return False, str(exc)
    return True, ""


def _rule_hits(root: Path, relative: str) -> dict[str, int]:
    """Count rule matches in one file."""
    hits: dict[str, int] = {}
    for finding in scan_file_with_rules(root / relative, root, load_all_rules()):
        hits[finding.rule_id or ""] = hits.get(finding.rule_id or "", 0) + 1
    return hits


def _rescan_problem(before: dict[str, int], after: dict[str, int], finding: Finding) -> str | None:
    """Say why a patched file is not better than the original, or None."""
    if finding.vulnerability_type == VulnerabilityType.SCA:
        return None
    rule = finding.rule_id or ""
    if after.get(rule, 0) >= max(before.get(rule, 0), 1):
        return "the finding is still there after the fix"
    added = [name for name, count in after.items() if count > before.get(name, 0)]
    return f"the fix introduces {', '.join(added)}" if added else None


def _fence(code: str) -> str:
    return f"~~~~\n{code}\n~~~~"


def _cwe_link(finding: Finding) -> str:
    if not finding.cwe_id:
        return "-"
    number = finding.cwe_id.removeprefix("CWE-")
    return f"[{finding.cwe_id}](https://cwe.mitre.org/data/definitions/{number}.html)"


def _summary_table(finding: Finding) -> str:
    where = f"{finding.file_path}:{finding.line_start}" if finding.line_start else finding.file_path
    return (
        "| Severity | Type | Weakness | Location |\n|---|---|---|---|\n"
        f"| {finding.severity.value} | {finding.vulnerability_type.value} | {_cwe_link(finding)} | `{where}` |"
    )


def _build_pr_body(finding: Finding, fix: FixSuggestion, tests: TestOutcome) -> str:
    result = {
        TestStatus.PASSED: "The project's tests pass with this change.",
        TestStatus.NOT_RUN: f"**Tests were not run:** {tests.detail}.",
        TestStatus.FAILED: "**The project's tests fail**, and they also fail without this change.",
    }[tests.status]
    rescan = (
        "The new version comes from the advisory. Update your lockfile if you have one."
        if finding.vulnerability_type == VulnerabilityType.SCA
        else "A rescan of the changed file no longer reports this finding and reports nothing new."
    )
    return "\n\n".join([
        f"## {finding.title}", _summary_table(finding), finding.description,
        "### Before", _fence(fix.original_code), "### After", _fence(fix.fixed_code), fix.explanation,
        "### Checks", f"- {rescan}\n- {result}",
        "---\nOpened by [Zerra](https://github.com/sjsreehari/zerra). Review the change before you merge it.",
    ])


def _issue_marker(finding: Finding) -> str:
    return f"<!-- zerra:{finding.fingerprint} -->"


def _build_issue_body(finding: Finding) -> str:
    fix = finding.fix_suggestion
    advice = fix.explanation if fix else finding.metadata.get("fix_hint") or "Review this code by hand."
    parts = [_issue_marker(finding), _summary_table(finding), finding.description]
    if finding.code_snippet:
        parts += ["### Code", _fence(finding.code_snippet)]
    parts += ["### How to fix it", str(advice)]
    if finding.references:
        parts += ["### References", "\n".join(f"- {url}" for url in finding.references)]
    parts.append("---\nReported by [Zerra](https://github.com/sjsreehari/zerra).")
    return "\n\n".join(parts)


class PREngine:
    """Opens pull requests and issues for the findings of one scan."""

    def __init__(
        self,
        github_token: str,
        repo_url: str,
        repo_path: str | Path,
        *,
        base_branch: str | None = None,
        max_prs: int = 10,
        run_tests: bool = True,
        open_issues_for_unfixable: bool = True,
    ) -> None:
        self._owner, self._repo = _parse_owner_repo(repo_url)
        self._remote = f"https://github.com/{self._owner}/{self._repo}.git"
        self._token = github_token
        self._repo_url = repo_url
        self._repo_path = Path(repo_path)
        self._max_prs = max_prs
        self._run_tests = run_tests
        self._open_issues = open_issues_for_unfixable
        self._gh = GitHubClient(github_token)
        self._base_branch = base_branch

    def process(self, scan_result: ScanResult) -> EngineReport:
        """Work through the open findings, most severe first."""
        report = EngineReport(
            scan_id=scan_result.id, repo_path=str(self._repo_path), repo_url=self._repo_url,
            total_findings=len(scan_result.findings),
        )
        if self._base_branch is None:
            self._base_branch = self._gh.get_default_branch(self._owner, self._repo)
        findings = [finding for finding in scan_result.findings if finding.status == FindingStatus.OPEN]
        for finding in sorted(findings, key=lambda item: item.severity.rank):
            fix = generate_fix(finding)
            reason = "No automatic fix"
            if fix and fix.auto_applicable:
                if len(report.prs_opened) >= self._max_prs:
                    report.skipped.append({"id": finding.id, "reason": f"Limit of {self._max_prs} pull requests reached"})
                    continue
                pull, reason = self._open_pull_request(finding, fix)
                if pull:
                    report.prs_opened.append(pull)
                    continue
                logger.info("No pull request for %s: %s", finding.title, reason)
                if reason.startswith("Already"):
                    report.skipped.append({"id": finding.id, "reason": reason})
                    continue
            if self._open_issues and len(report.issues_opened) < MAX_ISSUES:
                issue, issue_reason = self._open_issue(finding)
                if issue:
                    report.issues_opened.append(issue)
                    continue
                reason = issue_reason
            report.skipped.append({"id": finding.id, "reason": reason})
        report.finished_at = datetime.now(timezone.utc).isoformat()
        logger.info(report.summary())
        return report

    def _start_point(self) -> str:
        """The commit a fix branch starts from: the base branch, not local work."""
        for candidate in (f"refs/remotes/origin/{self._base_branch}", f"refs/heads/{self._base_branch}"):
            if run_git(["rev-parse", "--verify", "--quiet", candidate], self._repo_path).returncode == 0:
                return candidate
        return "HEAD"

    def _open_pull_request(self, finding: Finding, fix: FixSuggestion) -> tuple[Optional[PRResult], str]:
        """Returns ``(pull request, "")`` or ``(None, reason)``."""
        branch = f"zerra/fix-{finding.fingerprint}"
        worktree = Path(tempfile.mkdtemp(prefix="zerra-fix-"))
        try:
            if self._gh.branch_exists(self._owner, self._repo, branch):
                return None, f"Already proposed on branch {branch}"
            added = run_git(
                ["worktree", "add", "--quiet", "--detach", str(worktree), self._start_point()], self._repo_path,
            )
            if added.returncode != 0:
                return None, f"Could not create a worktree: {added.stderr}"
            tests, problem = self._apply_and_check(worktree, finding, fix)
            if problem:
                return None, problem

            for arguments in (
                ["add", "--", fix.file_path],
                ["-c", "user.name=Zerra", "-c", "user.email=zerra@localhost", "commit", "--quiet", "-m",
                 f"fix(security): {finding.title}\n\n{fix.explanation}"],
            ):
                done = run_git(arguments, worktree)
                if done.returncode != 0:
                    return None, f"Could not commit the fix: {done.stderr}"
            # Without --force, so an existing branch is never overwritten.
            pushed = run_git(["push", "--quiet", self._remote, f"HEAD:refs/heads/{branch}"], worktree, token=self._token)
            if pushed.returncode != 0:
                return None, f"Could not push the fix: {pushed.stderr}"
            pull = self._gh.create_pull_request(
                self._owner, self._repo, title=f"fix(security): {finding.title}",
                body=_build_pr_body(finding, fix, tests), head_branch=branch, base_branch=self._base_branch or "main",
            )
            return PRResult(
                finding_id=finding.id, finding_title=finding.title, branch=branch, pr_url=pull.get("html_url", ""),
                pr_number=pull.get("number", 0), file_path=fix.file_path,
            ), ""
        except Exception as error:
            logger.exception("Could not open a pull request for finding %s", finding.id)
            return None, f"Could not open a pull request: {type(error).__name__}"
        finally:
            run_git(["worktree", "remove", "--force", str(worktree)], self._repo_path)
            remove_tree(worktree) if worktree.exists() else None
            run_git(["worktree", "prune"], self._repo_path)

    def _apply_and_check(
        self, worktree: Path, finding: Finding, fix: FixSuggestion,
    ) -> tuple[TestOutcome, str | None]:
        """Patch, rescan and test. Returns the test outcome and any reason to stop."""
        skipped = TestOutcome(TestStatus.NOT_RUN, "Testing is turned off")
        before = _rule_hits(worktree, fix.file_path)
        applied, error = _apply_patch_locally(worktree, fix)
        if not applied:
            return skipped, error
        problem = _rescan_problem(before, _rule_hits(worktree, fix.file_path), finding)
        if problem:
            return skipped, f"Fix rejected: {problem}"
        if not self._run_tests:
            return skipped, None
        tests = run_tests(worktree)
        if tests.status == TestStatus.FAILED:
            # Only blame the fix when the tests pass without it.
            run_git(["checkout", "--quiet", "--", fix.file_path], worktree)
            original = run_tests(worktree)
            if original.status == TestStatus.PASSED:
                return tests, "Fix rejected: the project's tests fail with it"
            _apply_patch_locally(worktree, fix)
        return tests, None

    def _open_issue(self, finding: Finding) -> tuple[Optional[IssueResult], str]:
        """Returns ``(issue, "")`` or ``(None, reason)``. Never files the same finding twice."""
        try:
            existing = self._gh.find_open_issue(self._owner, self._repo, _issue_marker(finding))
            if existing:
                return None, f"Already reported in issue {existing.get('number')}"
            issue = self._gh.create_issue(
                self._owner, self._repo, title=f"[Security] {finding.title}", body=_build_issue_body(finding),
                labels=["security"],
            )
        except RuntimeError:
            logger.exception("Could not open an issue for finding %s", finding.id)
            return None, "Could not open an issue"
        return IssueResult(
            finding_id=finding.id, finding_title=finding.title, issue_url=issue.get("html_url", ""),
            issue_number=issue.get("number", 0),
        ), ""
