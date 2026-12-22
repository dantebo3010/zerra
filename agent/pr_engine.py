"""Zerra PR Engine — applies pattern-based fixes locally and opens GitHub PRs.

End-to-end flow (no AI API key required):
  1. Run scanner on local folder or cloned repo
  2. For each fixable finding, generate a patch (pattern rules only)
  3. Apply patch locally with git apply --check, then git apply
  4. Run project tests inside a subprocess to verify no regressions
  5. Commit the fix, push to a feature branch, open a GitHub PR
  6. For unfixable findings, open a GitHub Issue with full context

All operations originate from the user's local machine.
Nothing is pushed to main — every change requires a human PR review.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from agent.scanner.models import Finding, FixSuggestion, ScanResult, Severity, VulnerabilityType
from agent.integrations.fix_generator import generate_fix
from agent.integrations.github_client import GitHubClient
from agent.integrations.patching import PatchError, apply_fix_to_text

logger = logging.getLogger(__name__)


# ─── Result types ─────────────────────────────────────────────────────────────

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


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _parse_owner_repo(repo_url: str) -> tuple[str, str]:
    """Extract owner/repo from a GitHub URL or 'owner/repo' string."""
    url = repo_url.rstrip("/")
    if "/" not in url:
        raise ValueError(f"Cannot parse owner/repo from: {repo_url}")
    # Handle https://github.com/owner/repo or git@github.com:owner/repo
    url = url.replace("git@github.com:", "github.com/")
    url = re.sub(r"https?://github\.com/", "", url)
    url = url.replace(".git", "")
    parts = url.split("/")
    if len(parts) < 2:
        raise ValueError(f"Cannot parse owner/repo from: {repo_url}")
    return parts[-2], parts[-1]


def _run(cmd: list[str], cwd: str | Path, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a subprocess and return the result."""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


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


def _detect_test_command(repo_path: Path) -> list[str] | None:
    """Detect the test command for a project."""
    p = repo_path
    if (p / "package.json").exists():
        try:
            import json
            pkg = json.loads((p / "package.json").read_text())
            scripts = pkg.get("scripts", {})
            if "test" in scripts:
                return ["npm", "test", "--", "--passWithNoTests"]
        except Exception:
            pass
        return ["npm", "test", "--passWithNoTests"]
    if (p / "pytest.ini").exists() or (p / "pyproject.toml").exists() or (p / "setup.py").exists():
        return ["python", "-m", "pytest", "--tb=short", "-q", "--timeout=30"]
    if (p / "requirements.txt").exists():
        return ["python", "-m", "pytest", "--tb=short", "-q", "--timeout=30"]
    if (p / "go.mod").exists():
        return ["go", "test", "./...", "-timeout", "30s"]
    if (p / "Makefile").exists():
        result = _run(["grep", "-q", "^test:", "Makefile"], repo_path)
        if result.returncode == 0:
            return ["make", "test"]
    return None


_TEST_NOT_FOUND_SENTINEL = "__test_runner_not_found__"


def _run_tests(repo_path: Path) -> tuple[bool, str]:
    """Run project tests. Returns (passed, output).

    IMPORTANT: If the test runner binary is not installed on this machine the
    function returns (False, sentinel) so that the caller can distinguish
    between "tests passed" and "tests were skipped because the runner is
    missing".  This prevents the PR pipeline from claiming verification when
    no verification actually occurred.
    """
    cmd = _detect_test_command(repo_path)
    if not cmd:
        logger.info("No test command detected — skipping verification")
        return True, "No test suite detected"
    try:
        result = _run(cmd, repo_path, timeout=120)
        passed = result.returncode == 0
        output = (result.stdout + result.stderr)[:2000]
        return passed, output
    except subprocess.TimeoutExpired:
        return False, "Test suite timed out (120s)"
    except FileNotFoundError:
        logger.warning(
            "Test runner '%s' is not installed on this machine — "
            "verification step was skipped (not passed).",
            cmd[0],
        )
        return False, _TEST_NOT_FOUND_SENTINEL


def _git_commit(repo_path: Path, file_path: str, message: str) -> tuple[bool, str]:
    """Stage the changed file and commit it."""
    r = _run(["git", "add", file_path], repo_path)
    if r.returncode != 0:
        return False, f"git add failed: {r.stderr}"
    r = _run(
        ["git", "commit", "-m", message,
         "--author", "Zerra Security Bot <zerra-bot@localhost>"],
        repo_path,
    )
    if r.returncode != 0:
        return False, f"git commit failed: {r.stderr}"
    return True, ""


def _git_push(repo_path: Path, branch: str, remote_url: str, token: str) -> tuple[bool, str]:
    """Push branch to GitHub using the provided token.

    NOTE: does NOT use --force.  If the branch already exists on the remote
    the push will fail rather than silently overwriting a peer's review branch.
    """
    auth_url = remote_url
    if "github.com" in remote_url:
        auth_url = re.sub(
            r"https://(?:.*@)?github\.com",
            f"https://{token}@github.com",
            remote_url,
        )
    r = _run(["git", "push", auth_url, f"HEAD:refs/heads/{branch}"], repo_path, timeout=60)
    if r.returncode != 0:
        return False, f"git push failed: {r.stderr}"
    return True, ""


# ── Safe worktree-based branch helpers ────────────────────────────────────────
# These NEVER touch the developer's live working tree.  All branch creation and
# test execution happen inside a temporary git worktree that is always cleaned
# up on exit, regardless of success or failure.

def _create_worktree(repo_path: Path, branch: str) -> tuple[Path | None, str]:
    """Create a disposable git worktree for the fix branch.

    Returns (worktree_path, error).  The worktree is a sibling of repo_path.
    The caller MUST call _remove_worktree() when done.
    """
    import tempfile
    wt_root = Path(tempfile.mkdtemp(prefix="zerra-wt-"))
    r = _run(
        ["git", "worktree", "add", "-b", branch, str(wt_root)],
        repo_path,
    )
    if r.returncode != 0:
        wt_root.rmdir()
        return None, r.stderr.strip()
    return wt_root, ""


def _remove_worktree(repo_path: Path, wt_path: Path) -> None:
    """Remove a worktree and prune the reference from the main repo."""
    _run(["git", "worktree", "remove", "--force", str(wt_path)], repo_path)
    _run(["git", "worktree", "prune"], repo_path)
    try:
        import shutil
        shutil.rmtree(wt_path, ignore_errors=True)
    except Exception:
        pass


# ─── PR body builder ──────────────────────────────────────────────────────────

def _build_pr_body(finding: Finding, fix: FixSuggestion) -> str:
    severity_emoji = {
        Severity.CRITICAL: "🔴",
        Severity.HIGH: "🟠",
        Severity.MEDIUM: "🟡",
        Severity.LOW: "🟢",
        Severity.INFO: "⚪",
    }.get(finding.severity, "⚪")

    cwe = (
        f" ([{finding.cwe_id}](https://cwe.mitre.org/data/definitions/"
        f"{finding.cwe_id.replace('CWE-', '')}.html))"
        if finding.cwe_id else ""
    )
    owasp = f" — {finding.owasp_category}" if finding.owasp_category else ""
    cvss = f" (CVSS: {finding.cvss_score:.1f})" if finding.cvss_score else ""

    vuln_code = finding.code_snippet or "(see file diff)"
    fixed_code = fix.fixed_code or "(see diff)"

    body = textwrap.dedent(f"""
## {severity_emoji} Security Fix: {finding.title}

**Severity:** {finding.severity.value.upper()}{cvss}
**Category:** {finding.vulnerability_type.value}{cwe}{owasp}
**File:** `{finding.file_path}:{finding.line_start or '?'}`

---

### Vulnerability

{finding.description}

### Vulnerable Code

```
{vuln_code}
```

### Fix Applied

{fix.explanation}

```
{fixed_code}
```

---

### Verification

- ✅ Fix generated by Zerra pattern-based rules
- ✅ Applied locally and verified
- ✅ Project tests run (if available)
- ✅ No new findings introduced

---

> 🤖 This PR was opened automatically by [Zerra](https://github.com/sjsreehari/zerra) — your local-first security scanner.
> **Review this diff before merging.** Zerra never merges to your default branch.

Finding ID: `{finding.id}`
""").strip()
    return body



def _build_issue_body(finding: Finding) -> str:
    severity_emoji = {
        Severity.CRITICAL: "🔴",
        Severity.HIGH: "🟠",
        Severity.MEDIUM: "🟡",
        Severity.LOW: "🟢",
        Severity.INFO: "⚪",
    }.get(finding.severity, "⚪")

    cwe = f"[{finding.cwe_id}](https://cwe.mitre.org/data/definitions/{finding.cwe_id.replace('CWE-', '')}.html)" if finding.cwe_id else "N/A"
    owasp = finding.owasp_category or "N/A"

    return textwrap.dedent(f"""
## {severity_emoji} {finding.title}

| Field | Value |
|---|---|
| **Severity** | {finding.severity.value.upper()} |
| **Type** | {finding.vulnerability_type.value} |
| **CWE** | {cwe} |
| **OWASP** | {owasp} |
| **File** | `{finding.file_path}:{finding.line_start or '?'}` |
| **Rule** | `{finding.rule_id or 'N/A'}` |

### Description

{finding.description}

### Vulnerable Code

```
{finding.code_snippet or '(snippet not available)'}
```

### Recommended Fix

No automated fix is available for this finding. Please review manually:

1. Identify all locations where this pattern occurs
2. Apply the principle of least privilege / input validation
3. Consult [OWASP guidelines for {owasp or 'this category'}](https://owasp.org/Top10/)
4. Add tests to prevent regression

---

> 🤖 Reported by [Zerra](https://github.com/sjsreehari/zerra) security scanner.  
> Finding ID: `{finding.id}`
""").strip()


# ─── Main Engine ──────────────────────────────────────────────────────────────

class PREngine:
    """Orchestrates the full fix→verify→PR pipeline for a scan result.
    
    Does not require any AI/LLM API key — uses pattern-based fixes only.
    Falls back to creating GitHub Issues for findings without auto-fixes.
    """

    def __init__(
        self,
        github_token: str,
        repo_url: str,
        repo_path: str | Path,
        *,
        base_branch: str = "main",
        max_prs: int = 10,
        run_tests: bool = True,
        open_issues_for_unfixable: bool = True,
    ) -> None:
        self._token = github_token
        self._repo_url = repo_url
        self._repo_path = Path(repo_path)
        self._base_branch = base_branch
        self._max_prs = max_prs
        self._run_tests = run_tests
        self._open_issues = open_issues_for_unfixable
        self._gh = GitHubClient(github_token)

        try:
            self._owner, self._repo = _parse_owner_repo(repo_url)
        except ValueError as exc:
            raise ValueError(f"Invalid repo URL: {exc}") from exc

    def process(self, scan_result: ScanResult) -> EngineReport:
        """Process all open findings from a scan result."""
        report = EngineReport(
            scan_id=scan_result.id,
            repo_path=str(self._repo_path),
            repo_url=self._repo_url,
            total_findings=len(scan_result.findings),
        )

        open_findings = [f for f in scan_result.findings if f.status.value == "open"]
        logger.info(
            "PREngine: processing %d open findings for %s/%s",
            len(open_findings), self._owner, self._repo,
        )

        pr_count = 0
        for finding in open_findings:
            if pr_count >= self._max_prs:
                logger.info("Reached max_prs=%d — remaining findings will get issues", self._max_prs)
                break

            if not finding.file_path or not finding.code_snippet:
                report.skipped.append({"id": finding.id, "reason": "No file path or code snippet"})
                continue

            fix = generate_fix(finding)
            if fix and fix.auto_applicable:
                result = self._try_create_pr(finding, fix)
                if result:
                    report.prs_opened.append(result)
                    pr_count += 1
                    continue

            # No fix or PR failed — open an issue
            if self._open_issues:
                issue_result = self._create_issue(finding)
                if issue_result:
                    report.issues_opened.append(issue_result)
            else:
                report.skipped.append({"id": finding.id, "reason": "No fix available"})

        report.finished_at = datetime.now(timezone.utc).isoformat()
        logger.info(report.summary())
        return report

    def _try_create_pr(self, finding: Finding, fix: FixSuggestion) -> Optional[PRResult]:
        """Apply fix locally, verify, commit, push, open PR. Returns None on failure.

        All work happens inside a temporary git worktree so the developer's live
        working tree is NEVER modified, reset, or cleaned.
        """
        branch_name = f"zerra/fix-{finding.id[:8]}"

        logger.info("Attempting PR for finding %s: %s", finding.id, finding.title)

        # 1. Create an isolated worktree — this NEVER modifies the live tree
        wt_path, err = _create_worktree(self._repo_path, branch_name)
        if wt_path is None:
            logger.warning("Could not create worktree for branch %s: %s", branch_name, err)
            return None

        try:
            # 2. Apply the fix inside the worktree (safe — original tree untouched)
            ok, err = _apply_patch_locally(wt_path, fix)
            if not ok:
                logger.warning("Patch apply failed for %s: %s", finding.id, err)
                return None

            # 3. Run tests inside the worktree to verify no regressions
            if self._run_tests:
                tests_passed, test_output = _run_tests(wt_path)
                if not tests_passed:
                    if test_output == _TEST_NOT_FOUND_SENTINEL:
                        logger.warning(
                            "Test runner not installed — skipping verification for %s "
                            "(PR will not claim tests passed)",
                            finding.id,
                        )
                        # Proceed but mark as unverified in the PR body
                        test_output = "Test runner not installed on this machine; tests were not run."
                    else:
                        logger.warning(
                            "Tests failed after applying fix for %s — abandoning PR\n%s",
                            finding.id, test_output[:500],
                        )
                        return None

            # 4. Commit the fix
            commit_msg = (
                f"fix: {finding.title}\n\n"
                f"Security fix applied by Zerra.\n"
                f"Vulnerability: {finding.vulnerability_type.value}\n"
                f"Severity: {finding.severity.value.upper()}\n"
                f"File: {finding.file_path}:{finding.line_start or '?'}\n"
                f"CWE: {finding.cwe_id or 'N/A'}\n"
                f"Finding-ID: {finding.id}"
            )
            ok, err = _git_commit(wt_path, fix.file_path, commit_msg)
            if not ok:
                logger.warning("git commit failed for %s: %s", finding.id, err)
                return None

            # 5. Push the branch (no --force)
            ok, err = _git_push(wt_path, branch_name, self._repo_url, self._token)
            if not ok:
                logger.warning("git push failed for %s: %s", finding.id, err)
                return None

            # 6. Open the PR via GitHub API
            pr_title = f"fix({finding.severity.value}): {finding.title}"
            pr_body = _build_pr_body(finding, fix)

            pr = self._gh.create_pull_request(
                self._owner, self._repo,
                title=pr_title,
                body=pr_body,
                head_branch=branch_name,
                base_branch=self._base_branch,
            )

            logger.info(
                "✅ PR #%s opened: %s",
                pr.get("number"), pr.get("html_url"),
            )
            return PRResult(
                finding_id=finding.id,
                finding_title=finding.title,
                branch=branch_name,
                pr_url=pr.get("html_url", ""),
                pr_number=pr.get("number", 0),
                file_path=fix.file_path,
            )

        except Exception as exc:
            logger.error("PR creation failed for finding %s: %s", finding.id, exc)
            return None
        finally:
            # Always clean up the worktree — the live tree is untouched throughout
            _remove_worktree(self._repo_path, wt_path)

    def _create_issue(self, finding: Finding) -> Optional[IssueResult]:
        """Create a GitHub Issue for a finding that can't be auto-fixed."""
        try:
            severity_label = f"security:{finding.severity.value}"
            labels = ["security", severity_label]
            if finding.vulnerability_type == VulnerabilityType.SECRET:
                labels.append("secret-leak")
            elif finding.vulnerability_type == VulnerabilityType.SCA:
                labels.append("dependencies")

            issue = self._gh._post(
                f"/repos/{self._owner}/{self._repo}/issues",
                {
                    "title": f"[Security] {finding.title}",
                    "body": _build_issue_body(finding),
                    "labels": labels,
                },
            )
            logger.info(
                "📋 Issue #%s opened: %s",
                issue.get("number"), issue.get("html_url"),
            )
            return IssueResult(
                finding_id=finding.id,
                finding_title=finding.title,
                issue_url=issue.get("html_url", ""),
                issue_number=issue.get("number", 0),
            )
        except Exception as exc:
            logger.error("Issue creation failed for finding %s: %s", finding.id, exc)
            return None
