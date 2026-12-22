"""Run every scanner over a repository and combine the results."""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.integrations.fix_generator import generate_fix
from agent.integrations.git_auth import run_git
from agent.scanner.files import ProjectFiles, collect_files
from agent.scanner.languages import detect_languages
from agent.scanner.manifests import is_manifest
from agent.scanner.models import Finding, ScanConfig, ScanMode, ScanResult, ScanStatus, VulnerabilityType
from agent.scanner.sast import load_all_rules, scan_file_with_rules
from agent.scanner.sca import scan_dependencies
from agent.scanner.secrets import scan_file_for_secrets

logger = logging.getLogger(__name__)


def _force_remove(function: Callable[..., Any], path: str, _error: Any) -> None:
    """Git marks its objects read-only, which stops deletion on Windows."""
    os.chmod(path, stat.S_IWRITE)
    function(path)


def remove_tree(folder: Path) -> None:
    """Delete a temporary folder, logging instead of failing."""
    handler = {"onexc": _force_remove} if sys.version_info >= (3, 12) else {"onerror": _force_remove}
    try:
        shutil.rmtree(folder, **handler)
    except OSError:
        logger.warning("Could not delete temporary folder %s", folder)


class RepoScanner:
    """Scans a Git URL or a local folder.

    Usage::

        result = RepoScanner().scan(ScanConfig(repo_url="https://github.com/user/repo"))
        print(result.security_score, len(result.findings))
    """

    def __init__(self, work_dir: str | Path | None = None) -> None:
        self._work_dir = Path(work_dir) if work_dir else None

    def checkout(self, config: ScanConfig) -> tuple[Path, str | None]:
        """Fetch one commit into a new temporary folder. Returns it and its SHA."""
        if self._work_dir:
            self._work_dir.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix="zerra-scan-", dir=self._work_dir))
        token = config.github_token if config.repo_url.startswith("https://github.com/") else None
        try:
            run_git(["init", "--quiet"], folder)
            reference = config.commit_sha or config.branch or "HEAD"
            fetched = run_git(
                ["fetch", "--quiet", "--depth", "1", "--no-tags", "--", config.repo_url, reference], folder, token=token,
            )
            if fetched.returncode != 0:
                raise RuntimeError(f"Could not fetch {reference} from the repository: {fetched.stderr}")
            checkout = run_git(["checkout", "--quiet", "--detach", "FETCH_HEAD"], folder)
            if checkout.returncode != 0:
                raise RuntimeError(f"Could not check out {reference}: {checkout.stderr}")
            return folder, run_git(["rev-parse", "HEAD"], folder).stdout.strip() or None
        except subprocess.TimeoutExpired:
            remove_tree(folder)
            raise RuntimeError("Fetching the repository took more than 120 seconds") from None
        except FileNotFoundError:
            remove_tree(folder)
            raise RuntimeError("Git is not installed") from None
        except RuntimeError:
            remove_tree(folder)
            raise

    def scan(self, config: ScanConfig, folder: Path | None = None) -> ScanResult:
        """Scan a repository. Failures are reported in the result, not raised.

        Pass ``folder`` to scan a checkout you already have of ``repo_url``.
        """
        result = ScanResult(
            repo_url=config.repo_url, branch=config.branch, commit_sha=config.commit_sha,
            mode=config.mode, status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc),
        )
        clone: Path | None = None
        try:
            folder = folder or Path(config.repo_url)
            if not folder.is_dir():
                clone, result.commit_sha = self.checkout(config)
                folder = clone
            self._scan_folder(folder, config, result)
            result.status = ScanStatus.COMPLETED
        except Exception as error:
            result.status = ScanStatus.FAILED
            result.error_message = str(error)
            logger.exception("Scan of %s failed", config.repo_url)
        finally:
            if clone:
                remove_tree(clone)
            result.completed_at = datetime.now(timezone.utc)
            result.duration_seconds = (result.completed_at - result.started_at).total_seconds()
        logger.info("Scan finished: %d findings, grade %s", len(result.findings), result.security_score)
        return result

    def _scan_folder(self, folder: Path, config: ScanConfig, result: ScanResult) -> None:
        project = collect_files(
            folder, config.excluded_paths, use_ignore=config.use_ignore_file, targets=config.target_paths,
        )
        result.files_scanned = len(project)
        result.files_ignored = project.ignored
        result.languages_detected = detect_languages(folder, config.excluded_paths).language_list

        findings: list[Finding] = []
        rules = load_all_rules() if config.enable_sast else []
        for path, _ in project:
            if config.enable_secrets:
                findings += scan_file_for_secrets(path, folder)
            if rules:
                findings += scan_file_with_rules(path, folder, rules, max_file_size_kb=config.max_file_size_kb)

        # A quick scan skips dependencies unless the change touched a manifest.
        manifest_changed = bool(config.target_paths) and any(is_manifest(relative) for _, relative in project)
        if config.enable_sca and (config.mode != ScanMode.QUICK or manifest_changed):
            vulnerable, dependencies, warnings = scan_dependencies(project)
            findings += vulnerable
            result.dependencies = [item.to_dict() for item in dependencies]
            result.warnings += warnings

        result.findings = self._deduplicate_findings(findings)
        self._attach_fixes(project, result.findings)

    @staticmethod
    def _attach_fixes(project: ProjectFiles, findings: list[Finding]) -> None:
        """Generate fixes now, while the surrounding file is still available."""
        cache: dict[str, str] = {}
        for finding in findings:
            name = finding.file_path or ""
            if name not in cache:
                try:
                    cache[name] = (project.root / name).read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    cache[name] = ""
            finding.fix_suggestion = generate_fix(finding, cache[name])

    @staticmethod
    def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
        """Keep one finding per file, line and rule.

        A pattern rule that matches a line the secrets scanner already reported
        describes the same credential, so it is dropped.
        """
        secret_lines = {
            (f.file_path, f.line_start) for f in findings if f.vulnerability_type == VulnerabilityType.SECRET
        }
        unique: dict[tuple, Finding] = {}
        for finding in findings:
            place = (finding.file_path, finding.line_start)
            if (finding.vulnerability_type == VulnerabilityType.SAST and place in secret_lines
                    and finding.cwe_id in ("CWE-798", "CWE-259")):
                continue
            # Two rules for the same weakness on one line are one problem.
            key = (*place, finding.package_name or finding.cwe_id or finding.rule_id)
            unique.setdefault(key, finding)
        return sorted(unique.values(), key=lambda f: (f.severity.rank, f.file_path or "", f.line_start or 0))

    async def scan_async(self, config: ScanConfig) -> ScanResult:
        """Async wrapper for the scan method (runs in thread pool)."""
        return await asyncio.to_thread(self.scan, config)
