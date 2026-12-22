"""Scan a project, then open pull requests and issues for what it finds."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from pathlib import Path

from agent.core.scanning import execute_scan
from agent.core.state import scanner
from agent.pr_engine import EngineReport, PREngine
from agent.scanner.models import ScanConfig, ScanMode, ScanStatus
from agent.scanner.repo_scanner import remove_tree
from agent.vault import vault

logger = logging.getLogger(__name__)


@dataclass
class OrchestrationConfig:
    """Settings for one full run."""

    target: str
    github_repo_url: str = ""
    github_token: str = ""
    branch: str | None = None
    mode: ScanMode = ScanMode.STANDARD
    max_prs: int = 10
    run_tests: bool = True
    open_issues: bool = True
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True


@dataclass
class OrchestrationReport:
    """Full analysis report returned to the caller."""
    scan_id: str
    target: str
    github_repo_url: str
    security_score: str
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    prs_opened: int
    issues_opened: int
    pr_urls: list[str]
    issue_urls: list[str]
    skipped: int
    duration_seconds: float
    started_at: str
    finished_at: str
    error: str = ""

    def summary(self) -> str:
        return (
            f"Grade {self.security_score} | "
            f"{self.total_findings} findings (C:{self.critical} H:{self.high} M:{self.medium} L:{self.low}) | "
            f"{self.prs_opened} PRs | {self.issues_opened} issues"
        )

    def to_dict(self) -> dict:
        return asdict(self)


class AnalysisOrchestrator:
    """Runs the whole scan, fix and report pipeline."""

    def run(self, config: OrchestrationConfig) -> OrchestrationReport:
        """Run the pipeline. This blocks, so call it from a worker thread.

        Without a token or a GitHub repository it only scans.
        """
        token = config.github_token or (
            vault.get_github_token(config.github_repo_url) if config.github_repo_url else None
        ) or ""
        scan_config = ScanConfig(
            repo_url=config.target, branch=config.branch, mode=config.mode, github_token=token or None,
            enable_sast=config.enable_sast, enable_secrets=config.enable_secrets, enable_sca=config.enable_sca,
        )
        checkout: Path | None = None
        engine_report: EngineReport | None = None
        problem = ""
        try:
            folder = Path(config.target)
            if not folder.is_dir():
                checkout, scan_config.commit_sha = scanner.checkout(scan_config)
                folder = checkout
            result = execute_scan(scan_config, folder=folder)
            if token and config.github_repo_url and result.status == ScanStatus.COMPLETED:
                try:
                    engine_report = PREngine(
                        token, config.github_repo_url, folder, base_branch=config.branch, max_prs=config.max_prs,
                        run_tests=config.run_tests, open_issues_for_unfixable=config.open_issues,
                    ).process(result)
                except (RuntimeError, ValueError) as error:
                    logger.exception("Could not report findings to %s", config.github_repo_url)
                    problem = f"The scan finished, but GitHub could not be updated: {error}"
        finally:
            if checkout:
                remove_tree(checkout)

        pulls = engine_report.prs_opened if engine_report else []
        issues = engine_report.issues_opened if engine_report else []
        report = OrchestrationReport(
            scan_id=result.id,
            target=config.target,
            github_repo_url=config.github_repo_url,
            security_score=result.security_score,
            total_findings=len(result.open_findings),
            critical=result.critical_count,
            high=result.high_count,
            medium=result.medium_count,
            low=result.low_count,
            prs_opened=len(pulls),
            issues_opened=len(issues),
            pr_urls=[item.pr_url for item in pulls],
            issue_urls=[item.issue_url for item in issues],
            skipped=len(engine_report.skipped) if engine_report else len(result.open_findings),
            duration_seconds=result.duration_seconds or 0.0,
            started_at=result.started_at.isoformat() if result.started_at else "",
            finished_at=result.completed_at.isoformat() if result.completed_at else "",
            error=result.error_message or problem,
        )
        logger.info(report.summary())
        return report
