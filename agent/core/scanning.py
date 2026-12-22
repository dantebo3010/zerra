"""The one path every scan takes: scan, apply dismissals, store, report."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from agent.core.state import get_notifier, scanner
from agent.db.database import get_db
from agent.integrations.pr_feedback import publish_pull_request_result
from agent.scanner.models import FindingStatus, ScanConfig, ScanResult, ScanStatus

logger = logging.getLogger(__name__)


class PullRequestRef(BaseModel):
    """The pull request a scan reports back to."""

    full_name: str
    number: int
    head_sha: str
    base_branch: Optional[str] = None


def execute_scan(
    config: ScanConfig, pull_request: PullRequestRef | None = None, folder: Path | None = None,
) -> ScanResult:
    """Run a scan and store it. A failed notification never fails the scan."""
    result = scanner.scan(config, folder)
    database = get_db()

    dismissed = database.dismissed_fingerprints(config.repo_url)
    known = database.known_fingerprints(config.repo_url)
    for finding in result.findings:
        if finding.fingerprint in dismissed:
            finding.status = FindingStatus.FALSE_POSITIVE
        # None means there is no earlier scan to compare with.
        finding.metadata["is_new"] = None if known is None else finding.fingerprint not in known
    if pull_request:
        result.pull_request = pull_request.number
    database.save_scan(result)

    if pull_request and config.github_token:
        try:
            publish_pull_request_result(result, pull_request, config.github_token)
        except Exception:
            logger.exception("Could not report on pull request %s#%s", pull_request.full_name, pull_request.number)
    if result.status == ScanStatus.COMPLETED:
        try:
            get_notifier().notify_scan_complete(result)
        except Exception:
            logger.exception("Could not send scan notifications")
    return result
