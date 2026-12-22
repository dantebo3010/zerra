"""GitHub webhooks. Every request must carry a valid signature."""

import asyncio
import json
import logging
import re

from fastapi import APIRouter, Header, HTTPException, Request

from agent.core.scanning import PullRequestRef
from agent.db.database import get_db
from agent.integrations.github_app import installation_token
from agent.integrations.github_client import GitHubClient
from agent.integrations.webhook_handler import parse_webhook
from agent.queue import scan_queue
from agent.scanner.models import ScanConfig, ScanMode
from agent.vault import vault
from agent.webhook_security import verify_github_signature

logger = logging.getLogger(__name__)
router = APIRouter(tags=["webhooks"])


def _full_name(url: str) -> str:
    """Reduce a GitHub URL to a lowercase ``owner/repo``."""
    name = re.sub(r"^https?://(?:[^@/]+@)?github\.com/", "", url.strip().lower())
    return name.rstrip("/").removesuffix(".git")


@router.post("/v1/webhooks/github")
@router.post("/v1/webhooks/github/secure", include_in_schema=False)
async def github_webhook(
    request: Request,
    x_github_event: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
    x_github_delivery: str | None = Header(default=None),
):
    """Queue scans for push and pull request events on monitored repositories.

    Requires ``GITHUB_WEBHOOK_SECRET``.
    """
    body = await request.body()
    verify_github_signature(body, x_hub_signature_256, strict=True)
    try:
        payload = json.loads(body)
    except ValueError as error:
        raise HTTPException(status_code=400, detail="Invalid JSON in webhook body") from error

    event_type = x_github_event or "push"
    # GitHub can send a delivery twice. The first request to store its ID wins.
    if x_github_delivery and not get_db().add_record_once("webhook_delivery", x_github_delivery):
        return {"event": event_type, "processed": 0, "results": [], "duplicate": True}
    try:
        results = await _queue_scans(event_type, payload)
    except Exception:
        # Let "Redeliver" on GitHub, which sends the same ID, try again.
        if x_github_delivery:
            get_db().delete_record("webhook_delivery", x_github_delivery)
        raise
    return {"event": event_type, "processed": len(results), "results": results}


async def _queue_scans(event_type: str, payload: dict) -> list[dict]:
    """Queue a scan for each monitored repository in an event."""
    installation = (payload.get("installation") or {}).get("id")
    monitored = {_full_name(repo["url"]): repo for repo in get_db().list_repos()}
    results = []
    for event in parse_webhook(event_type, payload):
        repo = monitored.get(event.repo_full_name.lower())
        # Deleted branches and tag pushes have nothing to scan.
        if repo is None or not repo["auto_scan"] or event.deleted or not event.branch:
            continue
        if event.event_type == "push" and event.branch != (
            repo["branch"] or (payload.get("repository") or {}).get("default_branch")
        ):
            continue
        token = (
            repo.get("github_token") or vault.get_github_token(repo["url"])
            or await asyncio.to_thread(installation_token, installation)
        )
        config = ScanConfig(
            repo_url=repo["url"], branch=event.branch, commit_sha=event.commit_sha,
            mode=ScanMode(repo.get("scan_mode") or "standard"), github_token=token,
        )
        pull_request = None
        if event.pr_number and event.commit_sha:
            pull_request = PullRequestRef(
                full_name=event.repo_full_name, number=event.pr_number, head_sha=event.commit_sha,
                base_branch=event.base_branch,
            )
            config.target_paths = await asyncio.to_thread(_changed_files, pull_request, token)
            config.mode = ScanMode.QUICK if config.target_paths else config.mode
        job = await scan_queue.enqueue(config, repo_id=repo["id"], pull_request=pull_request)
        results.append({"repo": event.repo_full_name, "job_id": job.id, "status": "queued"})
    return results


def _changed_files(pull_request: PullRequestRef, token: str | None) -> list[str]:
    """Files a pull request changes. An empty list means "scan everything"."""
    owner, _, repo = pull_request.full_name.partition("/")
    try:
        return GitHubClient(token or "").list_pr_files(owner, repo, pull_request.number)
    except RuntimeError:
        logger.warning("Could not list the files of a pull request, so the whole repository will be scanned")
        return []
