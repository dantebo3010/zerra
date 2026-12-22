"""GitHub webhooks. Every request must carry a valid signature."""

import json
import re

from fastapi import APIRouter, Header, HTTPException, Request

from agent.core.targets import validate_target
from agent.db.database import get_db
from agent.integrations.webhook_handler import parse_webhook
from agent.queue import scan_queue
from agent.scanner.models import ScanConfig, ScanMode
from agent.vault import vault
from agent.webhook_security import verify_github_signature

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
    monitored = {_full_name(repo["url"]): repo for repo in get_db().list_repos()}
    results = []
    for event in parse_webhook(event_type, payload):
        repo = monitored.get(event.repo_full_name.lower())
        if repo is None:
            continue
        job = await scan_queue.enqueue(
            ScanConfig(
                repo_url=validate_target(event.repo_url or repo["url"]),
                branch=event.branch or repo.get("branch", "main"),
                commit_sha=event.commit_sha,
                mode=ScanMode(repo.get("scan_mode") or "standard"),
                github_token=repo.get("github_token") or vault.get_github_token(repo["url"]),
            ),
            repo_id=repo["id"],
        )
        results.append({"repo": event.repo_full_name, "job_id": job.id, "status": "queued"})
    return {"event": event_type, "processed": len(results), "results": results}
