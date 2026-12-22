"""Monitored repositories."""

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from agent.core.scanning import execute_scan
from agent.core.targets import validate_ref, validate_target
from agent.db.database import get_db
from agent.scanner.models import ScanConfig, ScanMode
from agent.vault import vault

router = APIRouter(tags=["repositories"])


class RepoCreate(BaseModel):
    url: str
    branch: str | None = None
    auto_scan: bool = True
    scan_mode: ScanMode = ScanMode.STANDARD
    github_token: str | None = None


class ScanTrigger(BaseModel):
    mode: ScanMode | None = None
    branch: str | None = None


def public_repo(repo: dict[str, Any]) -> dict[str, Any]:
    """Drop the stored token before a repository leaves the API."""
    return {key: value for key, value in repo.items() if key != "github_token"}


def require_repo(repo_id: str) -> dict[str, Any]:
    repo = get_db().get_repo(repo_id)
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    return repo


def config_for_repo(repo: dict[str, Any], trigger: ScanTrigger | None = None) -> ScanConfig:
    """Build a scan configuration from a stored repository and optional overrides."""
    branch = (trigger.branch if trigger else None) or repo.get("branch") or None
    mode = (trigger.mode if trigger else None) or ScanMode(repo.get("scan_mode") or "standard")
    return ScanConfig(
        repo_url=validate_target(repo["url"]),
        branch=validate_ref(branch),
        mode=mode,
        github_token=repo.get("github_token") or vault.get_github_token(repo["url"]),
    )


@router.post("/v1/repos")
def register_repo(body: RepoCreate):
    """Register a repository for monitoring. A token goes to the vault, not the database."""
    repo = body.model_dump(mode="json", exclude={"github_token"})
    repo["url"] = validate_target(body.url)
    repo["branch"] = validate_ref(body.branch) or ""
    if body.github_token:
        vault.set_github_token(repo["url"], body.github_token)
    return public_repo(get_db().save_repo(repo))


@router.get("/v1/repos")
def list_repos():
    """List monitored repositories with their latest scan."""
    db = get_db()
    result = []
    for repo in db.list_repos():
        item = public_repo(repo)
        scan = db.get_scan(repo["last_scan_id"]) if repo.get("last_scan_id") else None
        if scan:
            item["last_scan"] = {
                "id": scan.get("id"),
                "status": scan.get("status"),
                "security_score": scan.get("security_score"),
                "findings_count": len(scan.get("findings", [])),
                "critical_count": scan.get("critical_count", 0),
                "high_count": scan.get("high_count", 0),
                "completed_at": scan.get("completed_at"),
            }
        result.append(item)
    return result


@router.get("/v1/repos/{repo_id}")
def get_repo(repo_id: str):
    """Get one repository."""
    return public_repo(require_repo(repo_id))


@router.delete("/v1/repos/{repo_id}")
def remove_repo(repo_id: str):
    """Stop monitoring a repository."""
    repo = require_repo(repo_id)
    get_db().delete_repo(repo_id)
    vault.delete_github_token(repo["url"])
    return {"status": "deleted", "id": repo_id}


@router.post("/v1/repos/{repo_id}/scan")
async def trigger_scan(repo_id: str, body: ScanTrigger | None = None):
    """Scan a registered repository and wait for the result."""
    result = await asyncio.to_thread(execute_scan, config_for_repo(require_repo(repo_id), body))
    return {
        "scan_id": result.id,
        "status": result.status.value,
        "security_score": result.security_score,
        "findings_count": len(result.findings),
        "critical_count": result.critical_count,
        "high_count": result.high_count,
        "medium_count": result.medium_count,
        "low_count": result.low_count,
        "duration_seconds": result.duration_seconds,
        "error": result.error_message,
    }
