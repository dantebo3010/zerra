"""Background scan queue."""

from fastapi import APIRouter, HTTPException, Query

from agent.core.targets import validate_ref, validate_target
from agent.queue import scan_queue
from agent.routers.repositories import ScanTrigger, config_for_repo, require_repo
from agent.scanner.models import ScanConfig

router = APIRouter(tags=["queue"])


@router.post("/v1/queue/scan")
async def enqueue_scan(config: ScanConfig):
    """Queue a scan and return its job straight away."""
    config.repo_url = validate_target(config.repo_url)
    validate_ref(config.branch)
    return (await scan_queue.enqueue(config)).to_dict()


@router.post("/v1/queue/repos/{repo_id}/scan")
async def enqueue_repo_scan(repo_id: str, body: ScanTrigger | None = None):
    """Queue a scan of a registered repository."""
    config = config_for_repo(require_repo(repo_id), body)
    return (await scan_queue.enqueue(config, repo_id=repo_id)).to_dict()


@router.get("/v1/queue/jobs")
def list_queue_jobs(limit: int = Query(50, ge=1, le=500)):
    """List recent jobs."""
    return scan_queue.list_jobs(limit=limit)


@router.get("/v1/queue/jobs/{job_id}")
def get_queue_job(job_id: str):
    """Get one job."""
    job = scan_queue.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job.to_dict()


@router.get("/v1/queue/stats")
def queue_stats():
    """Queue statistics."""
    return scan_queue.stats()
