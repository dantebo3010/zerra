"""Docker sandbox status."""

from fastapi import APIRouter

from agent.sandbox import _check_docker, get_sandbox

router = APIRouter(tags=["sandbox"])


@router.get("/v1/sandbox/status")
def sandbox_status():
    """Check if Docker sandbox is available for patch verification."""
    available = _check_docker()
    return {
        "available": available,
        "message": "Docker is ready for patch verification sandboxing" if available
                   else "Docker not found — install Docker Desktop to enable sandbox verification",
    }


@router.post("/v1/sandbox/cleanup")
def sandbox_cleanup():
    """Remove any stale Zerra sandbox containers."""
    removed = get_sandbox().cleanup_stale_containers()
    return {"removed_containers": removed}
