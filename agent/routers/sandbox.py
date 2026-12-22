"""Docker sandbox used to test fixes."""

from fastapi import APIRouter

from agent.sandbox import cleanup_stale_containers, docker_available

router = APIRouter(tags=["sandbox"])


@router.get("/v1/sandbox/status")
def sandbox_status():
    """Say where the tests for a fix will run."""
    available = docker_available()
    return {
        "available": available,
        "message": "Fixes are tested in an isolated container." if available
                   else "Docker is not available, so fixes are tested on this machine.",
    }


@router.post("/v1/sandbox/cleanup")
def sandbox_cleanup():
    """Remove leftover sandbox containers."""
    return {"removed_containers": cleanup_stale_containers()}
