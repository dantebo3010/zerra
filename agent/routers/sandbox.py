"""Docker sandbox used to test fixes."""

from fastapi import APIRouter

from agent.sandbox import cleanup_stale_containers, docker_available, local_tests_allowed

router = APIRouter(tags=["sandbox"])


@router.get("/v1/sandbox/status")
def sandbox_status():
    """Say where the tests for a fix will run."""
    available = docker_available()
    if available:
        message = "Fixes are tested in an isolated container."
    elif local_tests_allowed():
        message = "Fixes are tested on this machine, without isolation."
    else:
        message = "Docker is not available, so pull requests say that tests were not run."
    return {"available": available, "message": message}


@router.post("/v1/sandbox/cleanup")
def sandbox_cleanup():
    """Remove leftover sandbox containers."""
    return {"removed_containers": cleanup_stale_containers()}
