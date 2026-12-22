"""Self-hosted Zerra API.

Run it from the repository root with ``python -m uvicorn agent.api:app``.
Endpoints live in ``agent/routers``; shared state lives in ``agent/core``.
"""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agent.core.state import engine, pentest_orchestrators, restore_state
from agent.routers import ALL_ROUTERS

__all__ = ["app", "create_app", "engine", "pentest_orchestrators"]


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    restore_state()
    yield


def create_app() -> FastAPI:
    """Build the full API. It can read local folders and open pull requests, so
    keep it on a private interface."""
    application = FastAPI(title="Zerra API", version="0.3.0", lifespan=_lifespan)
    extra_origins = [o.strip() for o in os.environ.get("ZERRA_CORS_ORIGINS", "").split(",") if o.strip()]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=extra_origins,
        allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )
    for router in ALL_ROUTERS:
        application.include_router(router)
    return application


app = create_app()
