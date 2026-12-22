"""Background scan queue.

Jobs run in worker threads and are recorded in SQLite, so their history
survives a restart. Tokens are never written with them.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from agent.core.scanning import PullRequestRef, execute_scan
from agent.db.database import get_db
from agent.scanner.models import ScanConfig, ScanStatus

logger = logging.getLogger(__name__)


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanJob(BaseModel):
    """One queued scan."""

    id: str = Field(default_factory=lambda: f"job-{uuid4().hex[:12]}")
    config: ScanConfig
    repo_id: Optional[str] = None
    pull_request: Optional[PullRequestRef] = None
    status: JobStatus = JobStatus.QUEUED
    scan_id: Optional[str] = None
    error: Optional[str] = None
    queued_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    def to_dict(self) -> dict[str, Any]:
        """The public view of a job. It leaves the token out."""
        finished = self.started_at and self.completed_at
        return {
            **self.model_dump(mode="json", exclude={"config", "pull_request"}),
            "repo_url": self.config.repo_url,
            "branch": self.config.branch,
            "mode": self.config.mode.value,
            "pull_request": self.pull_request.number if self.pull_request else None,
            "duration_seconds": (self.completed_at - self.started_at).total_seconds() if finished else None,
        }


class ScanQueue:
    """Runs a few scans at a time and remembers recent ones."""

    def __init__(self, max_workers: int = 3, history_size: int = 200) -> None:
        self._max_workers = max_workers
        self._history_size = history_size
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="zerra-scan")
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] | None = None

    def _loaded(self) -> dict[str, ScanJob]:
        """Jobs by ID. The first call loads history and closes interrupted jobs."""
        if self._jobs is None:
            self._jobs = {}
            for data in get_db().load_records("scan_job"):
                job = ScanJob.model_validate(data)
                if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
                    job.status = JobStatus.FAILED
                    job.error = "Zerra restarted before this scan finished. Start it again."
                self._jobs[job.id] = job
        return self._jobs

    def _save(self, job: ScanJob) -> None:
        data = job.model_dump(mode="json", exclude={"config": {"github_token"}})
        get_db().save_record("scan_job", job.id, data, keep=self._history_size)

    async def enqueue(
        self, config: ScanConfig, repo_id: Optional[str] = None, pull_request: PullRequestRef | None = None,
    ) -> ScanJob:
        """Queue a scan and return its job straight away.

        A newer push to the same pull request replaces a scan that is still waiting.
        """
        job = ScanJob(config=config, repo_id=repo_id, pull_request=pull_request)
        with self._lock:
            jobs = self._loaded()
            if pull_request:
                for other in jobs.values():
                    if (other.status == JobStatus.QUEUED and other.pull_request
                            and other.pull_request.full_name == pull_request.full_name
                            and other.pull_request.number == pull_request.number):
                        other.status, other.error = JobStatus.FAILED, "Replaced by a newer commit"
                        self._save(other)
            jobs[job.id] = job
            for old in sorted(jobs.values(), key=lambda item: item.queued_at)[:-self._history_size]:
                if old.status in (JobStatus.COMPLETED, JobStatus.FAILED):
                    del jobs[old.id]
            self._save(job)
        self._pool.submit(self._run, job)
        return job

    def _run(self, job: ScanJob) -> None:
        with self._lock:
            if job.status != JobStatus.QUEUED:
                return
            job.status, job.started_at = JobStatus.RUNNING, datetime.now(timezone.utc)
        try:
            result = execute_scan(job.config, job.pull_request)
            job.scan_id, job.error = result.id, result.error_message
            job.status = JobStatus.COMPLETED if result.status == ScanStatus.COMPLETED else JobStatus.FAILED
        except Exception as error:
            logger.exception("Scan job %s failed", job.id)
            job.status, job.error = JobStatus.FAILED, f"Unexpected {type(error).__name__}. See the server log."
        finally:
            job.completed_at = datetime.now(timezone.utc)
            self._save(job)

    def get_job(self, job_id: str) -> Optional[ScanJob]:
        """Return a job, or None when it is unknown."""
        with self._lock:
            return self._loaded().get(job_id)

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        """Recent jobs, newest first."""
        with self._lock:
            jobs = sorted(self._loaded().values(), key=lambda job: job.queued_at, reverse=True)
        return [job.to_dict() for job in jobs[:limit]]

    def stats(self) -> dict[str, Any]:
        """Job counts by status."""
        with self._lock:
            statuses = [job.status.value for job in self._loaded().values()]
        return {
            "total_jobs": len(statuses),
            "active": statuses.count("running"),
            "queued": statuses.count("queued"),
            "by_status": {status: statuses.count(status) for status in set(statuses)},
            "max_workers": self._max_workers,
        }


scan_queue = ScanQueue()
