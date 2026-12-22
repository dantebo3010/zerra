"""Scan results, findings and dashboard statistics."""

import asyncio

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from agent.core.scanning import execute_scan
from agent.core.state import get_notifier
from agent.core.targets import validate_ref, validate_target
from agent.db.database import get_db
from agent.scanner.models import ScanConfig
from agent.scanner.sarif import scan_to_sarif
from agent.scanner.sbom import scan_to_cyclonedx

router = APIRouter(tags=["scans"])


@router.post("/v1/scan")
async def scan_repo_directly(config: ScanConfig):
    """Scan a repository without registering it first."""
    config.repo_url = validate_target(config.repo_url)
    validate_ref(config.branch)
    result = await asyncio.to_thread(execute_scan, config)
    return {
        **result.model_dump(mode="json"),
        "security_score": result.security_score,
        "critical_count": result.critical_count,
        "high_count": result.high_count,
        "medium_count": result.medium_count,
        "low_count": result.low_count,
    }


@router.get("/v1/scans")
def list_scans(limit: int = Query(50, ge=1, le=500)):
    """List past scans, newest first."""
    return get_db().list_scans(limit=limit)


@router.get("/v1/scans/{scan_id}")
def get_scan(scan_id: str):
    """Get a scan with all of its findings."""
    scan = get_db().get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/v1/scans/{scan_id}/findings")
def get_scan_findings(scan_id: str, severity: str | None = None):
    """Get the findings of one scan."""
    return get_db().list_findings(severity=severity, scan_id=scan_id)


@router.get("/v1/scans/{scan_id}/sarif")
def export_scan_sarif(scan_id: str):
    """Export a scan as SARIF 2.1.0."""
    return scan_to_sarif(get_scan(scan_id))


@router.get("/v1/scans/{scan_id}/sbom")
def export_scan_sbom(scan_id: str):
    """Export a scan's dependencies as a CycloneDX 1.5 SBOM."""
    return scan_to_cyclonedx(get_scan(scan_id))


class DismissRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    reason: str = Field(min_length=10, max_length=500)


@router.post("/v1/findings/{finding_id}/dismiss")
def dismiss_finding(finding_id: str, body: DismissRequest):
    """Mark a finding as a false positive, here and in later scans of this repository."""
    finding = get_db().set_dismissed(finding_id, True, body.reason)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.post("/v1/findings/{finding_id}/restore")
def restore_finding(finding_id: str):
    """Undo a dismissal."""
    finding = get_db().set_dismissed(finding_id, False)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get("/v1/dismissals")
def list_dismissals():
    """List findings dismissed as false positives."""
    return get_db().list_dismissals()


@router.get("/v1/findings")
def list_all_findings(severity: str | None = None, limit: int = Query(100, ge=1, le=1000)):
    """List findings across all scans."""
    return get_db().list_findings(severity=severity, limit=limit)


@router.get("/v1/dashboard/trends")
def dashboard_trends(days: int = Query(30, ge=1, le=365), repo_url: str | None = None):
    """Findings by severity for each full scan in the period."""
    return get_db().get_trends(days=days, repo_url=repo_url)


@router.get("/v1/dashboard/stats")
def dashboard_stats():
    """Totals for the dashboard overview."""
    return {**get_db().get_stats(), "active_channels": get_notifier().active_channels}
