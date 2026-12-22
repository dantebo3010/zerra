"""CI policy gate backed by zerra.yml."""

from fastapi import APIRouter, HTTPException

from agent.db.database import get_db
from agent.policy_engine import get_policy_engine
from agent.scanner.models import ScanResult

router = APIRouter(tags=["policy gate"])


@router.post("/v1/policy/evaluate/{scan_id}")
def evaluate_policy(scan_id: str):
    """Evaluate a completed scan against the project security policy (zerra.yml)."""
    db = get_db()
    scan_data = db.get_scan(scan_id)
    if not scan_data:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        result = ScanResult.model_validate(scan_data)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Could not parse scan result: {exc}")

    engine = get_policy_engine()
    policy_result = engine.evaluate(result)
    return {
        "scan_id": scan_id,
        "policy_result": policy_result.to_dict(),
        "grade": result.security_score,
    }


@router.get("/v1/policy/config")
def get_policy_config():
    """Return the currently loaded policy configuration."""
    engine = get_policy_engine()
    return engine._config


@router.post("/v1/policy/reload")
def reload_policy():
    """Hot-reload the zerra.yml policy file."""
    engine = get_policy_engine()
    engine.reload()
    return {"status": "reloaded", "config": engine._config}
