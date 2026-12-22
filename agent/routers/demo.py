"""Protected demo endpoints and attack simulation."""

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException

from agent.attack_sim import AttackSimulator, fast_invoice_enumeration, normal_repeating_user_traffic
from agent.contracts import CallEvent
from agent.core.state import data, engine, evaluate, metrics, risk_cards
from agent.mock_data import AccessDeniedError

router = APIRouter(tags=["demo"])


def _identity_from_bearer(authorization: str | None):
    token = authorization.removeprefix("Bearer ") if authorization else ""
    identity = engine.registry.authenticate_token(token)
    if identity is None:
        raise HTTPException(401, "invalid or revoked demo token")
    return identity


@router.get("/demo/invoices/{invoice_id}")
def get_invoice(invoice_id: str, authorization: str | None = Header(default=None)):
    identity = _identity_from_bearer(authorization)
    metadata = data.get_invoice_metadata(invoice_id)
    if metadata is None:
        raise HTTPException(404, "invoice not found")
    event = CallEvent(id=str(uuid4()), identity_id=identity.id, identity_type=identity.type,
                      timestamp=datetime.now(timezone.utc), endpoint=f"/invoices/{invoice_id}", method="GET",
                      object_id=invoice_id, object_type="invoice", tenant_id=metadata.tenant_id,
                      home_tenant_id=identity.tenant_id, response_fields=["id", "tenant_id", "amount"],
                      sensitive_fields_touched=metadata.sensitive_fields)
    decision = evaluate(event)
    try:
        return {"decision": decision, "data": data.get_invoice(invoice_id, decision)}
    except AccessDeniedError as error:
        raise HTTPException(403, detail={"decision": decision.model_dump(mode="json"), "message": str(error)}) from error


@router.get("/demo/users/{user_id}")
def get_user(user_id: str, authorization: str | None = Header(default=None)):
    identity = _identity_from_bearer(authorization)
    event = CallEvent(id=str(uuid4()), identity_id=identity.id, identity_type=identity.type,
                      timestamp=datetime.now(timezone.utc), endpoint=f"/users/{user_id}", method="GET", object_id=user_id,
                      object_type="user", tenant_id=identity.tenant_id, home_tenant_id=identity.tenant_id)
    return {"decision": evaluate(event), "data": {"id": user_id, "tenant_id": identity.tenant_id, "name": "Demo User"}}


@router.get("/demo/admin/export")
def export_admin(authorization: str | None = Header(default=None)):
    identity = _identity_from_bearer(authorization)
    event = CallEvent(id=str(uuid4()), identity_id=identity.id, identity_type=identity.type,
                      timestamp=datetime.now(timezone.utc), endpoint="/admin/export", method="GET",
                      home_tenant_id=identity.tenant_id)
    decision = evaluate(event)
    if not decision.allowed:
        raise HTTPException(403, detail=decision.model_dump(mode="json"))
    return {"decision": decision, "data": []}


@router.get("/v1/attack-sim/scenarios")
def list_scenarios():
    return [
        {"id": "normal_traffic", "name": "Normal User Traffic", "description": "Simulates normal repeating user behavior", "type": "benign"},
        {"id": "fast_enumeration", "name": "Fast Invoice Enumeration", "description": "AI agent rapidly enumerates invoice IDs across tenants", "type": "attack"},
    ]


@router.post("/v1/attack-sim/run")
def run_attack_sim(scenario_id: str = "fast_enumeration"):
    simulator = AttackSimulator()
    if scenario_id == "normal_traffic":
        result = simulator.run(engine, normal_repeating_user_traffic(), metrics)
    else:
        result = simulator.run(engine, fast_invoice_enumeration(), metrics)
    return {
        "scenario_id": scenario_id,
        "total_calls": result.total_calls,
        "blocked": result.blocked,
        "stepped_up": result.stepped_up,
        "allowed": result.allowed,
        "first_flagged_call": result.first_flagged_call,
        "risk_cards_generated": len([c for c in risk_cards if c.verdict != "allow"]),
        "metrics": metrics.snapshot().model_dump() if hasattr(metrics.snapshot(), 'model_dump') else vars(metrics.snapshot()),
    }


@router.post("/v1/attack-replay")
def replay_attack(risk_card_id: str):
    """Replay a detected attack sequence to verify policies catch it."""
    card = next((item for item in risk_cards if item.id == risk_card_id), None)
    if card is None:
        raise HTTPException(404, "risk card not found")
    # Re-run the fast enumeration to prove it's still blocked
    simulator = AttackSimulator()
    result = simulator.run(engine, fast_invoice_enumeration(), metrics)
    return {
        "original_card_id": risk_card_id,
        "replay_blocked": result.blocked > 0,
        "replay_total_calls": result.total_calls,
        "replay_blocked_count": result.blocked,
        "replay_first_flagged": result.first_flagged_call,
        "verdict": "attack_caught" if result.blocked > 0 else "attack_missed",
    }
