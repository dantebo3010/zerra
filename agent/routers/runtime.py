"""Runtime authorization engine: decisions, risk cards, policies and identities."""

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from agent.contracts import CallEvent, DecisionResponse, Identity, Policy, PolicyStatus
from agent.core.state import (
    engine,
    evaluate,
    investigations,
    metrics,
    recommendation_service,
    recommendations,
    remember,
    risk_cards,
    threat_hunter,
)
from agent.reports import render_markdown

router = APIRouter(tags=["runtime"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "active"}


@router.post("/v1/evaluate", response_model=DecisionResponse)
def evaluate_event(event: CallEvent) -> DecisionResponse:
    return evaluate(event)


@router.get("/v1/metrics")
def get_metrics():
    return metrics.snapshot()


@router.get("/v1/risk-cards")
def get_risk_cards():
    return list(reversed(risk_cards[-100:]))


@router.get("/v1/llm/health")
def llm_health():
    return threat_hunter.client.health()


@router.post("/v1/risk-cards/{risk_card_id}/investigate")
def investigate(risk_card_id: str):
    card = next((item for item in risk_cards if item.id == risk_card_id), None)
    if card is None:
        raise HTTPException(404, "risk card not found")
    result = threat_hunter.investigate(card)
    investigations[risk_card_id] = result
    remember("investigation", risk_card_id, {"id": risk_card_id, "result": result.model_dump(mode="json")})
    return result


@router.post("/v1/risk-cards/{risk_card_id}/policy-recommendation")
def recommend_policy(risk_card_id: str):
    card = next((item for item in risk_cards if item.id == risk_card_id), None)
    if card is None:
        raise HTTPException(404, "risk card not found")
    recommendation = recommendation_service.propose(card)
    recommendations[recommendation.id] = recommendation
    remember("recommendation", recommendation.id, recommendation)
    return recommendation


@router.post("/v1/policy-recommendations/{recommendation_id}/approve")
def approve_policy(recommendation_id: str):
    recommendation = recommendations.get(recommendation_id)
    if recommendation is None:
        raise HTTPException(404, "policy recommendation not found")
    if not recommendation.approved:
        active = recommendation.policy.model_copy(update={"status": "active"})
        engine.policy_engine.add_policy(active)
        recommendation = recommendation.model_copy(update={"policy": active, "approved": True})
        recommendations[recommendation_id] = recommendation
        remember("recommendation", recommendation_id, recommendation)
        remember("policy", active.id, active)
    return recommendation


class CreatePolicyPayload(BaseModel):
    id: str | None = None
    name: str
    description: str = ""
    rule_type: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    status: PolicyStatus = PolicyStatus.ACTIVE
    version: int = 1


@router.get("/v1/policies")
def list_policies():
    return [p.model_dump() for p in engine.policy_engine.list_policies()]


@router.post("/v1/policies")
def create_policy(payload: CreatePolicyPayload):
    pol_id = payload.id or f"policy-{uuid4().hex[:8]}"
    pol = Policy(
        id=pol_id,
        name=payload.name,
        description=payload.description,
        rule_type=payload.rule_type,
        parameters=payload.parameters,
        status=payload.status,
        version=payload.version,
    )
    engine.policy_engine.add_policy(pol)
    remember("policy", pol.id, pol)
    return pol.model_dump()


@router.delete("/v1/policies/{policy_id}")
def delete_policy(policy_id: str):
    removed = engine.policy_engine.remove_policy(policy_id)
    if not removed:
        raise HTTPException(404, f"Policy '{policy_id}' not found")
    remember("policy", policy_id, {"id": policy_id, "deleted": True})
    return {"status": "deleted", "policy_id": policy_id}


@router.get("/v1/risk-cards/{risk_card_id}/report", response_class=PlainTextResponse)
def incident_report(risk_card_id: str):
    card = next((item for item in risk_cards if item.id == risk_card_id), None)
    if card is None:
        raise HTTPException(404, "risk card not found")
    investigation = investigations.get(risk_card_id) or threat_hunter.investigate(card)
    return render_markdown(card, investigation)


def _identities() -> list[Identity]:
    """Every identity with its trust score after its latest call."""
    scores = {identity.id: engine.trust_store.get_score(identity.id) for identity in engine.registry.list_identities()}
    return [
        identity if scores[identity.id] is None else identity.model_copy(update={"trust_score": scores[identity.id]})
        for identity in engine.registry.list_identities()
    ]


@router.get("/v1/identities")
def get_identities():
    return _identities()


@router.post("/v1/identities/{identity_id}/revoke")
def revoke(identity_id: str):
    try:
        identity = engine.registry.revoke(identity_id)
        remember("revocation", identity_id, {"id": identity_id, "revoked": True})
        return identity
    except KeyError as error:
        raise HTTPException(404, str(error)) from error


@router.post("/v1/identities/{identity_id}/restore")
def restore(identity_id: str):
    try:
        identity = engine.registry.restore(identity_id)
        remember("revocation", identity_id, {"id": identity_id, "revoked": False})
        return identity
    except KeyError as error:
        raise HTTPException(404, str(error)) from error


@router.get("/v1/trust-scores")
def get_trust_scores():
    return [
        {
            "identity_id": identity.id,
            "identity_type": identity.type.value,
            "display_name": identity.display_name or identity.id,
            "trust_score": identity.trust_score,
            "is_revoked": identity.is_revoked,
        }
        for identity in _identities()
    ]
