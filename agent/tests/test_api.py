from fastapi.testclient import TestClient

from agent.api import app
from agent.contracts import Policy


def test_inference_service_lists_identities_and_protects_invoice() -> None:
    client = TestClient(app)
    assert client.get("/health").json() == {"status": "active"}
    assert len(client.get("/v1/identities").json()) == 4
    response = client.get("/demo/invoices/inv-a-001", headers={"Authorization": "Bearer demo-human-token"})
    assert response.status_code == 200
    assert response.json()["decision"]["verdict"] == "allow"


def test_revoked_identity_is_denied_by_protected_api() -> None:
    client = TestClient(app)
    client.post("/v1/identities/finance-agent/revoke")
    response = client.get("/demo/invoices/inv-a-001", headers={"Authorization": "Bearer demo-finance-agent-token"})
    assert response.status_code == 401
    client.post("/v1/identities/finance-agent/restore")


def test_identities_show_the_trust_score_of_the_latest_call() -> None:
    client = TestClient(app)

    def trust(identity_id: str) -> float:
        return next(item["trust_score"] for item in client.get("/v1/identities").json() if item["id"] == identity_id)

    event = {
        "id": "trust-1", "identity_id": "billing-service", "identity_type": "service", "endpoint": "/invoices/9",
        "method": "GET", "object_id": "9", "object_type": "invoice", "timestamp": "2026-12-01T10:00:00Z",
    }
    allowed = client.post("/v1/evaluate", json={**event, "tenant_id": "tenant-a"}).json()
    assert trust("billing-service") == allowed["trust_score"] > 80
    blocked = client.post("/v1/evaluate", json={**event, "id": "trust-2", "tenant_id": "tenant-b"}).json()
    assert trust("billing-service") == blocked["trust_score"] < 20
    scores = {item["identity_id"]: item["trust_score"] for item in client.get("/v1/trust-scores").json()}
    assert scores["billing-service"] == blocked["trust_score"]


def test_saving_a_policy_twice_replaces_it() -> None:
    client = TestClient(app)
    for limit in (3, 4):
        client.post("/v1/policies", json={
            "id": "twice", "name": "Rate", "rule_type": "novel_object_rate", "parameters": {"max_distinct_novel_objects": limit},
        })
    saved = [Policy.model_validate(item) for item in client.get("/v1/policies").json() if item["id"] == "twice"]
    assert [item.parameters["max_distinct_novel_objects"] for item in saved] == [4]
    client.delete("/v1/policies/twice")


def test_an_answer_in_the_wrong_format_never_breaks_an_investigation() -> None:
    from agent.agents import ThreatHunter
    from agent.core.state import engine
    from agent.contracts import CallEvent

    card = engine.evaluate(CallEvent.model_validate({
        "id": "hunt-1", "identity_id": "nobody", "identity_type": "human", "endpoint": "/x", "method": "GET",
        "timestamp": "2026-12-01T10:00:00Z",
    })).risk_card

    def investigate(answer):
        client = type("Model", (), {"json": lambda *_args: answer})()
        return ThreatHunter(client).investigate(card)

    good = investigate({"severity": "low", "confidence": "0.4", "owasp": "API1"})
    assert (good.source, good.confidence, good.owasp) == ("ollama", 0.4, ["API1"])
    for answer in ({"confidence": "high"}, {"confidence": 90}, {"mitre": [1, None]}):
        assert investigate(answer).source == "deterministic-fallback"
