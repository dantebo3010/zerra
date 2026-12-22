"""Evidence-bound LLM threat hunting with deterministic fallback output."""

from datetime import datetime, timezone

from pydantic import BaseModel, Field, ValidationError

from agent.contracts import RiskCard
from agent.llm import OllamaClient, OllamaUnavailable


class Investigation(BaseModel):
    risk_card_id: str
    severity: str
    confidence: float = Field(ge=0, le=1)
    incident_summary: str
    attack_hypothesis: str
    owasp: list[str]
    mitre: list[str]
    recommended_actions: list[str]
    human_review_required: bool = True
    source: str
    created_at: datetime


class ThreatHunter:
    def __init__(self, client: OllamaClient | None = None) -> None:
        self.client = client or OllamaClient()

    def investigate(self, card: RiskCard) -> Investigation:
        """Explain a risk card with the local model, or from its evidence alone."""
        evidence = {"risk_card": card.model_dump(mode="json"), "instruction": "Use only supplied evidence. Return concise JSON with severity, confidence, incident_summary, attack_hypothesis, owasp, mitre, recommended_actions."}
        known = {
            "risk_card_id": card.id, "severity": "critical" if card.verdict.value == "block" else "high",
            "confidence": card.confidence, "incident_summary": card.evidence,
            "attack_hypothesis": f"Observed {card.owasp_tag} associated with {card.identity_id}.",
            "owasp": [card.owasp_tag], "mitre": [card.mitre_tag], "recommended_actions": self._actions(card),
            "created_at": datetime.now(timezone.utc),
        }
        try:
            answer = self.client.json("You are Zerra's offline security analyst. Never invent facts or authorize actions.", evidence)
            fields = {key: answer[key] for key in known if key not in ("risk_card_id", "created_at") and answer.get(key)}
            for key in ("owasp", "mitre", "recommended_actions"):
                if isinstance(fields.get(key), str):
                    fields[key] = [fields[key]]
            return Investigation(**{**known, **fields}, source="ollama")
        except (OllamaUnavailable, ValidationError):
            # Small models do not always answer in the format they were asked for.
            return Investigation(**known, source="deterministic-fallback")

    @staticmethod
    def _actions(card: RiskCard) -> list[str]:
        return [f"Keep {card.identity_id} restricted pending review.", "Review the affected request timeline and tenant access logs.", "Simulate a tighter policy before any activation."]
