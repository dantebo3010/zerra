"""Process-wide runtime state shared by the API routers.

Risk cards, investigations, policies, revoked identities and pentest results are
also written to SQLite and loaded again by ``restore_state``. Traffic history and
trust scores live in memory only.
"""

from __future__ import annotations

import time

from pydantic import BaseModel

from agent.agents import ThreatHunter
from agent.agents.threat_hunter import Investigation
from agent.contracts import CallEvent, DecisionResponse, Policy, RiskCard
from agent.db.database import get_db
from agent.main import create_demo_engine
from agent.mock_data import MockDataStore
from agent.notifications.dispatcher import NotificationDispatcher
from agent.pentest import PentestJob
from agent.policy_recommendations import PolicyRecommendationService
from agent.policy_recommendations.service import PolicyRecommendation
from agent.scanner.repo_scanner import RepoScanner

MAX_RISK_CARDS = 1000

engine, metrics = create_demo_engine()
data = MockDataStore()
threat_hunter = ThreatHunter()
recommendation_service = PolicyRecommendationService()
scanner = RepoScanner()

risk_cards: list[RiskCard] = []
investigations: dict[str, Investigation] = {}
recommendations: dict[str, PolicyRecommendation] = {}
pentest_jobs: dict[str, PentestJob] = {}

_notifier: NotificationDispatcher | None = None


def get_notifier() -> NotificationDispatcher:
    """Return the notification dispatcher, creating it on first use."""
    global _notifier
    if _notifier is None:
        _notifier = NotificationDispatcher()
    return _notifier


def remember(kind: str, record_id: str, value: BaseModel | dict, keep: int = MAX_RISK_CARDS) -> None:
    """Keep a record across restarts."""
    data = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    get_db().save_record(kind, record_id, data, keep=keep)


def restore_state() -> None:
    """Load what an earlier run remembered. Safe to call more than once."""
    database = get_db()
    risk_cards[:] = [RiskCard.model_validate(item) for item in database.load_records("risk_card")]
    for item in database.load_records("investigation"):
        investigations[item["id"]] = Investigation.model_validate(item["result"])
    for item in database.load_records("recommendation"):
        recommendations[item["id"]] = PolicyRecommendation.model_validate(item)
    for item in database.load_records("pentest"):
        # A test that is still running here is newer than its saved copy.
        pentest_jobs.setdefault(item["id"], PentestJob.from_dict(item))
    for item in database.load_records("policy"):
        if item.get("deleted"):
            engine.policy_engine.remove_policy(item["id"])
        else:
            engine.policy_engine.add_policy(Policy.model_validate(item))
    known = {identity.id for identity in engine.registry.list_identities()}
    for item in database.load_records("revocation"):
        if item["revoked"] and item["id"] in known:
            engine.registry.revoke(item["id"])


def evaluate(event: CallEvent) -> DecisionResponse:
    """Evaluate one API call, recording metrics and any risk card."""
    start = time.perf_counter()
    decision = engine.evaluate(event)
    metrics.record(decision=decision, latency_ms=(time.perf_counter() - start) * 1000)
    if decision.risk_card:
        risk_cards.append(decision.risk_card)
        remember("risk_card", decision.risk_card.id, decision.risk_card)
        if len(risk_cards) > MAX_RISK_CARDS:
            del risk_cards[:-MAX_RISK_CARDS]
    return decision
