"""Process-wide runtime state shared by the API routers.

Everything here lives in memory and is lost on restart. Scan results are the
exception: they are stored in SQLite through ``agent.db``.
"""

from __future__ import annotations

import time
from typing import Any

from agent.agents import ThreatHunter
from agent.contracts import CallEvent, DecisionResponse
from agent.main import create_demo_engine
from agent.mock_data import MockDataStore
from agent.notifications.dispatcher import NotificationDispatcher
from agent.pentest import PentestOrchestrator
from agent.policy_recommendations import PolicyRecommendationService
from agent.scanner.repo_scanner import RepoScanner

MAX_RISK_CARDS = 1000

engine, metrics = create_demo_engine()
data = MockDataStore()
threat_hunter = ThreatHunter()
recommendation_service = PolicyRecommendationService()
scanner = RepoScanner()

risk_cards: list[Any] = []
investigations: dict[str, Any] = {}
recommendations: dict[str, Any] = {}
pentest_orchestrators: dict[str, PentestOrchestrator] = {}

_notifier: NotificationDispatcher | None = None


def get_notifier() -> NotificationDispatcher:
    """Return the notification dispatcher, creating it on first use."""
    global _notifier
    if _notifier is None:
        _notifier = NotificationDispatcher()
    return _notifier


def evaluate(event: CallEvent) -> DecisionResponse:
    """Evaluate one API call, recording metrics and any risk card."""
    start = time.perf_counter()
    decision = engine.evaluate(event)
    metrics.record(decision=decision, latency_ms=(time.perf_counter() - start) * 1000)
    if decision.risk_card:
        risk_cards.append(decision.risk_card)
        if len(risk_cards) > MAX_RISK_CARDS:
            del risk_cards[:-MAX_RISK_CARDS]
    return decision
