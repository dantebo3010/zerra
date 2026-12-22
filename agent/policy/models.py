from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PolicyAction(str, Enum):
    ALLOW = "allow"
    STEP_UP = "step_up"
    BLOCK = "block"


class PolicyEvaluation(BaseModel):
    policy_id: str
    policy_name: str
    matched: bool
    action: PolicyAction
    reason: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    evaluated_at: datetime
