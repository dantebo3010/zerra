"""Structured, local policies. Inputs are already parsed; no NLP is involved."""

from datetime import datetime, timezone
from fnmatch import fnmatchcase

from agent.contracts import CallEvent, Identity, IdentityType, Policy, PolicyStatus
from agent.graph import GraphScoreResult

from .models import PolicyAction, PolicyEvaluation


def default_policies() -> list[Policy]:
    active = PolicyStatus.ACTIVE
    return [
        Policy(id="identity-revocation", name="Identity revocation", description="Block revoked identities", rule_type="identity_revoked", parameters={}, version=1, status=active),
        Policy(id="agent-scope-contract", name="Agent scope contract", description="Block out-of-scope agent calls", rule_type="agent_scope_contract", parameters={}, version=1, status=active),
        Policy(id="trust-score-threshold", name="Trust score threshold", description="Escalate low trust", rule_type="trust_score_threshold", parameters={"step_up_below": 70, "block_below": 40}, version=1, status=active),
        Policy(id="novel-object-rate", name="Novel object rate", description="Escalate broad object access", rule_type="novel_object_rate", parameters={"max_distinct_novel_objects": 5, "window_seconds": 60, "action": "step_up"}, version=1, status=active),
        Policy(id="cross-tenant-access", name="Cross tenant access", description="Block cross-tenant object access", rule_type="cross_tenant_access", parameters={"action": "block"}, version=1, status=active),
    ]


class PolicyEngine:
    def __init__(self, policies: list[Policy] | None = None) -> None:
        self._policies = list(default_policies() if policies is None else policies)

    def add_policy(self, policy: Policy) -> None:
        """Add a policy, or replace the one with the same ID."""
        self.remove_policy(policy.id)
        self._policies.append(policy)

    def remove_policy(self, policy_id: str) -> bool:
        initial_len = len(self._policies)
        self._policies = [p for p in self._policies if p.id != policy_id]
        return len(self._policies) < initial_len

    def list_policies(self, status: PolicyStatus | None = None) -> list[Policy]:
        return [policy for policy in self._policies if status is None or policy.status is status]

    def evaluate(self, *, event: CallEvent, identity: Identity, trust_score: float,
                 graph_result: GraphScoreResult | None) -> list[PolicyEvaluation]:
        return [self._evaluate_one(policy, event, identity, trust_score, graph_result)
                for policy in self._policies if policy.status is PolicyStatus.ACTIVE]

    def final_action(self, evaluations: list[PolicyEvaluation]) -> PolicyAction:
        matched = [item.action for item in evaluations if item.matched]
        return PolicyAction.BLOCK if PolicyAction.BLOCK in matched else PolicyAction.STEP_UP if PolicyAction.STEP_UP in matched else PolicyAction.ALLOW

    def _evaluate_one(self, policy: Policy, event: CallEvent, identity: Identity, trust_score: float,
                      graph_result: GraphScoreResult | None) -> PolicyEvaluation:
        action, matched, reason, evidence = PolicyAction.ALLOW, False, "rule did not match", {}
        if policy.rule_type == "identity_revoked":
            matched, action, reason = identity.is_revoked, PolicyAction.BLOCK, "identity is revoked"
        elif policy.rule_type == "agent_scope_contract":
            agent = identity.type in {IdentityType.AGENT, IdentityType.MCP_SERVER}
            allowed = bool(identity.scope_contract) and any(fnmatchcase(event.endpoint, pattern) for pattern in identity.scope_contract)
            matched, action, reason = agent and not allowed, PolicyAction.BLOCK, "agent endpoint is outside scope contract"
        elif policy.rule_type == "trust_score_threshold":
            block, step = float(policy.parameters.get("block_below", 40)), float(policy.parameters.get("step_up_below", 70))
            matched, action = trust_score < step, PolicyAction.BLOCK if trust_score < block else PolicyAction.STEP_UP
            reason, evidence = f"trust score {trust_score:.2f} below threshold", {"trust_score": trust_score}
        elif policy.rule_type == "novel_object_rate" and graph_result is not None:
            fanout = next((factor.get("fan_out") for factor in graph_result.factors if "fan_out" in factor), 0)
            maximum = int(policy.parameters.get("max_distinct_novel_objects", 5))
            matched, action, reason, evidence = fanout > maximum, PolicyAction(policy.parameters.get("action", "step_up")), f"{fanout} novel objects exceeds {maximum}", {"fan_out": fanout}
        elif policy.rule_type == "cross_tenant_access":
            matched = bool(event.tenant_id and identity.tenant_id and event.tenant_id != identity.tenant_id)
            action, reason, evidence = PolicyAction(policy.parameters.get("action", "block")), "cross-tenant target access", {"target_tenant": event.tenant_id, "home_tenant": identity.tenant_id}
        elif policy.rule_type in {"virtual_patch", "virtual_patch_block", "virtual_patch_step_up"}:
            pattern = str(policy.parameters.get("target_pattern", "*"))
            method_target = str(policy.parameters.get("target_method", "*")).upper()
            path_matched = fnmatchcase(event.endpoint, pattern)
            method_matched = (method_target == "*" or event.method.upper() == method_target)
            
            # Check optional conditions like cross-tenant constraint
            cond = policy.parameters.get("policy_condition") or {}
            cond_matched = True
            if cond.get("require_tenant_match") or cond.get("check") == "cross_tenant_object":
                cond_matched = bool(event.tenant_id and identity.tenant_id and event.tenant_id != identity.tenant_id)

            if path_matched and method_matched and cond_matched:
                matched = True
                act_str = str(policy.parameters.get("action", "block")).lower()
                action = PolicyAction.BLOCK if act_str == "block" else PolicyAction.STEP_UP if act_str == "step_up" else PolicyAction.ALLOW
                reason = f"Inline virtual patch '{policy.name}' matched {event.method} {event.endpoint}"
                evidence = {
                    "target_pattern": pattern,
                    "target_method": method_target,
                    "action": act_str,
                    "virtual_patch_id": policy.id,
                }
        return PolicyEvaluation(policy_id=policy.id, policy_name=policy.name, matched=matched, action=action,
                                reason=reason if matched else "rule did not match", evidence=evidence if matched else {},
                                evaluated_at=datetime.now(timezone.utc))
