"""Runtime policies that block one endpoint while its code is being fixed."""

from datetime import datetime, timezone

from agent.contracts import CallEvent, Identity, IdentityType, Policy, PolicyStatus
from agent.policy.engine import PolicyEngine
from agent.policy.models import PolicyAction


def test_policy_engine_virtual_patch_block():
    """Verify that PolicyEngine correctly evaluates virtual_patch rules matching endpoints and methods."""
    engine = PolicyEngine(policies=[])
    vp_policy = Policy(
        id="vp-test-01",
        name="Virtual Patch: Block User Infiltration",
        description="Mitigates BOLA on user profile endpoint",
        rule_type="virtual_patch",
        parameters={
            "target_pattern": "/api/v1/users/*",
            "target_method": "GET",
            "action": "block",
        },
        version=1,
        status=PolicyStatus.ACTIVE,
    )
    engine.add_policy(vp_policy)

    identity = Identity(
        id="caller-1",
        type=IdentityType.HUMAN,
        tenant_id="tenant-a",
        auth_strength=0.9,
    )

    # 1. Matching path and method
    matching_event = CallEvent(
        id="call-1",
        identity_id="caller-1",
        identity_type=IdentityType.HUMAN,
        timestamp=datetime.now(timezone.utc),
        endpoint="/api/v1/users/999",
        method="GET",
    )
    evals = engine.evaluate(event=matching_event, identity=identity, trust_score=100.0, graph_result=None)
    action = engine.final_action(evals)
    assert action == PolicyAction.BLOCK
    assert any(e.matched and e.policy_id == "vp-test-01" for e in evals)

    # 2. Non-matching endpoint
    other_endpoint_event = CallEvent(
        id="call-2",
        identity_id="caller-1",
        identity_type=IdentityType.HUMAN,
        timestamp=datetime.now(timezone.utc),
        endpoint="/api/v1/catalog/items",
        method="GET",
    )
    evals2 = engine.evaluate(event=other_endpoint_event, identity=identity, trust_score=100.0, graph_result=None)
    assert engine.final_action(evals2) == PolicyAction.ALLOW

    # 3. Non-matching method
    other_method_event = CallEvent(
        id="call-3",
        identity_id="caller-1",
        identity_type=IdentityType.HUMAN,
        timestamp=datetime.now(timezone.utc),
        endpoint="/api/v1/users/999",
        method="DELETE",
    )
    evals3 = engine.evaluate(event=other_method_event, identity=identity, trust_score=100.0, graph_result=None)
    assert engine.final_action(evals3) == PolicyAction.ALLOW


def test_policy_engine_virtual_patch_cross_tenant_condition():
    """Verify virtual patch evaluation with cross_tenant_object condition constraint."""
    engine = PolicyEngine(policies=[])
    vp_policy = Policy(
        id="vp-cross-tenant-01",
        name="Virtual Patch: BOLA Cross-Tenant Boundary",
        description="Blocks foreign tenant access",
        rule_type="virtual_patch",
        parameters={
            "target_pattern": "/api/v1/documents/*",
            "target_method": "*",
            "action": "block",
            "policy_condition": {"require_tenant_match": True},
        },
        version=1,
        status=PolicyStatus.ACTIVE,
    )
    engine.add_policy(vp_policy)

    home_identity = Identity(
        id="caller-home",
        type=IdentityType.AGENT,
        tenant_id="tenant-alpha",
        auth_strength=0.9,
    )

    # Same tenant request -> ALLOW
    same_tenant_call = CallEvent(
        id="call-same",
        identity_id="caller-home",
        identity_type=IdentityType.AGENT,
        timestamp=datetime.now(timezone.utc),
        endpoint="/api/v1/documents/doc-123",
        method="GET",
        tenant_id="tenant-alpha",
    )
    evals = engine.evaluate(event=same_tenant_call, identity=home_identity, trust_score=100.0, graph_result=None)
    assert engine.final_action(evals) == PolicyAction.ALLOW

    # Cross tenant request -> BLOCK
    cross_tenant_call = CallEvent(
        id="call-cross",
        identity_id="caller-home",
        identity_type=IdentityType.AGENT,
        timestamp=datetime.now(timezone.utc),
        endpoint="/api/v1/documents/doc-999",
        method="GET",
        tenant_id="tenant-beta",
    )
    evals_cross = engine.evaluate(event=cross_tenant_call, identity=home_identity, trust_score=100.0, graph_result=None)
    assert engine.final_action(evals_cross) == PolicyAction.BLOCK
