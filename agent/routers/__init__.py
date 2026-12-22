"""HTTP routers, one module per area of the API."""

from agent.routers import (
    demo,
    jobs,
    notifications,
    pentest,
    policy_gate,
    remediation,
    repositories,
    runtime,
    sandbox,
    scans,
    vault,
    webhooks,
)

ALL_ROUTERS = [
    module.router
    for module in (
        runtime, demo, pentest, repositories, scans, remediation, jobs,
        webhooks, notifications, policy_gate, sandbox, vault,
    )
]
