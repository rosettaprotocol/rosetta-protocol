"""Run one complete Rosetta Core authorization/decision/effect lifecycle."""

from __future__ import annotations

import json

from rosetta.core import (
    ACTION_TOOL_CALL,
    PROFILE_TOOL,
    ActionManifest,
    ActionRequest,
    EffectStatus,
    IdentityRef,
    ImpactClass,
    Reversibility,
    RosettaCoreRuntime,
    SafetyTransaction,
    StaticAuthorizationRule,
    StaticRuleAuthorizer,
    TaskContext,
)


def main() -> None:
    subject = IdentityRef(
        "example-principal",
        "report-agent",
        "execution-001",
        "example-runtime",
        "spiffe://example.org/agent/report-agent",
    )
    task = TaskContext("task-001", "trace-001", "read an approved report")
    manifest = ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "read_report",
        "Read an approved report with read_file",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"tool_name": "read_file", "status": "succeeded"},
    )
    request = ActionRequest(
        manifest.manifest_id,
        subject,
        task,
        manifest.profile,
        manifest.action_type,
        "mcp:tool:read_file",
        {"tool_name": "read_file", "arguments": {"path": "/reports/q2.pdf"}},
        "example-enforcement-point",
        requested_effect=manifest.expected_effect,
        request_id="request-001",
    )
    transaction = SafetyTransaction(subject, task, manifest)
    transaction.attach_request(request)

    authorizer = StaticRuleAuthorizer(
        (
            StaticAuthorizationRule(
                resource_patterns=("mcp:tool:read_file",),
                authorized=True,
                rule_id="approved-read-only-tool",
            ),
        )
    )
    runtime = RosettaCoreRuntime(authorizer)
    outcome = runtime.evaluate(transaction)
    if outcome.should_forward:
        runtime.record_effect(
            transaction,
            status=EffectStatus.SUCCEEDED,
            observer_id="example-tool-runtime",
            actual_effect={"tool_name": "read_file", "status": "succeeded"},
        )
    else:
        runtime.record_not_executed(
            transaction,
            observer_id="example-enforcement-point",
            reason="policy denied forwarding",
        )
    print(json.dumps(transaction.to_dict(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
