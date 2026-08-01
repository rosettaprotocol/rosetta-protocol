from __future__ import annotations

from rosetta.core import (
    A2A_CORE_EXTENSION_URI,
    ACTION_AGENT_DELEGATE,
    PROFILE_AGENT_DELEGATION,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    inject_a2a_intent,
)
from rosetta.core.a2a_gateway import A2ACoreReferenceMonitor
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import RosettaCoreRuntime


def _request(recipient: IdentityRef) -> dict:
    manifest = ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate_research",
        "Delegate research task",
        Reversibility.REVERSIBLE,
        ImpactClass.MEDIUM,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=(f"a2a:agent:{recipient.agent_id}",),
        expected_effect={"delegation_status": "accepted"},
    )
    task = TaskContext("task-a2a", "trace-a2a", "research")
    message = inject_a2a_intent(
        {
            "messageId": "message-1",
            "contextId": "context-1",
            "role": "ROLE_USER",
            "parts": [{"text": "Research the protocol"}],
        },
        manifest,
        task,
    )
    return {
        "jsonrpc": "2.0",
        "id": "rpc-1",
        "method": "SendMessage",
        "params": {"message": message},
    }


def _monitor(subject, recipient, *, allow: bool) -> A2ACoreReferenceMonitor:
    runtime = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=allow, rule_id="rule"),))
    )
    return A2ACoreReferenceMonitor(runtime, subject=subject, recipient=recipient)


def test_a2a_gateway_enforces_before_forward(core_subject) -> None:
    recipient = IdentityRef("remote", "research-agent", "execution-2", "runtime-2")
    monitor = _monitor(core_subject, recipient, allow=False)
    outcome = monitor.evaluate_request(
        _request(recipient),
        activated_extensions=(A2A_CORE_EXTENSION_URI,),
    )
    assert not outcome.should_forward
    response = monitor.denied_response("rpc-1", outcome)
    detail = response["error"]["data"][-1]
    assert detail["metadata"][A2A_CORE_EXTENSION_URI]["effectReceipt"]["status"] == "not_executed"


def test_a2a_gateway_records_effect_and_attaches_receipt(core_subject) -> None:
    recipient = IdentityRef("remote", "research-agent", "execution-2", "runtime-2")
    monitor = _monitor(core_subject, recipient, allow=True)
    outcome = monitor.evaluate_request(
        _request(recipient),
        activated_extensions=(A2A_CORE_EXTENSION_URI,),
    )
    assert outcome.should_forward
    response = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "rpc-1",
            "result": {
                "task": {
                    "id": "remote-task",
                    "status": {"state": "TASK_STATE_SUBMITTED"},
                }
            },
        }
    )
    receipt = response["result"]["task"]["metadata"][A2A_CORE_EXTENSION_URI]
    assert receipt["effectReceipt"]["status"] == "succeeded"
    assert receipt["state"] == "executed"


def test_a2a_gateway_requires_extension_activation(core_subject) -> None:
    recipient = IdentityRef("remote", "research-agent", "execution-2", "runtime-2")
    monitor = _monitor(core_subject, recipient, allow=True)
    try:
        monitor.evaluate_request(_request(recipient), activated_extensions=())
    except ValueError as exc:
        assert "does not activate" in str(exc)
    else:
        raise AssertionError("missing extension activation was accepted")
