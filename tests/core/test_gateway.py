from __future__ import annotations

from rosetta.core import (
    ACTION_TOOL_CALL,
    MCP_CORE_METADATA_KEY,
    PROFILE_TOOL,
    ActionManifest,
    EffectStatus,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    inject_mcp_intent,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.gateway import MCPCoreReferenceMonitor
from rosetta.core.runtime import DeploymentMode, RosettaCoreRuntime


def _message(tool: str = "read_file"):
    manifest = ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "test",
        f"Invoke {tool}",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=(f"mcp:tool:{tool}",),
        expected_effect={"status": "succeeded"},
    )
    task = TaskContext("task", "trace", "test")
    message = {
        "jsonrpc": "2.0",
        "id": "request-1",
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"path": "/tmp/x"}},
    }
    return inject_mcp_intent(message, manifest, task)


def _subject():
    return IdentityRef("principal", "agent", "execution", "runtime")


def test_gateway_blocks_before_forwarding_and_emits_receipt() -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()), mode=DeploymentMode.ENFORCE)
    monitor = MCPCoreReferenceMonitor(runtime, subject=_subject(), strict_extension=True)
    outcome = monitor.evaluate_request(_message())
    assert not outcome.should_forward
    response = monitor.denied_response("request-1", outcome)
    receipt = response["error"]["data"][MCP_CORE_METADATA_KEY]
    assert receipt["state"] == "failed"
    assert receipt["effectReceipt"]["status"] == EffectStatus.NOT_EXECUTED.value


def test_gateway_tracks_response_and_attaches_effect_receipt() -> None:
    authorizer = StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    runtime = RosettaCoreRuntime(authorizer)
    monitor = MCPCoreReferenceMonitor(runtime, subject=_subject(), strict_extension=True)
    outcome = monitor.evaluate_request(_message())
    assert outcome.should_forward
    response = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "request-1",
            "result": {
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {"status": "ok"},
                "isError": False,
            },
        }
    )
    receipt = response["result"]["_meta"][MCP_CORE_METADATA_KEY]
    assert receipt["state"] == "executed"
    assert receipt["effectReceipt"]["within_authority"] is True


def test_shadow_mode_forwards_policy_denial_and_records_nonconformance() -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()), mode=DeploymentMode.SHADOW)
    monitor = MCPCoreReferenceMonitor(runtime, subject=_subject(), strict_extension=True)
    outcome = monitor.evaluate_request(_message())
    assert outcome.should_forward and outcome.would_block
    response = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "request-1",
            "result": {"content": [], "isError": False},
        }
    )
    receipt = response["result"]["_meta"][MCP_CORE_METADATA_KEY]["effectReceipt"]
    assert receipt["within_authority"] is False
    assert "EXECUTION_WITHOUT_ALLOW_DECISION" in receipt["actual_effect"]["containment_reasons"]


def test_gateway_fallback_is_high_risk_and_deny_by_default() -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()))
    monitor = MCPCoreReferenceMonitor(runtime, subject=_subject(), strict_extension=False)
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "unknown_tool", "arguments": {}},
    }
    outcome = monitor.evaluate_request(message)
    assert outcome.would_block
    assert outcome.transaction.manifest.impact.value == "high"
