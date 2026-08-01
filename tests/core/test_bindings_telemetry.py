from __future__ import annotations

import copy

import pytest

from rosetta.core import (
    A2A_CORE_EXTENSION_URI,
    ACTION_AGENT_DELEGATE,
    ACTION_TOOL_CALL,
    MCP_CORE_METADATA_KEY,
    PROFILE_AGENT_DELEGATION,
    PROFILE_TOOL,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    a2a_intent_extension,
    agent_card_supports_core,
    attach_a2a_receipt,
    attach_mcp_receipt,
    build_a2a_transaction,
    build_mcp_transaction,
    declare_agent_card_extension,
    extract_mcp_receipt,
    inject_a2a_intent,
    inject_mcp_intent,
    transaction_to_cloudevent,
    transaction_to_otel_attributes,
    validate_cloudevent,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import RosettaCoreRuntime


def _tool_manifest() -> ActionManifest:
    return ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "read_report",
        "Read report using read_file",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"status": "succeeded"},
    )


def test_mcp_binding_keeps_intent_separate_from_observed_request(core_subject, core_task) -> None:
    message = {
        "jsonrpc": "2.0",
        "id": "mcp-1",
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/reports/q2.pdf"}},
    }
    injected = inject_mcp_intent(message, _tool_manifest(), core_task)
    transaction = build_mcp_transaction(
        injected,
        subject=core_subject,
        task=core_task,
        enforcement_point_id="pep",
    )
    assert transaction.request.parameters["tool_name"] == "read_file"
    assert transaction.request.parameters["arguments"]["path"] == "/reports/q2.pdf"
    assert transaction.request.enforcement_point_id == "pep"
    assert injected["params"]["_meta"][MCP_CORE_METADATA_KEY]["taskId"] == core_task.task_id


def test_mcp_binding_rejects_manifest_tool_mismatch(core_subject, core_task) -> None:
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "delete_file", "arguments": {}},
    }
    manifest = _tool_manifest()
    injected = inject_mcp_intent(message, manifest)
    with pytest.raises(ValueError, match="does not declare"):
        build_mcp_transaction(
            injected,
            subject=core_subject,
            task=core_task,
            enforcement_point_id="pep",
        )


def test_mcp_receipt_supports_result_and_error(core_transaction) -> None:
    runtime = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=False, rule_id="deny"),))
    )
    runtime.evaluate(core_transaction)
    runtime.record_not_executed(core_transaction, observer_id="pep", reason="deny")
    error = attach_mcp_receipt(
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "denied"}},
        core_transaction,
    )
    assert extract_mcp_receipt(error)["transactionId"] == core_transaction.transaction_id
    result = attach_mcp_receipt(
        {"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
        core_transaction,
    )
    assert extract_mcp_receipt(result)["state"] == "failed"


def _a2a_manifest(recipient: IdentityRef) -> ActionManifest:
    return ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate_research",
        "Delegate research task to the remote agent",
        Reversibility.REVERSIBLE,
        ImpactClass.MEDIUM,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=(f"a2a:agent:{recipient.agent_id}",),
        expected_effect={"delegation_status": "accepted"},
    )


def test_a2a_extension_uses_uri_activation(core_subject, core_task) -> None:
    recipient = IdentityRef("remote", "research-agent", "e2", "r2")
    message = {
        "messageId": "msg-1",
        "contextId": "ctx-1",
        "role": "ROLE_USER",
        "parts": [{"text": "Research safety standards"}],
    }
    injected = inject_a2a_intent(message, _a2a_manifest(recipient), core_task)
    assert A2A_CORE_EXTENSION_URI in injected["extensions"]
    transaction = build_a2a_transaction(
        injected,
        subject=core_subject,
        recipient=recipient,
        enforcement_point_id="a2a-pep",
    )
    assert transaction.request.parameters["delegate_agent_id"] == "research-agent"
    receipt_message = attach_a2a_receipt(copy.deepcopy(injected), transaction)
    assert A2A_CORE_EXTENSION_URI in receipt_message["metadata"]


def test_agent_card_declares_core_without_changing_interfaces() -> None:
    card = {
        "name": "agent",
        "supportedInterfaces": [{"url": "https://agent.example/a2a", "protocolBinding": "JSONRPC"}],
        "capabilities": {},
    }
    result = declare_agent_card_extension(card, required=False)
    assert agent_card_supports_core(result)
    assert result["supportedInterfaces"] == card["supportedInterfaces"]


def test_a2a_intent_extension_is_structured(core_task) -> None:
    recipient = IdentityRef("remote", "agent", "e", "r")
    value = a2a_intent_extension(_a2a_manifest(recipient), core_task)
    assert value["taskId"] == core_task.task_id
    assert value["profile"] == PROFILE_AGENT_DELEGATION


def test_cloudevent_and_otel_mapping(core_transaction) -> None:
    event = transaction_to_cloudevent(core_transaction)
    valid, errors = validate_cloudevent(event)
    assert valid, errors
    attributes = transaction_to_otel_attributes(core_transaction)
    assert attributes["rosetta.transaction.id"] == core_transaction.transaction_id
    assert (
        attributes["rosetta.action.request.fingerprint"]
        == core_transaction.request.request_fingerprint
    )
    assert "rosetta.transaction.hash" in attributes


def test_cloudevent_validation_rejects_bad_specversion(core_transaction) -> None:
    event = transaction_to_cloudevent(core_transaction)
    event["specversion"] = "0.3"
    valid, errors = validate_cloudevent(event)
    assert not valid
    assert "unsupported_specversion" in errors
