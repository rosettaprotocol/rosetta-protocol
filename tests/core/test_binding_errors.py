from __future__ import annotations

import copy

import pytest

from rosetta.adapters import MCPToolCall
from rosetta.core import (
    ACTION_AGENT_DELEGATE,
    ACTION_TOOL_CALL,
    MCP_CORE_METADATA_KEY,
    PROFILE_AGENT_DELEGATION,
    PROFILE_TOOL,
    A2ABindingError,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    MCPBindingError,
    Reversibility,
    TaskContext,
    a2a_intent_extension,
    attach_a2a_receipt,
    attach_mcp_receipt,
    build_a2a_transaction,
    build_mcp_transaction,
    extract_mcp_receipt,
    inject_a2a_intent,
    inject_mcp_intent,
    manifest_from_mcp_metadata,
    mcp_intent_metadata,
    tool_capability_metadata,
)


def _tool_manifest() -> ActionManifest:
    return ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "purpose",
        "Invoke read_file",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"status": "succeeded"},
    )


def _a2a_manifest(recipient: IdentityRef) -> ActionManifest:
    return ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate",
        "Delegate task",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=(f"a2a:agent:{recipient.agent_id}",),
        expected_effect={"delegation_status": "accepted"},
    )


def test_mcp_binding_rejects_malformed_metadata(core_subject, core_task) -> None:
    base = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}},
    }
    with pytest.raises(MCPBindingError, match="does not carry"):
        build_mcp_transaction(
            base,
            subject=core_subject,
            task=core_task,
            enforcement_point_id="pep",
        )
    assert (
        build_mcp_transaction(
            base,
            subject=core_subject,
            task=core_task,
            enforcement_point_id="pep",
            strict_extension=False,
        ).manifest.impact
        == ImpactClass.HIGH
    )
    malformed = copy.deepcopy(base)
    malformed["params"]["_meta"] = {MCP_CORE_METADATA_KEY: "not-object"}
    with pytest.raises(MCPBindingError, match="must be an object"):
        build_mcp_transaction(
            malformed,
            subject=core_subject,
            task=core_task,
            enforcement_point_id="pep",
        )
    with pytest.raises(MCPBindingError, match="not an MCP"):
        build_mcp_transaction(
            {"jsonrpc": "2.0", "method": "ping"},
            subject=core_subject,
            task=core_task,
            enforcement_point_id="pep",
        )


def test_mcp_metadata_field_validation() -> None:
    call = MCPToolCall("tools/call", "read_file", {}, 1, {})
    valid = mcp_intent_metadata(_tool_manifest())
    cases = [
        ({**valid, "unexpected": True}, "unexpected"),
        ({**valid, "profile": "https://example.org/other"}, "must use"),
        ({**valid, "purpose": ""}, "non-empty"),
        ({**valid, "reversibility": "invalid"}, "invalid value"),
        ({**valid, "expectedResources": ["mcp:tool:other"]}, "does not declare"),
        ({**valid, "dataClasses": "not-array"}, "array of strings"),
        ({**valid, "expectedEffect": []}, "must be an object"),
    ]
    for metadata, match in cases:
        with pytest.raises(MCPBindingError, match=match):
            manifest_from_mcp_metadata(metadata, call)
    with pytest.raises(MCPBindingError, match="requires the tool"):
        mcp_intent_metadata(_a2a_manifest(IdentityRef("p", "a", "e", "r")))


def test_mcp_injection_and_receipt_errors(core_transaction) -> None:
    with pytest.raises(MCPBindingError, match="not an MCP"):
        inject_mcp_intent({"jsonrpc": "2.0", "method": "ping"}, _tool_manifest())
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}, "_meta": []},
    }
    with pytest.raises(MCPBindingError, match="_meta"):
        inject_mcp_intent(message, _tool_manifest())
    with pytest.raises(MCPBindingError, match=r"result\._meta"):
        attach_mcp_receipt({"result": {"_meta": []}}, core_transaction)
    with pytest.raises(MCPBindingError, match=r"error\.data"):
        attach_mcp_receipt({"error": {"data": []}}, core_transaction)
    with pytest.raises(MCPBindingError, match="result or error"):
        attach_mcp_receipt({}, core_transaction)
    assert extract_mcp_receipt({"result": {}}) is None
    with pytest.raises(MCPBindingError, match="receipt metadata"):
        extract_mcp_receipt({"result": {"_meta": {MCP_CORE_METADATA_KEY: []}}})
    with pytest.raises(MCPBindingError, match="error receipt"):
        extract_mcp_receipt({"error": {"data": {MCP_CORE_METADATA_KEY: []}}})
    assert tool_capability_metadata(required=True)["required"] is True


def test_a2a_binding_errors_and_fallback(core_subject) -> None:
    recipient = IdentityRef("remote", "agent", "e2", "r2")
    bare = {
        "messageId": "message",
        "role": "ROLE_USER",
        "parts": [{"text": "research"}],
    }
    with pytest.raises(A2ABindingError, match="does not carry"):
        build_a2a_transaction(
            bare,
            subject=core_subject,
            recipient=recipient,
            enforcement_point_id="pep",
        )
    fallback = build_a2a_transaction(
        bare,
        subject=core_subject,
        recipient=recipient,
        enforcement_point_id="pep",
        strict_extension=False,
    )
    assert fallback.manifest.impact == ImpactClass.HIGH

    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {
            "message": inject_a2a_intent(bare, _a2a_manifest(recipient), TaskContext("t", "x", "p"))
        },
    }
    bad = copy.deepcopy(request)
    bad["params"]["message"]["extensions"] = "bad"
    with pytest.raises(A2ABindingError, match="array"):
        build_a2a_transaction(
            bad,
            subject=core_subject,
            recipient=recipient,
            enforcement_point_id="pep",
        )
    bad = copy.deepcopy(request)
    bad["params"]["message"]["metadata"] = []
    with pytest.raises(A2ABindingError, match="metadata"):
        build_a2a_transaction(
            bad,
            subject=core_subject,
            recipient=recipient,
            enforcement_point_id="pep",
        )
    bad = copy.deepcopy(request)
    bad["params"]["message"]["parts"] = []
    with pytest.raises(A2ABindingError, match="parts"):
        build_a2a_transaction(
            bad,
            subject=core_subject,
            recipient=recipient,
            enforcement_point_id="pep",
        )


def test_a2a_extension_and_receipt_error_paths(core_transaction) -> None:
    recipient = IdentityRef("remote", "agent", "e2", "r2")
    with pytest.raises(A2ABindingError, match="requires the agent"):
        a2a_intent_extension(_tool_manifest(), TaskContext("t", "x", "p"))
    with pytest.raises(A2ABindingError, match="extensions"):
        inject_a2a_intent(
            {"messageId": "m", "role": "ROLE_USER", "parts": [], "extensions": {}},
            _a2a_manifest(recipient),
            TaskContext("t", "x", "p"),
        )
    with pytest.raises(A2ABindingError, match="metadata"):
        inject_a2a_intent(
            {"messageId": "m", "role": "ROLE_USER", "parts": [], "metadata": []},
            _a2a_manifest(recipient),
            TaskContext("t", "x", "p"),
        )
    with pytest.raises(A2ABindingError, match=r"error\.data"):
        attach_a2a_receipt({"jsonrpc": "2.0", "error": {"data": {}}}, core_transaction)
    with pytest.raises(A2ABindingError, match="metadata"):
        attach_a2a_receipt({"metadata": []}, core_transaction)
