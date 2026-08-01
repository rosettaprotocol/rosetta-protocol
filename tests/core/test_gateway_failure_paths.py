from __future__ import annotations

from email.message import Message

import pytest

from rosetta.core import (
    A2A_CORE_EXTENSION_URI,
    ACTION_AGENT_DELEGATE,
    ACTION_TOOL_CALL,
    PROFILE_AGENT_DELEGATION,
    PROFILE_TOOL,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    inject_a2a_intent,
    inject_mcp_intent,
)
from rosetta.core.a2a_gateway import (
    A2ACoreReferenceMonitor,
    A2ADuplicateRequestError,
    A2APendingCapacityError,
    A2AUpstreamResponseTooLarge,
    PendingDelegation,
    _activated_extensions,
    _delegation_effect,
)
from rosetta.core.a2a_gateway import (
    _read_bounded as read_a2a_bounded,
)
from rosetta.core.a2a_gateway import (
    create_server as create_a2a_server,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.gateway import (
    DuplicateRequestError,
    MCPCoreReferenceMonitor,
    PendingCapacityError,
    PendingCoreRequest,
    UpstreamResponseTooLarge,
    _task_context,
)
from rosetta.core.gateway import (
    _read_bounded as read_mcp_bounded,
)
from rosetta.core.gateway import (
    create_server as create_mcp_server,
)
from rosetta.core.runtime import InMemoryTransactionStore, RosettaCoreRuntime


def _subject() -> IdentityRef:
    return IdentityRef("principal", "agent", "execution", "runtime")


def _recipient() -> IdentityRef:
    return IdentityRef("remote", "remote-agent", "remote-execution", "remote-runtime")


def _allow_runtime() -> RosettaCoreRuntime:
    return RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),)),
        store=InMemoryTransactionStore(),
    )


def _mcp_message(request_id: str = "mcp-1") -> dict:
    manifest = ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "read",
        "Read an approved report",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"status": "succeeded"},
    )
    return inject_mcp_intent(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/tmp/x"}},
        },
        manifest,
        TaskContext(f"task:{request_id}", f"trace:{request_id}", "read"),
    )


def _a2a_request(request_id: str = "a2a-1") -> dict:
    recipient = _recipient()
    manifest = ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate",
        "Delegate an approved research task",
        Reversibility.REVERSIBLE,
        ImpactClass.MEDIUM,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=(f"a2a:agent:{recipient.agent_id}",),
        expected_effect={"delegation_status": "accepted"},
    )
    message = inject_a2a_intent(
        {
            "messageId": f"message:{request_id}",
            "contextId": f"context:{request_id}",
            "role": "ROLE_USER",
            "parts": [{"text": "Research the protocol"}],
        },
        manifest,
        TaskContext(f"task:{request_id}", f"trace:{request_id}", "research"),
    )
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "SendMessage",
        "params": {"message": message},
    }


@pytest.mark.parametrize("ttl,max_pending", [(0, 1), (1, 0), (-1, 1)])
def test_mcp_monitor_rejects_invalid_pending_configuration(ttl: float, max_pending: int) -> None:
    with pytest.raises(ValueError):
        MCPCoreReferenceMonitor(
            _allow_runtime(),
            subject=_subject(),
            pending_ttl_s=ttl,
            max_pending=max_pending,
        )


@pytest.mark.parametrize("ttl,max_pending", [(0, 1), (1, 0), (-1, 1)])
def test_a2a_monitor_rejects_invalid_pending_configuration(ttl: float, max_pending: int) -> None:
    with pytest.raises(ValueError):
        A2ACoreReferenceMonitor(
            _allow_runtime(),
            subject=_subject(),
            recipient=_recipient(),
            pending_ttl_s=ttl,
            max_pending=max_pending,
        )


def test_mcp_monitor_duplicate_capacity_discard_and_non_tool_paths() -> None:
    monitor = MCPCoreReferenceMonitor(_allow_runtime(), subject=_subject(), max_pending=1)
    assert monitor.evaluate_request({"jsonrpc": "2.0", "id": 1, "method": "ping"}) is None
    monitor.evaluate_request(_mcp_message("one"))
    with pytest.raises(DuplicateRequestError):
        monitor.evaluate_request(_mcp_message("one"))
    with pytest.raises(PendingCapacityError):
        monitor.evaluate_request(_mcp_message("two"))
    monitor.discard_pending("one")
    assert monitor.observe_response({"jsonrpc": "2.0", "id": "one", "result": {}}) == {
        "jsonrpc": "2.0",
        "id": "one",
        "result": {},
    }


def test_a2a_monitor_duplicate_capacity_and_passthrough_paths() -> None:
    monitor = A2ACoreReferenceMonitor(
        _allow_runtime(), subject=_subject(), recipient=_recipient(), max_pending=1
    )
    assert (
        monitor.evaluate_request(
            {"jsonrpc": "2.0", "id": 1, "method": "GetTask"},
            activated_extensions=(),
        )
        is None
    )
    monitor.evaluate_request(_a2a_request("one"), activated_extensions=(A2A_CORE_EXTENSION_URI,))
    with pytest.raises(A2ADuplicateRequestError):
        monitor.evaluate_request(
            _a2a_request("one"), activated_extensions=(A2A_CORE_EXTENSION_URI,)
        )
    with pytest.raises(A2APendingCapacityError):
        monitor.evaluate_request(
            _a2a_request("two"), activated_extensions=(A2A_CORE_EXTENSION_URI,)
        )
    untouched = {"jsonrpc": "2.0", "id": "missing", "result": {"message": {}}}
    assert monitor.observe_response(untouched) == untouched


@pytest.mark.parametrize(
    "payload,match",
    [
        ({"jsonrpc": "1.0", "id": 1, "method": "SendMessage"}, "jsonrpc 2.0"),
        ({"jsonrpc": "2.0", "id": None, "method": "SendMessage"}, "non-null"),
        ({"jsonrpc": "2.0", "id": True, "method": "SendMessage"}, "non-null"),
    ],
)
def test_a2a_monitor_rejects_invalid_jsonrpc_envelope(payload: dict, match: str) -> None:
    monitor = A2ACoreReferenceMonitor(
        _allow_runtime(), subject=_subject(), recipient=_recipient(), strict_extension=False
    )
    with pytest.raises(ValueError, match=match):
        monitor.evaluate_request(payload, activated_extensions=())


def test_mcp_transport_failure_and_error_results_are_recorded() -> None:
    store = InMemoryTransactionStore()
    runtime = _allow_runtime()
    runtime.store = store
    monitor = MCPCoreReferenceMonitor(runtime, subject=_subject())
    outcome = monitor.evaluate_request(_mcp_message("transport"))
    monitor.observe_transport_failure("transport", "x" * 1000)
    restored = store.get(outcome.transaction.transaction_id)
    assert restored is not None and restored.effect is not None
    assert restored.effect.status.value == "failed"
    assert len(restored.effect.actual_effect["summary"]) == 512

    outcome = monitor.evaluate_request(_mcp_message("tool-error"))
    response = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "tool-error",
            "result": {
                "content": [],
                "structuredContent": ["unexpected", "shape"],
                "isError": True,
            },
        }
    )
    assert response["result"]["_meta"]["org.rosettaprotocol/core"]["state"] == "failed"
    restored = store.get(outcome.transaction.transaction_id)
    assert restored is not None and restored.effect is not None
    assert restored.effect.actual_effect["structured_type"] == "list"


def test_pending_timeouts_record_unknown_effects() -> None:
    mcp_store = InMemoryTransactionStore()
    mcp_runtime = _allow_runtime()
    mcp_runtime.store = mcp_store
    mcp = MCPCoreReferenceMonitor(mcp_runtime, subject=_subject(), pending_ttl_s=1, max_pending=2)
    mcp_outcome = mcp.evaluate_request(_mcp_message("timeout-mcp"))
    mcp._pending["timeout-mcp"] = PendingCoreRequest(mcp_outcome.transaction, 0.0)
    mcp.observe_transport_failure("unrelated", "none")
    restored = mcp_store.get(mcp_outcome.transaction.transaction_id)
    assert restored is not None and restored.effect is not None
    assert restored.effect.status.value == "unknown"

    a2a_store = InMemoryTransactionStore()
    a2a_runtime = _allow_runtime()
    a2a_runtime.store = a2a_store
    a2a = A2ACoreReferenceMonitor(
        a2a_runtime,
        subject=_subject(),
        recipient=_recipient(),
        pending_ttl_s=1,
        max_pending=2,
    )
    a2a_outcome = a2a.evaluate_request(
        _a2a_request("timeout-a2a"), activated_extensions=(A2A_CORE_EXTENSION_URI,)
    )
    a2a._pending["timeout-a2a"] = PendingDelegation(a2a_outcome.transaction, 0.0)
    a2a.observe_transport_failure("unrelated", "none")
    restored = a2a_store.get(a2a_outcome.transaction.transaction_id)
    assert restored is not None and restored.effect is not None
    assert restored.effect.status.value == "unknown"


def test_a2a_response_effect_classification_and_transport_failure() -> None:
    assert _delegation_effect({"error": {"code": 7}})[0].value == "failed"
    assert _delegation_effect({"result": []})[0].value == "unknown"
    assert (
        _delegation_effect({"result": {"message": {"messageId": "m"}}})[1]["delegation_status"]
        == "message_returned"
    )
    assert _delegation_effect({"result": {}})[0].value == "unknown"

    store = InMemoryTransactionStore()
    runtime = _allow_runtime()
    runtime.store = store
    monitor = A2ACoreReferenceMonitor(runtime, subject=_subject(), recipient=_recipient())
    outcome = monitor.evaluate_request(
        _a2a_request("transport"), activated_extensions=(A2A_CORE_EXTENSION_URI,)
    )
    monitor.observe_transport_failure("transport", "network unavailable")
    restored = store.get(outcome.transaction.transaction_id)
    assert restored is not None and restored.effect is not None
    assert restored.effect.actual_effect["delegation_status"] == "transport_failure"


def test_extension_header_parsing() -> None:
    headers = {"A2A-Extensions": f" other , {A2A_CORE_EXTENSION_URI},,"}
    assert _activated_extensions(headers) == ("other", A2A_CORE_EXTENSION_URI)


class _BoundedResponse:
    def __init__(self, payload: object, content_length: str | None = None):
        self.payload = payload
        self.headers = Message()
        if content_length is not None:
            self.headers["Content-Length"] = content_length

    def read(self, count: int):
        if isinstance(self.payload, bytes):
            return self.payload[:count]
        return self.payload


@pytest.mark.parametrize(
    "reader,error",
    [(read_mcp_bounded, UpstreamResponseTooLarge), (read_a2a_bounded, A2AUpstreamResponseTooLarge)],
)
def test_bounded_upstream_readers_reject_invalid_limits_headers_and_payloads(reader, error) -> None:
    with pytest.raises(ValueError, match="positive"):
        reader(_BoundedResponse(b"ok"), 0)
    with pytest.raises(error, match="declared"):
        reader(_BoundedResponse(b"x", "99"), 2)
    with pytest.raises(error, match="invalid upstream Content-Length"):
        reader(_BoundedResponse(b"x", "not-a-number"), 2)
    with pytest.raises(error, match="exceeds limit"):
        reader(_BoundedResponse(b"1234"), 2)
    with pytest.raises(error, match="exceeds limit"):
        reader(_BoundedResponse("not-bytes"), 20)
    assert reader(_BoundedResponse(bytearray(b"ok"), "2"), 2) == b"ok"


def test_task_context_rejects_invalid_delegation_path() -> None:
    message = _mcp_message("bad-delegation")
    message["params"]["_meta"]["org.rosettaprotocol/core"]["delegationPath"] = ["ok", 1]
    with pytest.raises(ValueError, match="delegationPath"):
        _task_context(message, "bad-delegation")


def test_server_factories_reject_non_http_upstreams() -> None:
    mcp = MCPCoreReferenceMonitor(_allow_runtime(), subject=_subject())
    a2a = A2ACoreReferenceMonitor(_allow_runtime(), subject=_subject(), recipient=_recipient())
    with pytest.raises(ValueError, match="http"):
        create_mcp_server("127.0.0.1", 0, "file:///tmp/socket", mcp)
    with pytest.raises(ValueError, match="http"):
        create_a2a_server("127.0.0.1", 0, "relative", a2a)
