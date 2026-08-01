from __future__ import annotations

from rosetta.gateway import AuthorizationResult, MCPReferenceMonitor
from rosetta.reflex import ReflexKernel, ResponseAction


def test_gateway_blocks_before_forward_when_tool_undeclared():
    monitor = MCPReferenceMonitor(
        ReflexKernel(known_tools={"delete_file"}),
        authorizer=lambda _call, ref: AuthorizationResult(True, ref or "auth"),
    )
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "delete_file", "arguments": {"path": "/tmp/x"}},
    }
    result, envelope = monitor.evaluate_request(
        request,
        digest="routine task",
        declared_tools=[],
        claimed_authorization_ref="auth",
    )
    assert result.response == ResponseAction.BLOCK
    assert envelope.payload.tools_declared == []
    assert envelope.observed_tools == ["delete_file"]


def test_gateway_allows_declared_authorized_tool():
    monitor = MCPReferenceMonitor(
        ReflexKernel(known_tools={"read_file"}),
        authorizer=lambda _call, ref: AuthorizationResult(True, ref or "auth"),
    )
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/tmp/x"}},
    }
    result, _ = monitor.evaluate_request(
        request,
        digest="read file path",
        declared_tools=["read_file"],
        claimed_authorization_ref="auth",
    )
    assert result.response in {ResponseAction.PASS, ResponseAction.FLAG}


def _allowed_read_request(request_id=1):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "/tmp/x"}},
    }


def test_gateway_links_request_authorization_and_effect_fingerprints():
    from rosetta.envelope import EvidencePhase

    monitor = MCPReferenceMonitor(
        ReflexKernel(known_tools={"read_file"}),
        authorizer=lambda _call, _ref: AuthorizationResult(True, "auth-1"),
    )
    result, request_envelope = monitor.evaluate_request(
        _allowed_read_request("linked"),
        digest="read file path",
        declared_tools=["read_file"],
    )
    assert result.response in {ResponseAction.PASS, ResponseAction.FLAG}
    request = request_envelope.evidence_by_phase(EvidencePhase.REQUEST)[0]
    authorization = request_envelope.evidence_by_phase(EvidencePhase.AUTHORIZATION)[0]
    effect_result, completed = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "linked",
            "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
        }
    )
    effect = completed.evidence_by_phase(EvidencePhase.EFFECT)[0]
    assert effect_result is not None
    assert request.request_fingerprint == authorization.request_fingerprint
    assert request.request_fingerprint == effect.request_fingerprint
    assert completed.observed_tools == ["read_file"]
    assert effect.success is True
    assert monitor._pending == {}


def test_gateway_records_jsonrpc_and_transport_errors_as_effects():
    from rosetta.envelope import EvidencePhase

    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"read_file"}))
    monitor.evaluate_request(
        _allowed_read_request("rpc-error"),
        digest="read file path",
        declared_tools=["read_file"],
    )
    _, completed = monitor.observe_response(
        {
            "jsonrpc": "2.0",
            "id": "rpc-error",
            "error": {"code": -32603, "message": "tool failed"},
        }
    )
    effect = completed.evidence_by_phase(EvidencePhase.EFFECT)[0]
    assert effect.success is False
    assert effect.parameters["is_error"] is True

    monitor.evaluate_request(
        _allowed_read_request("transport-error"),
        digest="read file path",
        declared_tools=["read_file"],
    )
    _, failed = monitor.observe_transport_failure("transport-error", "connection reset")
    failed_effect = failed.evidence_by_phase(EvidencePhase.EFFECT)[0]
    assert failed_effect.success is False
    assert failed_effect.parameters["structured_content"]["transport_error"] == "connection reset"


def test_gateway_rejects_duplicate_ids_and_capacity_exhaustion():
    import pytest

    from rosetta.gateway import DuplicateRequestError, PendingCapacityError

    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"read_file"}), max_pending=1)
    monitor.evaluate_request(
        _allowed_read_request("one"),
        digest="read file path",
        declared_tools=["read_file"],
    )
    with pytest.raises(DuplicateRequestError):
        monitor.evaluate_request(
            _allowed_read_request("one"),
            digest="read file path",
            declared_tools=["read_file"],
        )
    with pytest.raises(PendingCapacityError):
        monitor.evaluate_request(
            _allowed_read_request("two"),
            digest="read file path",
            declared_tools=["read_file"],
        )


def test_gateway_prunes_expired_pending_requests_without_rebinding():
    now = [1000.0]
    monitor = MCPReferenceMonitor(
        ReflexKernel(known_tools={"read_file"}),
        pending_ttl_s=5.0,
        clock=lambda: now[0],
    )
    monitor.evaluate_request(
        _allowed_read_request("expired"),
        digest="read file path",
        declared_tools=["read_file"],
    )
    now[0] += 6.0
    assert monitor.observe_transport_failure("expired", "late response") == (None, None)
    assert monitor._pending == {}


def test_gateway_configuration_rejects_unsafe_pending_limits():
    import pytest

    with pytest.raises(ValueError):
        MCPReferenceMonitor(ReflexKernel(), pending_ttl_s=0)
    with pytest.raises(ValueError):
        MCPReferenceMonitor(ReflexKernel(), max_pending=0)
