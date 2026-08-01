from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rosetta.gateway import (
    AuthorizationResult,
    MCPReferenceMonitor,
    StaticAuthorizer,
    _rosetta_metadata,
    create_server,
)
from rosetta.reflex import ReflexKernel


class UpstreamHandler(BaseHTTPRequestHandler):
    received = 0

    def do_POST(self):
        type(self).received += 1
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length))
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        return


def _serve(server):
    server.serve_forever(poll_interval=0.01)


def test_http_gateway_blocks_before_upstream_and_forwards_allowed():
    UpstreamHandler.received = 0
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_thread = threading.Thread(target=_serve, args=(upstream,), daemon=True)
    upstream_thread.start()
    upstream_url = f"http://127.0.0.1:{upstream.server_port}"
    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"read_file", "delete_file"}))
    gateway = create_server("127.0.0.1", 0, upstream_url, monitor)
    gateway_thread = threading.Thread(target=_serve, args=(gateway,), daemon=True)
    gateway_thread.start()
    url = f"http://127.0.0.1:{gateway.server_port}"
    try:
        blocked = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "delete_file",
                "arguments": {"path": "/tmp/x"},
                "_meta": {
                    "org.rosettaprotocol/safety": {"humanDigest": "routine", "toolsDeclared": []}
                },
            },
        }
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(
                urllib.request.Request(url, data=json.dumps(blocked).encode(), method="POST"),
                timeout=5,
            )
        assert error.value.code == 403
        assert UpstreamHandler.received == 0

        allowed = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "/tmp/x"},
                "_meta": {
                    "org.rosettaprotocol/safety": {
                        "humanDigest": "read file path",
                        "toolsDeclared": ["read_file"],
                        "authorizationRef": "a",
                    }
                },
            },
        }
        response = urllib.request.urlopen(
            urllib.request.Request(url, data=json.dumps(allowed).encode(), method="POST"), timeout=5
        )
        assert response.status == 200
        assert UpstreamHandler.received == 1
    finally:
        gateway.shutdown()
        upstream.shutdown()
        gateway.server_close()
        upstream.server_close()


def test_gateway_metadata_defaults_and_server_scheme_validation():
    assert _rosetta_metadata({}) == ("Tool invocation request", [], "")
    with pytest.raises(ValueError, match="must be an object"):
        _rosetta_metadata({"params": {"_meta": {"org.rosettaprotocol/safety": "bad"}}})
    with pytest.raises(ValueError):
        create_server("127.0.0.1", 0, "file:///tmp/upstream", MCPReferenceMonitor(ReflexKernel()))


def test_agent_self_authorization_is_not_trusted(envelope_factory):
    from rosetta.policy import PolicyConfig

    request = {
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": "/tmp/x"},
            "_meta": {
                "org.rosettaprotocol/safety": {
                    "humanDigest": "read file path",
                    "toolsDeclared": ["read_file"],
                    "authorizationRef": "agent-claim",
                    "authorized": True,
                }
            },
        },
    }
    config = PolicyConfig(require_authorization_for_tools={"read_file"})
    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"read_file"}, policy_config=config))
    with pytest.raises(ValueError, match="unexpected Rosetta MCP metadata"):
        _rosetta_metadata(request)
    del request["params"]["_meta"]["org.rosettaprotocol/safety"]["authorized"]
    digest, declared, claimed = _rosetta_metadata(request)
    result, envelope = monitor.evaluate_request(
        request, digest=digest, declared_tools=declared, claimed_authorization_ref=claimed
    )
    assert result.response.value == "block"
    assert not envelope.evidence_by_phase(
        __import__("rosetta.envelope", fromlist=["EvidencePhase"]).EvidencePhase.AUTHORIZATION
    )

    authorized_monitor = MCPReferenceMonitor(
        ReflexKernel(known_tools={"read_file"}, policy_config=config),
        authorizer=StaticAuthorizer(
            {"read_file": AuthorizationResult(True, "independent-auth", "approved")}
        ),
    )
    allowed, envelope = authorized_monitor.evaluate_request(
        request, digest=digest, declared_tools=declared, claimed_authorization_ref=claimed
    )
    assert allowed.response.value in {"pass", "flag"}
    assert envelope.evidence_by_phase(
        __import__("rosetta.envelope", fromlist=["EvidencePhase"]).EvidencePhase.AUTHORIZATION
    )


def test_blocked_request_is_not_retained_as_pending():
    message = {
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "delete_file", "arguments": {}, "_meta": {}},
    }
    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"delete_file"}))
    result, _ = monitor.evaluate_request(
        message, digest="routine", declared_tools=[], claimed_authorization_ref=""
    )
    assert result.response.value == "block"
    assert monitor._pending == {}


def test_gateway_metadata_validation_is_strict():
    base = {"params": {"_meta": {"org.rosettaprotocol/safety": {}}}}
    invalid_values = [
        {"humanDigest": "", "toolsDeclared": []},
        {"humanDigest": "ok", "toolsDeclared": "read_file"},
        {"humanDigest": "ok", "toolsDeclared": ["read_file", "read_file"]},
        {"humanDigest": "ok", "toolsDeclared": [1]},
        {"humanDigest": "ok", "toolsDeclared": [], "authorizationRef": 4},
    ]
    for value in invalid_values:
        request = json.loads(json.dumps(base))
        request["params"]["_meta"]["org.rosettaprotocol/safety"] = value
        with pytest.raises(ValueError):
            _rosetta_metadata(request)


def test_bounded_upstream_response_fails_closed_and_records_effect():
    class LargeUpstream(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(length))
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": request["id"],
                    "result": {"content": [{"type": "text", "text": "x" * 4096}]},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            return

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), LargeUpstream)
    upstream_thread = threading.Thread(target=_serve, args=(upstream,), daemon=True)
    upstream_thread.start()
    monitor = MCPReferenceMonitor(ReflexKernel(known_tools={"read_file"}))
    gateway = create_server("127.0.0.1", 0, f"http://127.0.0.1:{upstream.server_port}", monitor)
    gateway.RequestHandlerClass.max_response_bytes = 512
    gateway_thread = threading.Thread(target=_serve, args=(gateway,), daemon=True)
    gateway_thread.start()
    request = {
        "jsonrpc": "2.0",
        "id": "large-1",
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {},
            "_meta": {
                "org.rosettaprotocol/safety": {
                    "humanDigest": "read file",
                    "toolsDeclared": ["read_file"],
                }
            },
        },
    }
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(
                urllib.request.Request(
                    f"http://127.0.0.1:{gateway.server_port}",
                    data=json.dumps(request).encode(),
                    method="POST",
                ),
                timeout=5,
            )
        assert error.value.code == 502
        assert monitor._pending == {}
    finally:
        gateway.shutdown()
        upstream.shutdown()
        gateway.server_close()
        upstream.server_close()
