from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from urllib.error import HTTPError
from urllib.request import Request, urlopen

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
)
from rosetta.core.a2a_gateway import (
    create_server as create_a2a_server,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.gateway import MCPCoreReferenceMonitor
from rosetta.core.gateway import create_server as create_mcp_server
from rosetta.core.runtime import RosettaCoreRuntime


class _UpstreamHandler(BaseHTTPRequestHandler):
    response_value: ClassVar[dict | list | str] = {}
    response_status: ClassVar[int] = 200
    response_bytes: ClassVar[bytes | None] = None

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length))
        value = self.response_value
        if value == "echo-mcp":
            value = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {
                    "content": [{"type": "text", "text": "ok"}],
                    "structuredContent": {"status": "ok", "records_affected": 1},
                    "isError": False,
                },
            }
        elif value == "echo-a2a":
            value = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {
                    "task": {
                        "id": "task-result",
                        "status": {"state": "TASK_STATE_SUBMITTED"},
                    }
                },
            }
        payload = (
            self.response_bytes if self.response_bytes is not None else json.dumps(value).encode()
        )
        self.send_response(self.response_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args) -> None:
        return


@contextmanager
def _server(server: ThreadingHTTPServer):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def _upstream(value, *, status: int = 200, raw: bytes | None = None):
    class Handler(_UpstreamHandler):
        response_value = value
        response_status = status
        response_bytes = raw

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with _server(server) as url:
        yield url


def _post(url: str, value: object, headers: dict[str, str] | None = None):
    request = Request(
        url,
        data=json.dumps(value).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            payload = response.read()
            try:
                return response.status, json.loads(payload)
            except json.JSONDecodeError:
                return response.status, payload
    except HTTPError as exc:
        payload = exc.read()
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, payload


def _subject() -> IdentityRef:
    return IdentityRef("principal", "agent", "execution", "runtime")


def _mcp_message() -> dict:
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
            "id": "mcp-http-1",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/tmp/x"}},
        },
        manifest,
        TaskContext("task", "trace", "read"),
    )


def _a2a_request(recipient: IdentityRef) -> dict:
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
            "messageId": "message-http-1",
            "contextId": "context-http-1",
            "role": "ROLE_USER",
            "parts": [{"text": "Research the protocol"}],
        },
        manifest,
        TaskContext("task-a2a", "trace-a2a", "research"),
    )
    return {
        "jsonrpc": "2.0",
        "id": "a2a-http-1",
        "method": "SendMessage",
        "params": {"message": message},
    }


def test_mcp_http_gateway_forwards_and_attaches_receipt() -> None:
    authorizer = StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    monitor = MCPCoreReferenceMonitor(RosettaCoreRuntime(authorizer), subject=_subject())
    with _upstream("echo-mcp") as upstream:
        gateway = create_mcp_server("127.0.0.1", 0, upstream, monitor)
        with _server(gateway) as url:
            status, response = _post(url, _mcp_message())
    assert status == 200
    receipt = response["result"]["_meta"]["org.rosettaprotocol/core"]
    assert receipt["state"] == "executed"


def test_mcp_http_gateway_blocks_before_upstream() -> None:
    monitor = MCPCoreReferenceMonitor(
        RosettaCoreRuntime(StaticRuleAuthorizer(())), subject=_subject()
    )
    with _upstream("echo-mcp") as upstream:
        gateway = create_mcp_server("127.0.0.1", 0, upstream, monitor)
        with _server(gateway) as url:
            status, response = _post(url, _mcp_message())
    assert status == 403
    assert response["error"]["code"] == -32099


def test_mcp_http_gateway_handles_invalid_and_bad_upstream() -> None:
    monitor = MCPCoreReferenceMonitor(
        RosettaCoreRuntime(
            StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
        ),
        subject=_subject(),
    )
    with _upstream({}, raw=b"not-json") as upstream:
        gateway = create_mcp_server("127.0.0.1", 0, upstream, monitor)
        with _server(gateway) as url:
            status, _response = _post(url, ["not", "object"])
            assert status == 400
            status, _ = _post(url, _mcp_message())
            assert status == 200


def test_a2a_http_gateway_forwards_and_attaches_receipt() -> None:
    recipient = IdentityRef("remote", "remote-agent", "execution-2", "runtime-2")
    authorizer = StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    monitor = A2ACoreReferenceMonitor(
        RosettaCoreRuntime(authorizer), subject=_subject(), recipient=recipient
    )
    with _upstream("echo-a2a") as upstream:
        gateway = create_a2a_server("127.0.0.1", 0, upstream, monitor)
        with _server(gateway) as url:
            status, response = _post(
                url,
                _a2a_request(recipient),
                {
                    "A2A-Version": "1.0",
                    "A2A-Extensions": A2A_CORE_EXTENSION_URI,
                },
            )
    assert status == 200
    metadata = response["result"]["task"]["metadata"]
    assert metadata[A2A_CORE_EXTENSION_URI]["state"] == "executed"


def test_a2a_http_gateway_rejects_missing_version_streaming_and_policy_denial() -> None:
    recipient = IdentityRef("remote", "remote-agent", "execution-2", "runtime-2")
    monitor = A2ACoreReferenceMonitor(
        RosettaCoreRuntime(StaticRuleAuthorizer(())), subject=_subject(), recipient=recipient
    )
    with _upstream("echo-a2a") as upstream:
        gateway = create_a2a_server("127.0.0.1", 0, upstream, monitor)
        with _server(gateway) as url:
            status, _ = _post(url, _a2a_request(recipient))
            assert status == 400
            streaming = _a2a_request(recipient)
            streaming["method"] = "SendStreamingMessage"
            status, _ = _post(
                url,
                streaming,
                {"A2A-Version": "1.0", "A2A-Extensions": A2A_CORE_EXTENSION_URI},
            )
            assert status == 501
            status, response = _post(
                url,
                _a2a_request(recipient),
                {"A2A-Version": "1.0", "A2A-Extensions": A2A_CORE_EXTENSION_URI},
            )
            assert status == 403
            assert response["error"]["code"] == -32099
