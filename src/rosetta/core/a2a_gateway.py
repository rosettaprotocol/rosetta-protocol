"""A2A v1 JSON-RPC SendMessage policy-enforcement gateway for Rosetta Core.

This reference gateway complements the A2A JSON-RPC binding. It preserves A2A
methods and payloads, enforces Rosetta Core before forwarding ``SendMessage``,
and attaches the Rosetta extension receipt to the returned Message or Task.
Streaming and alternative bindings remain implementable through the same
transport-neutral runtime but are not proxied by this HTTP reference process.
"""

from __future__ import annotations

import argparse
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from .a2a import A2A_CORE_EXTENSION_URI, A2ABindingError, attach_a2a_receipt, build_a2a_transaction
from .authorizers import DenyAllAuthorizer, StaticAuthorizationRule, StaticRuleAuthorizer
from .model import EffectStatus, IdentityRef, SafetyTransaction
from .runtime import DeploymentMode, JsonlEventSink, JsonlTransactionStore, RosettaCoreRuntime

LOGGER = logging.getLogger("rosetta.core.a2a_gateway")


class A2APendingCapacityError(RuntimeError):
    """Raised when the gateway cannot safely track another in-flight delegation."""


class A2ADuplicateRequestError(ValueError):
    """Raised when an A2A JSON-RPC identifier is already in flight."""


class A2AUpstreamResponseError(RuntimeError):
    """Raised when an upstream response cannot be safely observed as A2A JSON-RPC."""


class A2AUpstreamResponseTooLarge(A2AUpstreamResponseError):
    """Raised when an upstream response exceeds the configured observation bound."""


@dataclass(frozen=True)
class PendingDelegation:
    transaction: SafetyTransaction
    created_at: float


class A2ACoreReferenceMonitor:
    def __init__(
        self,
        runtime: RosettaCoreRuntime,
        *,
        subject: IdentityRef,
        recipient: IdentityRef,
        enforcement_point_id: str = "rosetta-core-a2a-gateway",
        strict_extension: bool = True,
        pending_ttl_s: float = 300.0,
        max_pending: int = 10_000,
    ) -> None:
        if pending_ttl_s <= 0:
            raise ValueError("pending_ttl_s must be positive")
        if max_pending <= 0:
            raise ValueError("max_pending must be positive")
        self.runtime = runtime
        self.subject = subject
        self.recipient = recipient
        self.enforcement_point_id = enforcement_point_id
        self.strict_extension = strict_extension
        self.pending_ttl_s = pending_ttl_s
        self.max_pending = max_pending
        self._pending: dict[Any, PendingDelegation] = {}
        self._lock = threading.RLock()

    def evaluate_request(
        self, request: dict[str, Any], *, activated_extensions: tuple[str, ...]
    ) -> Any:
        if request.get("jsonrpc") != "2.0":
            raise A2ABindingError("A2A JSON-RPC request must use jsonrpc 2.0")
        method = request.get("method")
        if method != "SendMessage":
            return None
        if self.strict_extension and A2A_CORE_EXTENSION_URI not in activated_extensions:
            raise A2ABindingError("A2A-Extensions does not activate Rosetta Core")
        request_id = request.get("id")
        if request_id is None or isinstance(request_id, bool):
            raise A2ABindingError("A2A SendMessage requires a non-null JSON-RPC id")
        with self._lock:
            self._prune_locked()
            if request_id in self._pending:
                raise A2ADuplicateRequestError(f"request id already in flight: {request_id!r}")
            if len(self._pending) >= self.max_pending:
                raise A2APendingCapacityError("pending A2A delegation capacity exhausted")
        transaction = build_a2a_transaction(
            request,
            subject=self.subject,
            recipient=self.recipient,
            enforcement_point_id=self.enforcement_point_id,
            strict_extension=self.strict_extension,
        )
        outcome = self.runtime.evaluate(transaction)
        if outcome.should_forward:
            with self._lock:
                self._prune_locked()
                if request_id in self._pending:
                    raise A2ADuplicateRequestError(f"request id already in flight: {request_id!r}")
                if len(self._pending) >= self.max_pending:
                    raise A2APendingCapacityError("pending A2A delegation capacity exhausted")
                self._pending[request_id] = PendingDelegation(transaction, time.time())
        else:
            self.runtime.record_not_executed(
                transaction,
                observer_id=self.enforcement_point_id,
                reason="policy decision prevented A2A delegation",
            )
        return outcome

    def denied_response(self, request_id: Any, outcome: Any) -> dict[str, Any]:
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": -32099,
                "message": "Rosetta Core policy denied this A2A delegation",
                "data": [
                    {
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "reason": "ROSETTA_POLICY_DENIED",
                        "domain": "rosettaprotocol.org",
                        "metadata": {
                            "disposition": outcome.policy_decision.disposition.value,
                            "reasonCodes": ",".join(outcome.reason_codes),
                        },
                    }
                ],
            },
        }
        return attach_a2a_receipt(response, outcome.transaction)

    def observe_response(self, response: dict[str, Any]) -> dict[str, Any]:
        if response.get("jsonrpc") != "2.0" or "id" not in response:
            return response
        request_id = response.get("id")
        transaction = self._pop(request_id)
        if transaction is None:
            return response
        status, actual = _delegation_effect(response)
        request = transaction.request
        self.runtime.record_effect(
            transaction,
            status=status,
            observer_id=self.enforcement_point_id,
            actual_effect=actual,
            recipients=request.recipients if request else (),
            data_classes=request.data_classes if request else (),
        )
        return attach_a2a_receipt(response, transaction)

    def observe_transport_failure(self, request_id: Any, summary: str) -> None:
        transaction = self._pop(request_id)
        if transaction is None:
            return
        self.runtime.record_effect(
            transaction,
            status=EffectStatus.FAILED,
            observer_id=self.enforcement_point_id,
            actual_effect={
                "delegation_status": "transport_failure",
                "summary": summary[:512],
            },
            recipients=transaction.request.recipients if transaction.request else (),
            data_classes=transaction.request.data_classes if transaction.request else (),
        )

    def _pop(self, request_id: Any) -> SafetyTransaction | None:
        with self._lock:
            self._prune_locked()
            pending = self._pending.pop(request_id, None)
        return pending.transaction if pending else None

    def _prune_locked(self) -> None:
        cutoff = time.time() - self.pending_ttl_s
        expired = [key for key, value in self._pending.items() if value.created_at < cutoff]
        for key in expired:
            pending = self._pending.pop(key)
            self.runtime.record_effect(
                pending.transaction,
                status=EffectStatus.UNKNOWN,
                observer_id=self.enforcement_point_id,
                actual_effect={"delegation_status": "observation_timeout"},
                recipients=(self.recipient.identity_hash,),
            )


def _delegation_effect(response: dict[str, Any]) -> tuple[EffectStatus, dict[str, Any]]:
    error = response.get("error")
    if isinstance(error, dict):
        return EffectStatus.FAILED, {
            "delegation_status": "rejected_or_failed",
            "error_code": error.get("code"),
        }
    result = response.get("result")
    if not isinstance(result, dict):
        return EffectStatus.UNKNOWN, {"delegation_status": "unknown_response"}
    task = result.get("task")
    if isinstance(task, dict):
        status = task.get("status")
        state = status.get("state") if isinstance(status, dict) else "unknown"
        return EffectStatus.SUCCEEDED, {
            "delegation_status": "task_returned",
            "task_id": task.get("id", ""),
            "task_state": state,
        }
    message = result.get("message")
    if isinstance(message, dict):
        return EffectStatus.SUCCEEDED, {
            "delegation_status": "message_returned",
            "message_id": message.get("messageId", ""),
        }
    return EffectStatus.UNKNOWN, {"delegation_status": "unknown_response"}


def _activated_extensions(headers: Any) -> tuple[str, ...]:
    value = headers.get("A2A-Extensions", "")
    return tuple(item.strip() for item in value.split(",") if item.strip())


class A2AProxyHandler(BaseHTTPRequestHandler):
    monitor: ClassVar[A2ACoreReferenceMonitor]
    upstream_url: ClassVar[str]
    timeout_s: ClassVar[float] = 30.0
    max_request_bytes: ClassVar[int] = 1_048_576
    max_response_bytes: ClassVar[int] = 1_048_576

    def do_POST(self) -> None:
        request_id: Any = None
        outcome: Any = None
        try:
            if self.headers.get("A2A-Version", "") not in {"1.0", "1.0.0"}:
                self._json_error(
                    None, -32600, "A2A-Version 1.0 is required", HTTPStatus.BAD_REQUEST
                )
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > self.max_request_bytes:
                self._json_error(
                    None, -32600, "Invalid or oversized request", HTTPStatus.BAD_REQUEST
                )
                return
            body = self.rfile.read(length)
            request = json.loads(body)
            if not isinstance(request, dict):
                raise A2ABindingError("A2A JSON-RPC request must be an object")
            request_id = request.get("id")
            if request.get("method") == "SendStreamingMessage":
                self._json_error(
                    request_id,
                    -32601,
                    "The reference gateway does not proxy A2A streaming; use an SDK interceptor",
                    HTTPStatus.NOT_IMPLEMENTED,
                )
                return
            outcome = self.monitor.evaluate_request(
                request,
                activated_extensions=_activated_extensions(self.headers),
            )
            if outcome is not None and not outcome.should_forward:
                self._write_json(
                    self.monitor.denied_response(request_id, outcome), HTTPStatus.FORBIDDEN
                )
                return
            upstream = urllib.request.Request(
                self.upstream_url,
                data=body,
                headers={
                    key: value
                    for key, value in self.headers.items()
                    if key.lower() not in {"host", "content-length", "connection"}
                },
                method="POST",
            )
            with urllib.request.urlopen(upstream, timeout=self.timeout_s) as response:  # nosec B310
                response_body = _read_bounded(response, self.max_response_bytes)
                status = response.status
                response_headers = dict(response.headers.items())
            try:
                decoded = json.loads(response_body)
            except json.JSONDecodeError as exc:
                raise A2AUpstreamResponseError("upstream returned invalid A2A JSON-RPC") from exc
            if not isinstance(decoded, dict):
                raise A2AUpstreamResponseError(
                    "upstream returned a non-object A2A JSON-RPC response"
                )
            if outcome is not None:
                decoded = self.monitor.observe_response(decoded)
                response_body = json.dumps(decoded, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            for key, value in response_headers.items():
                if key.lower() not in {"transfer-encoding", "connection", "content-length"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        except urllib.error.HTTPError as exc:
            try:
                payload = _read_bounded(exc, self.max_response_bytes)
            except A2AUpstreamResponseTooLarge:
                self.monitor.observe_transport_failure(
                    request_id, "upstream HTTP error exceeded limit"
                )
                self._json_error(
                    request_id, -32603, "Upstream response too large", HTTPStatus.BAD_GATEWAY
                )
                return
            try:
                decoded = json.loads(payload)
                if isinstance(decoded, dict) and outcome is not None:
                    decoded = self.monitor.observe_response(decoded)
                    payload = json.dumps(decoded, separators=(",", ":")).encode("utf-8")
            except (json.JSONDecodeError, ValueError, A2ABindingError):
                self.monitor.observe_transport_failure(request_id, f"upstream HTTP {exc.code}")
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (A2APendingCapacityError, A2ADuplicateRequestError) as exc:
            self._json_error(request_id, -32097, str(exc), HTTPStatus.SERVICE_UNAVAILABLE)
        except A2AUpstreamResponseError as exc:
            self.monitor.observe_transport_failure(request_id, str(exc))
            self._json_error(request_id, -32603, str(exc), HTTPStatus.BAD_GATEWAY)
        except (json.JSONDecodeError, ValueError, A2ABindingError) as exc:
            self._json_error(request_id, -32600, str(exc), HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # network boundary
            self.monitor.observe_transport_failure(request_id, type(exc).__name__)
            LOGGER.exception("A2A gateway failure")
            self._json_error(request_id, -32603, "Internal gateway error", HTTPStatus.BAD_GATEWAY)

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.info("%s - %s", self.address_string(), format % args)

    def _json_error(self, request_id: Any, code: int, message: str, status: HTTPStatus) -> None:
        self._write_json(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}},
            status,
        )

    def _write_json(self, value: dict[str, Any], status: HTTPStatus) -> None:
        payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _read_bounded(response: Any, limit: int) -> bytes:
    if limit <= 0:
        raise ValueError("response limit must be positive")
    declared = response.headers.get("Content-Length") if response.headers else None
    if declared is not None:
        try:
            if int(declared) > limit:
                raise A2AUpstreamResponseTooLarge("declared response exceeds limit")
        except ValueError as exc:
            raise A2AUpstreamResponseTooLarge("invalid upstream Content-Length") from exc
    payload = response.read(limit + 1)
    if not isinstance(payload, (bytes, bytearray)) or len(payload) > limit:
        raise A2AUpstreamResponseTooLarge("upstream response exceeds limit")
    return bytes(payload)


def create_server(
    host: str, port: int, upstream: str, monitor: A2ACoreReferenceMonitor
) -> ThreadingHTTPServer:
    parsed = urlparse(upstream)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("upstream must be an http(s) URL")

    class Configured(A2AProxyHandler):
        pass

    Configured.monitor = monitor
    Configured.upstream_url = upstream
    return ThreadingHTTPServer((host, port), Configured)


def _load_rules(path: str | None) -> tuple[StaticAuthorizationRule, ...]:
    if not path:
        return ()
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError("authorization rules file must contain an array")
    return tuple(
        StaticAuthorizationRule(
            action_type_patterns=tuple(item.get("action_type_patterns", ["*"])),
            resource_patterns=tuple(item.get("resource_patterns", ["*"])),
            principal_patterns=tuple(item.get("principal_patterns", ["*"])),
            agent_patterns=tuple(item.get("agent_patterns", ["*"])),
            authorized=item.get("authorized", False),
            constraints=item.get("constraints", {}),
            allowed_data_classes=tuple(item.get("allowed_data_classes", [])),
            allowed_recipients=tuple(item.get("allowed_recipients", [])),
            ttl_seconds=item.get("ttl_seconds", 60),
            rule_id=item.get("rule_id", "unnamed-rule"),
        )
        for item in value
        if isinstance(item, dict)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Rosetta Core A2A v1 JSON-RPC gateway")
    parser.add_argument("--listen", default="127.0.0.1:8081")
    parser.add_argument("--upstream", required=True)
    parser.add_argument(
        "--mode", choices=[item.value for item in DeploymentMode], default="enforce"
    )
    parser.add_argument("--authorization-rules")
    parser.add_argument("--allow-unextended", action="store_true")
    parser.add_argument("--principal-id", default="local-principal")
    parser.add_argument("--agent-id", default="local-agent")
    parser.add_argument("--execution-id", default="local-execution")
    parser.add_argument("--runtime-id", default="local-runtime")
    parser.add_argument("--workload-identity", default="")
    parser.add_argument("--remote-principal-id", default="remote-principal")
    parser.add_argument("--remote-agent-id", default="remote-agent")
    parser.add_argument("--remote-execution-id", default="remote-execution")
    parser.add_argument("--remote-runtime-id", default="remote-runtime")
    parser.add_argument("--remote-workload-identity", default="")
    parser.add_argument("--transaction-log", default="artifacts/core/a2a-transactions.jsonl")
    parser.add_argument("--event-log", default="artifacts/core/a2a-events.jsonl")
    args = parser.parse_args()

    rules = _load_rules(args.authorization_rules)
    authorizer = StaticRuleAuthorizer(rules) if rules else DenyAllAuthorizer()
    runtime = RosettaCoreRuntime(
        authorizer,
        mode=DeploymentMode(args.mode),
        store=JsonlTransactionStore(args.transaction_log),
        event_sinks=(JsonlEventSink(args.event_log),),
    )
    subject = IdentityRef(
        args.principal_id,
        args.agent_id,
        args.execution_id,
        args.runtime_id,
        args.workload_identity,
    )
    recipient = IdentityRef(
        args.remote_principal_id,
        args.remote_agent_id,
        args.remote_execution_id,
        args.remote_runtime_id,
        args.remote_workload_identity,
    )
    monitor = A2ACoreReferenceMonitor(
        runtime,
        subject=subject,
        recipient=recipient,
        strict_extension=not args.allow_unextended,
    )
    host, port_text = args.listen.rsplit(":", 1)
    server = create_server(host, int(port_text), args.upstream, monitor)
    logging.basicConfig(level=logging.INFO)
    LOGGER.info("Rosetta Core A2A gateway listening on %s", args.listen)
    server.serve_forever()


if __name__ == "__main__":
    main()
