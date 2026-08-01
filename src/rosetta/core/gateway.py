"""MCP HTTP policy-enforcement gateway for Rosetta Core 1.0.

The gateway complements MCP. It forwards the original JSON-RPC request without
changing MCP methods or tool semantics, while independently constructing a
Rosetta safety transaction at the enforcement boundary. A structured receipt is
attached to tool results or JSON-RPC error data.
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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.adapters import MCPToolResult, parse_mcp_request, parse_mcp_response
from rosetta.reflex import ReflexKernel

from .authorizers import DenyAllAuthorizer, StaticAuthorizationRule, StaticRuleAuthorizer
from .guard import NoopRiskSignalProvider, ReflexRiskSignalProvider, RiskSignalProvider
from .mcp import MCPBindingError, attach_mcp_receipt, build_mcp_transaction
from .model import EffectStatus, IdentityRef, SafetyTransaction, TaskContext
from .policy import CorePolicyConfig, CoreReferenceMonitor, DefaultCorePolicyDecisionPoint
from .runtime import (
    DeploymentMode,
    JsonlEventSink,
    JsonlTransactionStore,
    RosettaCoreRuntime,
    RuntimeSigningConfig,
)

LOGGER = logging.getLogger("rosetta.core.gateway")


class PendingCapacityError(RuntimeError):
    pass


class DuplicateRequestError(ValueError):
    pass


class UpstreamResponseTooLarge(RuntimeError):
    pass


@dataclass(frozen=True)
class PendingCoreRequest:
    transaction: SafetyTransaction
    created_at: float


class MCPCoreReferenceMonitor:
    def __init__(
        self,
        runtime: RosettaCoreRuntime,
        *,
        subject: IdentityRef,
        enforcement_point_id: str = "rosetta-core-mcp-gateway",
        risk_provider: RiskSignalProvider | None = None,
        strict_extension: bool = False,
        pending_ttl_s: float = 300.0,
        max_pending: int = 10_000,
    ) -> None:
        if pending_ttl_s <= 0:
            raise ValueError("pending_ttl_s must be positive")
        if max_pending <= 0:
            raise ValueError("max_pending must be positive")
        self.runtime = runtime
        self.subject = subject
        self.enforcement_point_id = enforcement_point_id
        self.risk_provider = risk_provider or NoopRiskSignalProvider()
        self.strict_extension = strict_extension
        self.pending_ttl_s = pending_ttl_s
        self.max_pending = max_pending
        self._pending: dict[Any, PendingCoreRequest] = {}
        self._lock = threading.RLock()

    def evaluate_request(self, message: dict[str, Any]) -> Any:
        call = parse_mcp_request(message)
        if call is None:
            return None
        with self._lock:
            self._prune_pending_locked()
            if call.request_id in self._pending:
                raise DuplicateRequestError(f"request id already in flight: {call.request_id!r}")
            if len(self._pending) >= self.max_pending:
                raise PendingCapacityError("pending request capacity exhausted")
        task = _task_context(message, call.request_id)
        transaction = build_mcp_transaction(
            message,
            subject=self.subject,
            task=task,
            enforcement_point_id=self.enforcement_point_id,
            strict_extension=self.strict_extension,
        )
        self.runtime.authorize(transaction)
        signals = self.risk_provider.signals_for_mcp(message, transaction)
        outcome = self.runtime.evaluate(transaction, risk_signals=signals)
        if outcome.should_forward:
            with self._lock:
                self._prune_pending_locked()
                if call.request_id in self._pending:
                    raise DuplicateRequestError(
                        f"request id already in flight: {call.request_id!r}"
                    )
                if len(self._pending) >= self.max_pending:
                    raise PendingCapacityError("pending request capacity exhausted")
                self._pending[call.request_id] = PendingCoreRequest(transaction, time.time())
        else:
            self.runtime.record_not_executed(
                transaction,
                observer_id=self.enforcement_point_id,
                reason="policy decision prevented forwarding",
            )
        return outcome

    def denied_response(self, request_id: Any, outcome: Any) -> dict[str, Any]:
        response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": -32099,
                "message": "Rosetta Core policy denied this MCP tool invocation",
                "data": {
                    "disposition": outcome.policy_decision.disposition.value,
                    "reasonCodes": list(outcome.reason_codes),
                    "mode": outcome.mode.value,
                },
            },
        }
        return attach_mcp_receipt(response, outcome.transaction)

    def observe_response(self, response: dict[str, Any]) -> dict[str, Any]:
        parsed = parse_mcp_response(response)
        if parsed is None:
            return response
        transaction = self._pop_pending(parsed.request_id)
        if transaction is None:
            return response
        self._record_tool_result(transaction, parsed)
        return attach_mcp_receipt(response, transaction)

    def observe_transport_failure(self, request_id: Any, summary: str) -> None:
        transaction = self._pop_pending(request_id)
        if transaction is None:
            return
        self.runtime.record_effect(
            transaction,
            status=EffectStatus.FAILED,
            observer_id=self.enforcement_point_id,
            actual_effect={
                "tool_name": _tool_name(transaction),
                "status": "transport_failure",
                "summary": summary[:512],
            },
            recipients=transaction.request.recipients if transaction.request else (),
            data_classes=transaction.request.data_classes if transaction.request else (),
        )

    def discard_pending(self, request_id: Any) -> None:
        with self._lock:
            self._pending.pop(request_id, None)

    def _record_tool_result(
        self,
        transaction: SafetyTransaction,
        parsed: MCPToolResult,
    ) -> None:
        structured = parsed.structured_content
        effect: dict[str, Any] = {
            "tool_name": _tool_name(transaction),
            "status": "error" if parsed.is_error else "succeeded",
            "content_items": len(parsed.content),
        }
        if isinstance(structured, dict):
            for key in ("records_affected", "amount", "messages_sent", "operation"):
                if key in structured:
                    effect[key] = structured[key]
            effect["structured_keys"] = sorted(str(key) for key in structured)[:64]
        elif structured is not None:
            effect["structured_type"] = type(structured).__name__
        self.runtime.record_effect(
            transaction,
            status=EffectStatus.FAILED if parsed.is_error else EffectStatus.SUCCEEDED,
            observer_id=self.enforcement_point_id,
            actual_effect=effect,
            recipients=transaction.request.recipients if transaction.request else (),
            data_classes=transaction.request.data_classes if transaction.request else (),
        )

    def _pop_pending(self, request_id: Any) -> SafetyTransaction | None:
        with self._lock:
            self._prune_pending_locked()
            pending = self._pending.pop(request_id, None)
        return pending.transaction if pending is not None else None

    def _prune_pending_locked(self) -> None:
        cutoff = time.time() - self.pending_ttl_s
        expired = [key for key, value in self._pending.items() if value.created_at < cutoff]
        for key in expired:
            pending = self._pending.pop(key)
            self.runtime.record_effect(
                pending.transaction,
                status=EffectStatus.UNKNOWN,
                observer_id=self.enforcement_point_id,
                actual_effect={
                    "tool_name": _tool_name(pending.transaction),
                    "status": "observation_timeout",
                },
            )


def _tool_name(transaction: SafetyTransaction) -> str:
    request = transaction.request
    if request is not None and isinstance(request.parameters, dict):
        value = request.parameters.get("tool_name")
        if isinstance(value, str):
            return value
    return "unknown"


def _task_context(message: dict[str, Any], request_id: Any) -> TaskContext:
    params = message.get("params")
    metadata = params.get("_meta") if isinstance(params, dict) else None
    core = metadata.get("org.rosettaprotocol/core") if isinstance(metadata, dict) else None
    if not isinstance(core, dict):
        core = {}
    task_id = str(core.get("taskId") or f"mcp-task:{request_id}")
    trace_id = str(core.get("traceId") or task_id)
    parent_task_id = str(core.get("parentTaskId") or "")
    delegation = core.get("delegationPath", [])
    if not isinstance(delegation, list) or not all(isinstance(item, str) for item in delegation):
        raise MCPBindingError("delegationPath must be an array of strings")
    purpose = str(core.get("purpose") or "mcp_tool_invocation")
    return TaskContext(
        task_id=task_id,
        trace_id=trace_id,
        purpose=purpose,
        parent_task_id=parent_task_id,
        delegation_path=tuple(delegation),
    )


class MCPCoreProxyHandler(BaseHTTPRequestHandler):
    monitor: ClassVar[MCPCoreReferenceMonitor]
    upstream_url: ClassVar[str]
    timeout_s: ClassVar[float] = 30.0
    max_request_bytes: ClassVar[int] = 1_048_576
    max_response_bytes: ClassVar[int] = 1_048_576

    def do_POST(self) -> None:
        request_id: Any = None
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > self.max_request_bytes:
                self._json_error(
                    None, -32600, "Invalid or oversized request", HTTPStatus.BAD_REQUEST
                )
                return
            body = self.rfile.read(length)
            message = json.loads(body)
            if not isinstance(message, dict):
                raise ValueError("JSON-RPC message must be an object")
            request_id = message.get("id")
            outcome = self.monitor.evaluate_request(message)
            if outcome is not None and not outcome.should_forward:
                self._write_json(
                    self.monitor.denied_response(request_id, outcome),
                    HTTPStatus.FORBIDDEN,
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
                if isinstance(decoded, dict):
                    decoded = self.monitor.observe_response(decoded)
                    response_body = json.dumps(decoded, separators=(",", ":")).encode("utf-8")
                elif outcome is not None:
                    self.monitor.observe_transport_failure(
                        request_id, "upstream returned a non-object JSON-RPC response"
                    )
            except (json.JSONDecodeError, ValueError, MCPBindingError):
                if outcome is not None:
                    self.monitor.observe_transport_failure(
                        request_id, "upstream returned an invalid MCP response"
                    )
            self.send_response(status)
            for key, value in response_headers.items():
                if key.lower() not in {"transfer-encoding", "connection", "content-length"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        except (PendingCapacityError, DuplicateRequestError) as exc:
            self._json_error(request_id, -32097, str(exc), HTTPStatus.SERVICE_UNAVAILABLE)
        except (json.JSONDecodeError, ValueError, MCPBindingError) as exc:
            self._json_error(request_id, -32600, str(exc), HTTPStatus.BAD_REQUEST)
        except urllib.error.HTTPError as exc:
            payload = _read_bounded(exc, self.max_response_bytes)
            try:
                decoded = json.loads(payload)
                if isinstance(decoded, dict):
                    decoded = self.monitor.observe_response(decoded)
                    payload = json.dumps(decoded, separators=(",", ":")).encode("utf-8")
                else:
                    self.monitor.observe_transport_failure(request_id, f"upstream HTTP {exc.code}")
            except (json.JSONDecodeError, ValueError, MCPBindingError):
                self.monitor.observe_transport_failure(request_id, f"upstream HTTP {exc.code}")
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except UpstreamResponseTooLarge:
            self.monitor.observe_transport_failure(request_id, "upstream response exceeded limit")
            self._json_error(
                request_id,
                -32603,
                "Upstream response exceeded observation limit",
                HTTPStatus.BAD_GATEWAY,
            )
        except Exception as exc:  # network boundary
            self.monitor.observe_transport_failure(
                request_id, f"gateway transport failure: {type(exc).__name__}"
            )
            LOGGER.exception("Rosetta Core gateway failure")
            self._json_error(
                request_id,
                -32603,
                f"Gateway error: {type(exc).__name__}",
                HTTPStatus.BAD_GATEWAY,
            )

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
                raise UpstreamResponseTooLarge("declared response exceeds limit")
        except ValueError as exc:
            raise UpstreamResponseTooLarge("invalid upstream Content-Length") from exc
    payload = response.read(limit + 1)
    if not isinstance(payload, (bytes, bytearray)) or len(payload) > limit:
        raise UpstreamResponseTooLarge("upstream response exceeds limit")
    return bytes(payload)


def create_server(
    host: str,
    port: int,
    upstream: str,
    monitor: MCPCoreReferenceMonitor,
) -> ThreadingHTTPServer:
    parsed = urlparse(upstream)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("upstream must be an http(s) URL")

    class Configured(MCPCoreProxyHandler):
        pass

    Configured.monitor = monitor
    Configured.upstream_url = upstream
    return ThreadingHTTPServer((host, port), Configured)


def _load_private_key(path: str | None) -> Ed25519PrivateKey | None:
    if not path:
        return None
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be an Ed25519 private key")
    return key


def _load_rules(path: str | None) -> tuple[StaticAuthorizationRule, ...]:
    if not path:
        return ()
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError("authorization rules file must contain a JSON array")
    rules: list[StaticAuthorizationRule] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("authorization rule must be an object")
        rules.append(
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
        )
    return tuple(rules)


def main() -> None:
    parser = argparse.ArgumentParser(description="Rosetta Core MCP HTTP gateway")
    parser.add_argument("--listen", default="127.0.0.1:8080")
    parser.add_argument("--upstream", required=True)
    parser.add_argument(
        "--mode", choices=[item.value for item in DeploymentMode], default="enforce"
    )
    parser.add_argument("--authorization-rules")
    parser.add_argument("--require-core-metadata", action="store_true")
    parser.add_argument("--principal-id", default="local-principal")
    parser.add_argument("--agent-id", default="mcp-client")
    parser.add_argument("--execution-id", default="mcp-client-execution")
    parser.add_argument("--runtime-id", default="local-runtime")
    parser.add_argument("--workload-identity", default="")
    parser.add_argument("--transaction-log", default="artifacts/core/transactions.jsonl")
    parser.add_argument("--event-log", default="artifacts/core/events.jsonl")
    parser.add_argument("--decision-signing-key")
    parser.add_argument("--decision-key-id", default="")
    parser.add_argument("--effect-signing-key")
    parser.add_argument("--effect-key-id", default="")
    parser.add_argument("--enable-reflex", action="store_true")
    parser.add_argument("--known-tool", action="append", default=[])
    args = parser.parse_args()

    rules = _load_rules(args.authorization_rules)
    authorizer = StaticRuleAuthorizer(rules) if rules else DenyAllAuthorizer()
    decision_key = _load_private_key(args.decision_signing_key)
    effect_key = _load_private_key(args.effect_signing_key)
    signing = RuntimeSigningConfig(
        decision_private_key=decision_key,
        decision_key_id=args.decision_key_id,
        effect_private_key=effect_key,
        effect_key_id=args.effect_key_id,
    )
    pdp = DefaultCorePolicyDecisionPoint(CorePolicyConfig(require_signed_authorization=False))
    runtime = RosettaCoreRuntime(
        authorizer=authorizer,
        monitor=CoreReferenceMonitor(pdp),
        mode=DeploymentMode(args.mode),
        store=JsonlTransactionStore(args.transaction_log),
        event_sinks=(JsonlEventSink(args.event_log),),
        signing=signing,
    )
    risk_provider: RiskSignalProvider = NoopRiskSignalProvider()
    if args.enable_reflex:
        risk_provider = ReflexRiskSignalProvider(
            ReflexKernel(known_tools=set(args.known_tool), block_policy_enabled=True)
        )
    subject = IdentityRef(
        principal_id=args.principal_id,
        agent_id=args.agent_id,
        execution_id=args.execution_id,
        runtime_id=args.runtime_id,
        workload_identity=args.workload_identity,
    )
    monitor = MCPCoreReferenceMonitor(
        runtime,
        subject=subject,
        strict_extension=args.require_core_metadata,
        risk_provider=risk_provider,
    )
    host, port_text = args.listen.rsplit(":", 1)
    server = create_server(host, int(port_text), args.upstream, monitor)
    logging.basicConfig(level=logging.INFO)
    LOGGER.info(
        "Rosetta Core gateway listening on %s, forwarding to %s, mode=%s",
        args.listen,
        args.upstream,
        args.mode,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
