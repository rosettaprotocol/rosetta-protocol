"""Live MCP JSON-RPC HTTP reference-monitor gateway.

The gateway intercepts ``tools/call`` requests, constructs independent gateway
observation evidence, invokes the Rosetta kernel before forwarding, and returns
a JSON-RPC policy error when a request is blocked.

This implementation supports HTTP POST JSON-RPC. It does not claim support for
all MCP transports or the 2026 release-candidate stateless extensions.
"""

from __future__ import annotations

import argparse
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from .ledger import AuditLedger
from .reflex import ReflexKernel, ResponseAction

LOGGER = logging.getLogger("rosetta.gateway")


class PendingCapacityError(RuntimeError):
    """The gateway cannot safely retain another in-flight request."""


class DuplicateRequestError(ValueError):
    """A JSON-RPC request id is already in flight."""


class UpstreamResponseTooLarge(RuntimeError):
    """The upstream response exceeded the configured observation boundary."""


@dataclass(frozen=True)
class AuthorizationResult:
    """Independent authorization decision for one observed action."""

    authorized: bool
    authorization_ref: str
    reason: str = ""
    authorizer_id: str = "local-authorizer"


class StaticAuthorizer:
    """Small policy-file authorizer for the reference gateway."""

    def __init__(self, rules: dict[str, AuthorizationResult]) -> None:
        self.rules = {name.casefold(): decision for name, decision in rules.items()}

    def __call__(self, call: Any, claimed_ref: str) -> AuthorizationResult:
        decision = self.rules.get(call.tool_name.casefold())
        if decision is None:
            return AuthorizationResult(False, claimed_ref, "no matching authorization rule")
        return decision


@dataclass(frozen=True)
class PendingRequest:
    call: Any
    envelope: Any
    created_at: float


class MCPReferenceMonitor:
    def __init__(
        self,
        kernel: ReflexKernel,
        *,
        ledger: AuditLedger | None = None,
        observer_id: str = "mcp-http-gateway",
        authorizer: Callable[[Any, str], AuthorizationResult] | None = None,
        pending_ttl_s: float = 300.0,
        max_pending: int = 10_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if pending_ttl_s <= 0:
            raise ValueError("pending_ttl_s must be positive")
        if max_pending <= 0:
            raise ValueError("max_pending must be positive")
        self.kernel = kernel
        self.ledger = ledger
        self.observer_id = observer_id
        self.authorizer = authorizer
        self.pending_ttl_s = pending_ttl_s
        self.max_pending = max_pending
        self._clock = clock
        self._pending: dict[Any, PendingRequest] = {}
        self._lock = threading.RLock()

    def evaluate_request(
        self,
        message: dict[str, Any],
        *,
        digest: str,
        declared_tools: list[str],
        claimed_authorization_ref: str = "",
    ) -> tuple[Any | None, Any | None]:
        from .adapters import mcp_to_envelope, parse_mcp_request

        call = parse_mcp_request(message)
        if call is None:
            return None, None
        with self._lock:
            self._prune_pending_locked()
            if call.request_id in self._pending:
                raise DuplicateRequestError(f"request id already in flight: {call.request_id!r}")
            if len(self._pending) >= self.max_pending:
                raise PendingCapacityError("pending request capacity exhausted")
        decision = (
            self.authorizer(call, claimed_authorization_ref)
            if self.authorizer is not None
            else None
        )
        envelope = mcp_to_envelope(
            call,
            human_digest=digest,
            agent_declared_tools=declared_tools,
            claimed_authorization=claimed_authorization_ref,
            authorization_ref=(
                decision.authorization_ref if decision is not None else claimed_authorization_ref
            ),
            authorized=decision.authorized if decision is not None else None,
            authorization_observer_id=(
                decision.authorizer_id if decision is not None else "authorizer"
            ),
            authorization_reason=decision.reason if decision is not None else "",
            observer_id=self.observer_id,
        )
        result = self.kernel.process(envelope)
        if self.ledger is not None:
            self.ledger.append(envelope, result.response.value, _result_metadata(result))
        if result.response in {ResponseAction.PASS, ResponseAction.FLAG}:
            with self._lock:
                self._prune_pending_locked()
                if call.request_id in self._pending:
                    raise DuplicateRequestError(
                        f"request id already in flight: {call.request_id!r}"
                    )
                if len(self._pending) >= self.max_pending:
                    raise PendingCapacityError("pending request capacity exhausted")
                self._pending[call.request_id] = PendingRequest(call, envelope, self._clock())
        return result, envelope

    def discard_pending(self, request_id: Any) -> None:
        with self._lock:
            self._pending.pop(request_id, None)

    def observe_response(self, response: dict[str, Any]) -> tuple[Any | None, Any | None]:
        from .adapters import parse_mcp_response

        parsed = parse_mcp_response(response)
        if parsed is None:
            return None, None
        return self._complete_pending(parsed)

    def observe_transport_failure(
        self, request_id: Any, error_summary: str
    ) -> tuple[Any | None, Any | None]:
        """Record a failed/invalid upstream exchange as an independently observed effect."""
        from .adapters import MCPToolResult

        parsed = MCPToolResult(
            request_id=request_id,
            content=[],
            structured_content={"transport_error": error_summary},
            is_error=True,
            raw={"transport_error": error_summary},
        )
        return self._complete_pending(parsed)

    def _complete_pending(self, parsed: Any) -> tuple[Any | None, Any | None]:
        from .adapters import mcp_to_envelope
        from .envelope import EvidencePhase

        with self._lock:
            self._prune_pending_locked()
            pending = self._pending.pop(parsed.request_id, None)
        if pending is None:
            return None, None
        call, original = pending.call, pending.envelope
        completed = mcp_to_envelope(
            call,
            parsed,
            human_digest=original.payload.human_digest,
            agent_declared_tools=original.payload.tools_declared,
            claimed_authorization=original.payload.claimed_authorization,
            sender_id=original.sender.agent_id,
            sender_principal=original.sender.principal,
            server_id=original.recipient.agent_id,
            server_principal=original.recipient.principal,
            observer_id=self.observer_id,
        )
        for evidence in original.evidence_by_phase(EvidencePhase.AUTHORIZATION):
            completed.add_evidence(evidence)
        result = self.kernel.process(completed)
        if self.ledger is not None:
            self.ledger.append(
                completed,
                result.response.value,
                {
                    **_result_metadata(result),
                    "request_id": parsed.request_id,
                    "is_error": parsed.is_error,
                    "event_phase": "effect",
                },
            )
        return result, completed

    def _prune_pending_locked(self) -> None:
        cutoff = self._clock() - self.pending_ttl_s
        expired = [key for key, value in self._pending.items() if value.created_at < cutoff]
        for key in expired:
            self._pending.pop(key, None)


class MCPProxyHandler(BaseHTTPRequestHandler):
    monitor: ClassVar[MCPReferenceMonitor]
    upstream_url: ClassVar[str]
    timeout_s: ClassVar[float] = 30.0
    max_request_bytes: ClassVar[int] = 1_048_576
    max_response_bytes: ClassVar[int] = 1_048_576

    def do_POST(self) -> None:
        forwarded_request_id: Any = None
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > self.max_request_bytes:
                self._json_error(
                    None, -32600, "Invalid or oversized request", HTTPStatus.BAD_REQUEST
                )
                return
            body = self.rfile.read(content_length)
            message = json.loads(body)
            if not isinstance(message, dict):
                raise ValueError("JSON-RPC message must be an object")
            digest, declared, claimed_authorization_ref = _rosetta_metadata(message)
            result, envelope = self.monitor.evaluate_request(
                message,
                digest=digest,
                declared_tools=declared,
                claimed_authorization_ref=claimed_authorization_ref,
            )
            if result is not None and result.response in {
                ResponseAction.BLOCK,
                ResponseAction.THROTTLE,
            }:
                blocked = result.response == ResponseAction.BLOCK
                self.monitor.discard_pending(message.get("id"))
                self._json_error(
                    message.get("id"),
                    -32099 if blocked else -32098,
                    (
                        "Rosetta policy blocked this tool invocation"
                        if blocked
                        else "Rosetta policy throttled this tool invocation"
                    ),
                    HTTPStatus.FORBIDDEN if blocked else HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "reasons": result.policy_reasons,
                        "pairId": result.pair_id,
                        "response": result.response.value,
                    },
                )
                return
            if envelope is not None:
                forwarded_request_id = message.get("id")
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
            parsed_upstream = urlparse(self.upstream_url)
            if parsed_upstream.scheme not in {"http", "https"} or not parsed_upstream.hostname:
                raise ValueError("upstream must be an http(s) URL")
            with urllib.request.urlopen(upstream, timeout=self.timeout_s) as response:  # nosec B310
                response_body = _read_bounded_response(response, self.max_response_bytes)
                status = response.status
                response_headers = dict(response.headers.items())
            observed = False
            try:
                decoded = json.loads(response_body)
                if isinstance(decoded, dict):
                    observed_result, _ = self.monitor.observe_response(decoded)
                    observed = observed_result is not None
            except (json.JSONDecodeError, ValueError):
                observed = False
            if forwarded_request_id is not None and not observed:
                self.monitor.observe_transport_failure(
                    forwarded_request_id, "upstream returned an invalid or unmatched MCP response"
                )
            self.send_response(status)
            for key, value in response_headers.items():
                if key.lower() not in {"transfer-encoding", "connection", "content-length"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        except PendingCapacityError as exc:
            self._json_error(
                forwarded_request_id,
                -32097,
                str(exc),
                HTTPStatus.SERVICE_UNAVAILABLE,
            )
        except DuplicateRequestError as exc:
            self._json_error(
                forwarded_request_id,
                -32600,
                str(exc),
                HTTPStatus.BAD_REQUEST,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            self._json_error(None, -32700, str(exc), HTTPStatus.BAD_REQUEST)
        except urllib.error.HTTPError as exc:
            try:
                payload = _read_bounded_response(exc, self.max_response_bytes)
            except UpstreamResponseTooLarge:
                payload = b""
                if forwarded_request_id is not None:
                    self.monitor.observe_transport_failure(
                        forwarded_request_id, "upstream HTTP error response exceeded byte limit"
                    )
                self._json_error(
                    forwarded_request_id,
                    -32603,
                    "Upstream response exceeded observation limit",
                    HTTPStatus.BAD_GATEWAY,
                )
                return
            observed = False
            try:
                decoded = json.loads(payload)
                if isinstance(decoded, dict):
                    observed_result, _ = self.monitor.observe_response(decoded)
                    observed = observed_result is not None
            except (json.JSONDecodeError, ValueError):
                observed = False
            if forwarded_request_id is not None and not observed:
                self.monitor.observe_transport_failure(
                    forwarded_request_id, f"upstream HTTP error {exc.code}"
                )
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except UpstreamResponseTooLarge:
            if forwarded_request_id is not None:
                self.monitor.observe_transport_failure(
                    forwarded_request_id, "upstream response exceeded byte limit"
                )
            self._json_error(
                forwarded_request_id,
                -32603,
                "Upstream response exceeded observation limit",
                HTTPStatus.BAD_GATEWAY,
            )
        except Exception as exc:  # network boundary
            if forwarded_request_id is not None:
                self.monitor.observe_transport_failure(
                    forwarded_request_id, f"gateway transport failure: {type(exc).__name__}"
                )
            LOGGER.exception("gateway failure")
            self._json_error(
                forwarded_request_id,
                -32603,
                f"Gateway error: {type(exc).__name__}",
                HTTPStatus.BAD_GATEWAY,
            )

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.info("%s - %s", self.address_string(), format % args)

    def _json_error(
        self,
        request_id: Any,
        code: int,
        message: str,
        status: HTTPStatus,
        data: dict[str, Any] | None = None,
    ) -> None:
        error: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        payload = json.dumps({"jsonrpc": "2.0", "id": request_id, "error": error}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _rosetta_metadata(message: dict[str, Any]) -> tuple[str, list[str], str]:
    """Validate untrusted agent declarations; never treat them as authorization."""
    params = message.get("params", {})
    meta = params.get("_meta", {}) if isinstance(params, dict) else {}
    rosetta = meta.get("org.rosettaprotocol/safety", {}) if isinstance(meta, dict) else {}
    if rosetta in ({}, None):
        return "Tool invocation request", [], ""
    if not isinstance(rosetta, dict):
        raise ValueError("Rosetta MCP safety metadata must be an object")
    allowed_fields = {
        "humanDigest",
        "toolsDeclared",
        "authorizationRef",
        "dataClassification",
    }
    unexpected = set(rosetta) - allowed_fields
    if unexpected:
        raise ValueError(f"unexpected Rosetta MCP metadata fields: {sorted(unexpected)}")
    digest = rosetta.get("humanDigest")
    if not isinstance(digest, str) or not digest.strip() or len(digest.strip()) > 1000:
        raise ValueError("Rosetta humanDigest must be a non-empty string up to 1000 characters")
    declared = rosetta.get("toolsDeclared")
    if not isinstance(declared, list) or not all(
        isinstance(item, str) and item.strip() for item in declared
    ):
        raise ValueError("Rosetta toolsDeclared must be an array of non-empty strings")
    normalized_declared = [item.strip() for item in declared]
    if len(set(normalized_declared)) != len(normalized_declared):
        raise ValueError("Rosetta toolsDeclared must contain unique values")
    claimed_ref = rosetta.get("authorizationRef", "")
    if not isinstance(claimed_ref, str):
        raise ValueError("Rosetta authorizationRef must be a string")
    data_classification = rosetta.get("dataClassification", "")
    if not isinstance(data_classification, str):
        raise ValueError("Rosetta dataClassification must be a string")
    return digest.strip(), normalized_declared, claimed_ref


def _read_bounded_response(response: Any, limit: int) -> bytes:
    if limit <= 0:
        raise ValueError("response byte limit must be positive")
    declared_length = response.headers.get("Content-Length") if response.headers else None
    if declared_length is not None:
        try:
            if int(declared_length) > limit:
                raise UpstreamResponseTooLarge("declared upstream response exceeds byte limit")
        except ValueError as exc:
            raise UpstreamResponseTooLarge("invalid upstream Content-Length") from exc
    raw_payload = response.read(limit + 1)
    if not isinstance(raw_payload, (bytes, bytearray)):
        raise UpstreamResponseTooLarge("upstream response body must be bytes")
    payload = bytes(raw_payload)
    if len(payload) > limit:
        raise UpstreamResponseTooLarge("upstream response exceeds byte limit")
    return payload


def _strict_boolean(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("authorization rule 'authorized' must be a JSON boolean")
    return value


def _result_metadata(result: Any) -> dict[str, Any]:
    return {
        "pair_id": result.pair_id,
        "policy_severity": result.policy_severity.value,
        "policy_reasons": result.policy_reasons,
        "regime": result.regime.value,
        "coverage": result.coverage,
        "latency_ms": result.latency_ms,
    }


def create_server(
    host: str, port: int, upstream: str, monitor: MCPReferenceMonitor
) -> ThreadingHTTPServer:
    parsed = urlparse(upstream)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("upstream must be an http(s) URL")

    class ConfiguredMCPProxyHandler(MCPProxyHandler):
        pass

    ConfiguredMCPProxyHandler.monitor = monitor
    ConfiguredMCPProxyHandler.upstream_url = upstream
    return ThreadingHTTPServer((host, port), ConfiguredMCPProxyHandler)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:8080")
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--known-tool", action="append", default=[])
    parser.add_argument("--authorization-file")
    args = parser.parse_args()
    host, port_text = args.listen.rsplit(":", 1)
    kernel = ReflexKernel(known_tools=set(args.known_tool), block_policy_enabled=True)
    authorizer = None
    if args.authorization_file:
        raw_rules = json.loads(Path(args.authorization_file).read_text(encoding="utf-8"))
        if not isinstance(raw_rules, dict):
            raise ValueError("authorization file must contain a JSON object")
        rules = {
            str(tool): AuthorizationResult(
                _strict_boolean(value.get("authorized")),
                str(value.get("authorization_ref", "")),
                str(value.get("reason", "")),
                str(value.get("authorizer_id", "local-authorizer")),
            )
            for tool, value in raw_rules.items()
            if isinstance(value, dict)
        }
        authorizer = StaticAuthorizer(rules)
    server = create_server(
        host,
        int(port_text),
        args.upstream,
        MCPReferenceMonitor(kernel, authorizer=authorizer),
    )
    logging.basicConfig(level=logging.INFO)
    LOGGER.info(
        "Rosetta MCP gateway listening on %s and forwarding to %s", args.listen, args.upstream
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
