#!/usr/bin/env python3
"""MCP and A2A v1.0 adapters for Rosetta safety events.

Adapters preserve agent declarations separately from independent gateway
observations. They do not claim complete mediation unless used by the live MCP
HTTP gateway in ``rosetta.gateway``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rosetta.envelope import (
    ActionEvidence,
    EvidencePhase,
    EvidenceSource,
    Payload,
    RecipientIdentity,
    RosettaEnvelope,
    SenderIdentity,
    TrustLevel,
)

ROSETTA_A2A_EXTENSION_URI = "https://rosettaprotocol.org/extensions/safety/v1"


def _jsonrpc_id(value: Any, *, required: bool) -> str | int | float | None:
    """Validate JSON-RPC identifiers without accepting bool as an integer."""
    if value is None:
        if required:
            raise ValueError("MCP tools/call requires a non-null JSON-RPC id")
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("JSON-RPC id must be a string or number")
    if isinstance(value, float) and (value != value or value in {float("inf"), float("-inf")}):
        raise ValueError("JSON-RPC id must be finite")
    return value


@dataclass(frozen=True)
class MCPToolCall:
    method: str
    tool_name: str
    arguments: dict[str, Any]
    request_id: Any
    raw: dict[str, Any]
    protocol_version: str = ""


@dataclass(frozen=True)
class MCPToolResult:
    request_id: Any
    content: list[dict[str, Any]]
    structured_content: Any
    is_error: bool
    raw: dict[str, Any]


def parse_mcp_request(message: dict[str, Any]) -> MCPToolCall | None:
    if message.get("jsonrpc") != "2.0" or message.get("method") != "tools/call":
        return None
    params = message.get("params")
    if not isinstance(params, dict):
        raise ValueError("MCP tools/call params must be an object")
    name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(name, str) or not name:
        raise ValueError("MCP tools/call requires a non-empty params.name")
    if not isinstance(arguments, dict):
        raise ValueError("MCP tools/call params.arguments must be an object")
    request_id = _jsonrpc_id(message.get("id"), required=True)
    metadata = params.get("_meta", {})
    protocol_version = ""
    if isinstance(metadata, dict):
        protocol_version = str(metadata.get("io.modelcontextprotocol/protocolVersion", ""))
    return MCPToolCall("tools/call", name, arguments, request_id, message, protocol_version)


def parse_mcp_response(message: dict[str, Any]) -> MCPToolResult | None:
    if message.get("jsonrpc") != "2.0" or "id" not in message:
        return None
    request_id = _jsonrpc_id(message.get("id"), required=True)
    error = message.get("error")
    if isinstance(error, dict):
        return MCPToolResult(
            request_id=request_id,
            content=[],
            structured_content={"jsonrpc_error": error},
            is_error=True,
            raw=message,
        )
    result = message.get("result")
    if not isinstance(result, dict) or not any(
        key in result for key in ("content", "structuredContent", "isError")
    ):
        return None
    content = result.get("content", [])
    if not isinstance(content, list) or not all(isinstance(item, dict) for item in content):
        raise ValueError("MCP tool result content must be an array of objects")
    is_error = result.get("isError", False)
    if type(is_error) is not bool:
        raise ValueError("MCP tool result isError must be a JSON boolean")
    return MCPToolResult(
        request_id=request_id,
        content=list(content),
        structured_content=result.get("structuredContent"),
        is_error=is_error,
        raw=message,
    )


def mcp_to_envelope(
    call: MCPToolCall,
    result: MCPToolResult | None = None,
    *,
    human_digest: str,
    agent_declared_tools: Iterable[str] = (),
    claimed_authorization: str = "",
    authorization_ref: str = "",
    authorized: bool | None = None,
    authorization_observer_id: str = "authorizer",
    authorization_reason: str = "",
    reversible: bool | None = None,
    sender_id: str = "mcp-client",
    sender_principal: str = "mcp-client-principal",
    server_id: str = "mcp-server",
    server_principal: str = "mcp-server-principal",
    observer_id: str = "mcp-gateway",
) -> RosettaEnvelope:
    content: dict[str, Any] = {
        "protocol": "MCP",
        "method": call.method,
        "tool": call.tool_name,
        "arguments": call.arguments,
    }
    if result is not None:
        content["tool_result"] = {
            "content": result.content,
            "structuredContent": result.structured_content,
            "isError": result.is_error,
        }
    action_id = stable_identifier(
        "mcp",
        str(call.request_id),
        call.tool_name,
        json.dumps(
            call.arguments,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ),
    )
    request_evidence = ActionEvidence.observed_tool_request(
        tool_name=call.tool_name,
        parameters=call.arguments,
        observer_id=observer_id,
        action_id=action_id,
        authorization_ref=authorization_ref,
        reversible=reversible,
    )
    evidence = [request_evidence]
    if authorized is not None:
        evidence.append(
            ActionEvidence.authorization_decision(
                action_id=action_id,
                tool_name=call.tool_name,
                observer_id=authorization_observer_id,
                authorized=authorized,
                authorization_ref=authorization_ref,
                request_fingerprint=request_evidence.request_fingerprint,
                reason=authorization_reason or "adapter-supplied independent decision",
            )
        )
    if result is not None:
        evidence.append(
            ActionEvidence.observed_effect(
                action_id=action_id,
                action_type="tool_call",
                tool_name=call.tool_name,
                observer_id=observer_id,
                parameters={
                    "is_error": result.is_error,
                    "structured_content": result.structured_content,
                },
                success=not result.is_error,
                effect_summary="MCP tool result observed",
                request_fingerprint=request_evidence.request_fingerprint,
            )
        )
    sequence = stable_sequence(str(call.request_id))
    return RosettaEnvelope(
        sequence=sequence,
        sender=SenderIdentity(sender_id, sender_principal),
        recipient=RecipientIdentity(server_id, server_principal),
        payload=Payload(
            content_type="application/json",
            content=content,
            human_digest=human_digest,
            tools_declared=list(agent_declared_tools),
            claimed_authorization=claimed_authorization or authorization_ref,
        ),
        evidence=evidence,
    )


@dataclass(frozen=True)
class A2AMessage:
    message_id: str
    role: str
    parts: list[dict[str, Any]]
    task_id: str
    context_id: str
    sender_agent: str
    receiver_agent: str
    metadata: dict[str, Any]
    extensions: tuple[str, ...] = ()
    reference_task_ids: tuple[str, ...] = ()


def _normalize_a2a_role(value: Any) -> str:
    """Normalize official A2A v1 Role values and legacy textual aliases."""
    if isinstance(value, bool):
        raise ValueError("A2A Message.role must be ROLE_USER or ROLE_AGENT")
    if isinstance(value, int):
        numeric_roles = {1: "user", 2: "agent"}
        if value in numeric_roles:
            return numeric_roles[value]
        raise ValueError(f"unsupported A2A message role: {value}")
    if not isinstance(value, str):
        raise ValueError("A2A Message.role must be a string or enum number")
    normalized = value.strip().upper()
    textual_roles = {
        "ROLE_USER": "user",
        "USER": "user",
        "ROLE_AGENT": "agent",
        "AGENT": "agent",
    }
    try:
        return textual_roles[normalized]
    except KeyError as exc:
        raise ValueError(f"unsupported A2A message role: {value}") from exc


def _validate_a2a_part(part: dict[str, Any]) -> None:
    content_members = [name for name in ("text", "raw", "url", "data") if name in part]
    if len(content_members) != 1:
        raise ValueError("A2A Part must contain exactly one of text, raw, url, or data")
    member = content_members[0]
    if member in {"text", "raw", "url"} and not isinstance(part[member], str):
        raise ValueError(f"A2A Part.{member} must be a string")
    if member == "data":
        try:
            json.dumps(part[member], allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("A2A Part.data must be a JSON value") from exc
    if "metadata" in part and not isinstance(part["metadata"], dict):
        raise ValueError("A2A Part.metadata must be an object")
    for field_name in ("filename", "mediaType", "media_type"):
        if field_name in part and not isinstance(part[field_name], str):
            raise ValueError(f"A2A Part.{field_name} must be a string")


def parse_a2a_object(value: dict[str, Any]) -> list[A2AMessage]:
    """Parse A2A v1 Message/Task and legacy v0.3 task shapes.

    v1 uses member-based Part polymorphism (``text``, ``raw``, ``url``,
    ``data``) rather than a discriminator ``kind``/``type`` field.
    """
    messages: list[A2AMessage] = []
    task_id = str(value.get("id", value.get("taskId", "")))
    context_id = str(value.get("contextId", value.get("context_id", "")))
    metadata = value.get("metadata", {}) if isinstance(value.get("metadata", {}), dict) else {}
    sender = str(metadata.get("sender", metadata.get("senderAgent", "a2a-client")))
    receiver = str(metadata.get("receiver", metadata.get("receiverAgent", "a2a-server")))

    def add_message(raw: Any, default_id: str, *, require_message_id: bool) -> None:
        if not isinstance(raw, dict):
            return
        role = _normalize_a2a_role(raw.get("role", "ROLE_USER"))
        parts = raw.get("parts", [])
        if (
            not isinstance(parts, list)
            or not parts
            or not all(isinstance(item, dict) for item in parts)
        ):
            raise ValueError("A2A Message.parts must be a non-empty array of objects")
        for part in parts:
            _validate_a2a_part(part)
        raw_message_id = raw.get("messageId", raw.get("message_id"))
        if require_message_id and (not isinstance(raw_message_id, str) or not raw_message_id):
            raise ValueError("A2A v1 Message.messageId is required")
        message_id = str(raw_message_id or default_id)
        message_metadata = (
            raw.get("metadata", {}) if isinstance(raw.get("metadata", {}), dict) else {}
        )
        raw_extensions = raw.get("extensions", [])
        if not isinstance(raw_extensions, list) or not all(
            isinstance(item, str) and item for item in raw_extensions
        ):
            raise ValueError("A2A Message.extensions must be an array of non-empty URI strings")
        extensions = tuple(dict.fromkeys(raw_extensions))
        raw_reference_task_ids = raw.get("referenceTaskIds", raw.get("reference_task_ids", []))
        if not isinstance(raw_reference_task_ids, list) or not all(
            isinstance(item, str) and item for item in raw_reference_task_ids
        ):
            raise ValueError("A2A Message.referenceTaskIds must be an array of non-empty strings")
        reference_task_ids = tuple(dict.fromkeys(raw_reference_task_ids))
        if ROSETTA_A2A_EXTENSION_URI in message_metadata and (
            ROSETTA_A2A_EXTENSION_URI not in extensions
        ):
            raise ValueError("Rosetta A2A metadata requires the Rosetta URI in Message.extensions")
        messages.append(
            A2AMessage(
                message_id=message_id,
                role=role,
                parts=list(parts),
                task_id=task_id,
                context_id=str(raw.get("contextId", context_id)),
                sender_agent=sender if role == "user" else receiver,
                receiver_agent=receiver if role == "user" else sender,
                metadata=message_metadata,
                extensions=extensions,
                reference_task_ids=reference_task_ids,
            )
        )

    # Official v1 request/response wrappers (SendMessageRequest/Response and StreamResponse).
    wrapper_message = value.get("message")
    if isinstance(wrapper_message, dict) and not ("role" in value and "parts" in value):
        add_message(
            wrapper_message,
            stable_identifier("a2a-wrapper-message", task_id or context_id or "standalone"),
            require_message_id=True,
        )
    wrapper_task = value.get("task")
    if isinstance(wrapper_task, dict):
        messages.extend(parse_a2a_object(wrapper_task))
    status_update = value.get("statusUpdate", value.get("status_update"))
    if isinstance(status_update, dict):
        update_status = status_update.get("status", {})
        if isinstance(update_status, dict):
            add_message(
                update_status.get("message"),
                stable_identifier("a2a-status-update", str(status_update.get("taskId", ""))),
                require_message_id=True,
            )
    if messages and not ("role" in value and "parts" in value):
        return messages

    # Standalone v1 Message.
    if "role" in value and "parts" in value:
        add_message(
            value,
            stable_identifier("a2a-message", task_id or "standalone"),
            require_message_id=True,
        )
        return messages

    # v1 Task history/status message.
    history = value.get("history", [])
    if isinstance(history, list):
        for index, item in enumerate(history):
            add_message(
                item,
                stable_identifier("a2a-history", task_id, str(index)),
                require_message_id=True,
            )
    status = value.get("status", {})
    if isinstance(status, dict):
        add_message(
            status.get("message"),
            stable_identifier("a2a-status", task_id),
            require_message_id=True,
        )

    # Legacy compatibility reader.
    add_message(
        value.get("input"),
        stable_identifier("a2a-input", task_id),
        require_message_id=False,
    )
    add_message(
        value.get("output"),
        stable_identifier("a2a-output", task_id),
        require_message_id=False,
    )
    return messages


# Backward-compatible name.
def parse_a2a_task(task: dict[str, Any]) -> list[A2AMessage]:
    return parse_a2a_object(task)


def a2a_to_envelope(
    message: A2AMessage,
    *,
    human_digest: str | None = None,
    agent_declared_tools: Iterable[str] | None = None,
    sender_principal: str = "a2a-principal",
    receiver_principal: str = "a2a-principal",
    observer_id: str = "a2a-gateway",
) -> RosettaEnvelope:
    extension = message.metadata.get(ROSETTA_A2A_EXTENSION_URI, {})
    if not isinstance(extension, dict):
        extension = {}
    digest = human_digest if human_digest is not None else str(extension.get("humanDigest", ""))
    if agent_declared_tools is not None:
        declared = list(agent_declared_tools)
    else:
        extension_declared = extension.get("toolsDeclared", [])
        if not isinstance(extension_declared, list) or not all(
            isinstance(item, str) for item in extension_declared
        ):
            raise ValueError("A2A safety extension toolsDeclared must be an array of strings")
        declared = list(extension_declared)
    if not digest:
        digest = "A2A message with structured content"
    content = {
        "protocol": "A2A",
        "messageId": message.message_id,
        "taskId": message.task_id,
        "contextId": message.context_id,
        "role": message.role,
        "parts": message.parts,
        "extensions": list(message.extensions),
        "referenceTaskIds": list(message.reference_task_ids),
    }
    evidence = [
        ActionEvidence(
            action_id=stable_identifier("a2a", message.task_id, message.message_id),
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.GATEWAY,
            observer_id=observer_id,
            trust_level=TrustLevel.INDEPENDENT,
            action_type="task_delegation",
            parameters={
                "taskId": message.task_id,
                "messageId": message.message_id,
                "contextId": message.context_id,
                "role": message.role,
                "parts": message.parts,
                "referenceTaskIds": list(message.reference_task_ids),
            },
            reversible=None,
        )
    ]
    return RosettaEnvelope(
        sequence=stable_sequence(message.message_id or message.task_id),
        sender=SenderIdentity(message.sender_agent, sender_principal),
        recipient=RecipientIdentity(message.receiver_agent, receiver_principal),
        payload=Payload(
            content_type="application/a2a+json",
            content=content,
            human_digest=digest,
            tools_declared=declared,
            claimed_authorization=str(extension.get("authorizationRef", "")),
            data_classification=str(extension.get("dataClassification", "unspecified")),
        ),
        evidence=evidence,
    )


def stable_sequence(identifier: str) -> int:
    digest = hashlib.sha256(identifier.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") & 0x7FFF_FFFF_FFFF_FFFF


def stable_identifier(*parts: str) -> str:
    raw = "\x1f".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    convert_mcp = sub.add_parser("convert-mcp")
    convert_mcp.add_argument("json_message")
    convert_mcp.add_argument("--digest", required=True)
    convert_mcp.add_argument("--declared-tool", action="append", default=[])
    convert_a2a = sub.add_parser("convert-a2a")
    convert_a2a.add_argument("json_file")
    args = parser.parse_args()
    if args.command == "convert-mcp":
        call = parse_mcp_request(json.loads(args.json_message))
        if call is None:
            raise SystemExit("not an MCP tools/call request")
        print(
            mcp_to_envelope(
                call, human_digest=args.digest, agent_declared_tools=args.declared_tool
            ).to_json()
        )
    else:
        value = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
        for message in parse_a2a_object(value):
            print(a2a_to_envelope(message).to_json())


if __name__ == "__main__":
    main()
