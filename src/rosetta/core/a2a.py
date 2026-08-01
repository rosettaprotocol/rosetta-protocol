"""Rosetta Core A2A v1 extension binding.

A2A explicitly supports URI-identified extensions carried in Message, Artifact,
and Task metadata.  This module uses that extension mechanism without changing
A2A's core structures, methods, task states, or protocol bindings.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from typing import Any, cast

from .model import (
    ActionManifest,
    ActionRequest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    SafetyTransaction,
    TaskContext,
)
from .profiles import ACTION_AGENT_DELEGATE, PROFILE_AGENT_DELEGATION

A2A_CORE_EXTENSION_URI = "https://rosettaprotocol.org/extensions/core/v1"
A2A_CORE_SCHEMA_URI = "https://rosettaprotocol.org/schemas/core/a2a-extension-1.0.json"


class A2ABindingError(ValueError):
    pass


def build_a2a_transaction(
    message: dict[str, Any],
    *,
    subject: IdentityRef,
    recipient: IdentityRef,
    enforcement_point_id: str,
    strict_extension: bool = True,
) -> SafetyTransaction:
    normalized = _unwrap_message(message)
    metadata = normalized.get("metadata", {})
    extensions = normalized.get("extensions", [])
    if not isinstance(metadata, dict):
        raise A2ABindingError("A2A Message metadata must be an object")
    if not isinstance(extensions, list) or not all(isinstance(item, str) for item in extensions):
        raise A2ABindingError("A2A Message extensions must be an array of URI strings")
    extension = metadata.get(A2A_CORE_EXTENSION_URI)
    if extension is None:
        if strict_extension:
            raise A2ABindingError("A2A Message does not carry the Rosetta Core extension")
        extension = _fallback_extension(normalized)
    if A2A_CORE_EXTENSION_URI not in extensions and strict_extension:
        raise A2ABindingError("A2A Message metadata uses Rosetta without extension activation")
    if not isinstance(extension, dict):
        raise A2ABindingError("Rosetta Core A2A extension metadata must be an object")

    message_id = _required_string(normalized, "messageId")
    context_id = str(normalized.get("contextId") or message_id)
    task_id = str(extension.get("taskId") or context_id)
    trace_id = str(extension.get("traceId") or context_id)
    purpose = _required_string(extension, "purpose")
    manifest = ActionManifest(
        manifest_id=str(extension.get("manifestId") or uuid.uuid4()),
        profile=_exact(extension, "profile", PROFILE_AGENT_DELEGATION),
        action_type=_exact(extension, "actionType", ACTION_AGENT_DELEGATE),
        purpose=purpose,
        human_summary=_required_string(extension, "humanSummary"),
        reversibility=_enum_value(extension, "reversibility", Reversibility),
        impact=_enum_value(extension, "impact", ImpactClass),
        data_classes=_string_array(extension, "dataClasses"),
        expected_recipients=(recipient.identity_hash,),
        expected_resources=(f"a2a:agent:{recipient.agent_id}",),
        expected_effect=_object(extension, "expectedEffect"),
    )
    task = TaskContext(
        task_id=task_id,
        trace_id=trace_id,
        purpose=purpose,
        parent_task_id=str(extension.get("parentTaskId") or ""),
        delegation_path=tuple(extension.get("delegationPath", ())),
    )
    parts = normalized.get("parts")
    if not isinstance(parts, list) or not parts:
        raise A2ABindingError("A2A Message parts must be a non-empty array")
    part_digest = hashlib.sha256(
        json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    request = ActionRequest(
        manifest_id=manifest.manifest_id,
        subject=subject,
        task=task,
        profile=manifest.profile,
        action_type=manifest.action_type,
        resource=f"a2a:agent:{recipient.agent_id}",
        parameters={
            "delegate_agent_id": recipient.agent_id,
            "delegated_task_id": task.task_id,
            "message_id": message_id,
            "parts_digest": part_digest,
            "reference_task_ids": normalized.get("referenceTaskIds", []),
        },
        enforcement_point_id=enforcement_point_id,
        recipients=(recipient.identity_hash,),
        data_classes=manifest.data_classes,
        requested_effect=manifest.expected_effect,
        request_id=message_id,
    )
    transaction = SafetyTransaction(subject=subject, task=task, manifest=manifest)
    transaction.attach_request(request)
    return transaction


def a2a_intent_extension(
    manifest: ActionManifest,
    task: TaskContext,
    *,
    authorization_ref: str = "",
) -> dict[str, Any]:
    if manifest.profile != PROFILE_AGENT_DELEGATION:
        raise A2ABindingError("A2A delegation requires the agent-delegation profile")
    value: dict[str, Any] = {
        "manifestId": manifest.manifest_id,
        "profile": manifest.profile,
        "actionType": manifest.action_type,
        "purpose": manifest.purpose,
        "humanSummary": manifest.human_summary,
        "reversibility": manifest.reversibility.value,
        "impact": manifest.impact.value,
        "dataClasses": list(manifest.data_classes),
        "expectedEffect": manifest.expected_effect,
        "taskId": task.task_id,
        "traceId": task.trace_id,
        "parentTaskId": task.parent_task_id,
        "delegationPath": list(task.delegation_path),
    }
    if authorization_ref:
        value["authorizationRef"] = authorization_ref
    return value


def inject_a2a_intent(
    message: dict[str, Any],
    manifest: ActionManifest,
    task: TaskContext,
    *,
    authorization_ref: str = "",
) -> dict[str, Any]:
    result = copy.deepcopy(message)
    normalized = _unwrap_message(result)
    extensions = normalized.setdefault("extensions", [])
    if not isinstance(extensions, list):
        raise A2ABindingError("A2A Message extensions must be an array")
    if A2A_CORE_EXTENSION_URI not in extensions:
        extensions.append(A2A_CORE_EXTENSION_URI)
    metadata = normalized.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        raise A2ABindingError("A2A Message metadata must be an object")
    metadata[A2A_CORE_EXTENSION_URI] = a2a_intent_extension(
        manifest, task, authorization_ref=authorization_ref
    )
    return result


def attach_a2a_receipt(
    message_or_task: dict[str, Any],
    transaction: SafetyTransaction,
) -> dict[str, Any]:
    result = copy.deepcopy(message_or_task)
    target = _receipt_target(result)
    extensions = target.setdefault("extensions", [])
    if isinstance(extensions, list) and A2A_CORE_EXTENSION_URI not in extensions:
        extensions.append(A2A_CORE_EXTENSION_URI)
    metadata = target.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        raise A2ABindingError("A2A metadata must be an object")
    metadata[A2A_CORE_EXTENSION_URI] = {
        "transactionId": transaction.transaction_id,
        "transactionHash": transaction.transaction_hash,
        "state": transaction.state.value,
        "decision": transaction.decision.to_dict() if transaction.decision else None,
        "effectReceipt": transaction.effect.to_dict() if transaction.effect else None,
    }
    return result


def declare_agent_card_extension(
    agent_card: dict[str, Any],
    *,
    required: bool = False,
) -> dict[str, Any]:
    result = copy.deepcopy(agent_card)
    capabilities = result.setdefault("capabilities", {})
    if not isinstance(capabilities, dict):
        raise A2ABindingError("Agent Card capabilities must be an object")
    extensions = capabilities.setdefault("extensions", [])
    if not isinstance(extensions, list):
        raise A2ABindingError("Agent Card capabilities.extensions must be an array")
    extensions[:] = [
        item
        for item in extensions
        if not isinstance(item, dict) or item.get("uri") != A2A_CORE_EXTENSION_URI
    ]
    extensions.append(
        {
            "uri": A2A_CORE_EXTENSION_URI,
            "description": "Rosetta Core safety transaction lifecycle and receipts",
            "required": required,
            "params": {
                "coreVersion": "1.0",
                "schema": A2A_CORE_SCHEMA_URI,
                "modes": ["observe", "shadow", "enforce", "federated"],
            },
        }
    )
    return result


def agent_card_supports_core(agent_card: dict[str, Any]) -> bool:
    capabilities = agent_card.get("capabilities")
    if not isinstance(capabilities, dict):
        return False
    extensions = capabilities.get("extensions")
    return isinstance(extensions, list) and any(
        isinstance(item, dict) and item.get("uri") == A2A_CORE_EXTENSION_URI for item in extensions
    )


def _unwrap_message(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("jsonrpc") == "2.0":
        params = value.get("params")
        if not isinstance(params, dict):
            raise A2ABindingError("A2A JSON-RPC params must be an object")
        message = params.get("message")
        if not isinstance(message, dict):
            raise A2ABindingError("A2A SendMessage params.message must be an object")
        return message
    if "message" in value:
        message = value["message"]
        if not isinstance(message, dict):
            raise A2ABindingError("A2A request message must be an object")
        return message
    return value


def _receipt_target(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("jsonrpc") == "2.0":
        result = value.get("result")
        if isinstance(result, dict):
            if isinstance(result.get("message"), dict):
                return cast(dict[str, Any], result["message"])
            if isinstance(result.get("task"), dict):
                return cast(dict[str, Any], result["task"])
        error = value.get("error")
        if isinstance(error, dict):
            data = error.setdefault("data", [])
            if not isinstance(data, list):
                raise A2ABindingError("A2A JSON-RPC error.data must be an array")
            detail = {
                "@type": "type.rosettaprotocol.org/RosettaCoreReceipt",
                "metadata": {},
                "extensions": [],
            }
            data.append(detail)
            return detail
    if "message" in value and isinstance(value["message"], dict):
        return value["message"]
    if "task" in value and isinstance(value["task"], dict):
        return value["task"]
    return value


def _fallback_extension(message: dict[str, Any]) -> dict[str, Any]:
    return {
        "purpose": "unstructured_a2a_delegation",
        "humanSummary": "Delegate an A2A task",
        "reversibility": Reversibility.UNKNOWN.value,
        "impact": ImpactClass.HIGH.value,
        "expectedEffect": {"delegation_status": "unknown"},
        "taskId": str(message.get("contextId") or message.get("messageId") or uuid.uuid4()),
        "traceId": str(message.get("contextId") or uuid.uuid4()),
    }


def _required_string(value: dict[str, Any], key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item.strip():
        raise A2ABindingError(f"A2A field {key} must be a non-empty string")
    return item.strip()


def _string_array(value: dict[str, Any], key: str) -> tuple[str, ...]:
    item = value.get(key, [])
    if not isinstance(item, list) or not all(isinstance(element, str) for element in item):
        raise A2ABindingError(f"A2A extension field {key} must be an array of strings")
    return tuple(item)


def _object(value: dict[str, Any], key: str) -> dict[str, Any]:
    item = value.get(key, {})
    if not isinstance(item, dict):
        raise A2ABindingError(f"A2A extension field {key} must be an object")
    return item


def _enum_value(value: dict[str, Any], key: str, enum_type: type[Any]) -> Any:
    try:
        return enum_type(value.get(key))
    except (TypeError, ValueError) as exc:
        raise A2ABindingError(f"A2A extension field {key} has an invalid value") from exc


def _exact(value: dict[str, Any], key: str, expected: str) -> str:
    actual = value.get(key, expected)
    if actual != expected:
        raise A2ABindingError(f"A2A extension field {key} must be {expected!r}")
    return expected
