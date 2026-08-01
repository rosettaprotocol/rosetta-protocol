"""Rosetta Core binding for MCP ``tools/call`` and tool results.

The binding is complementary to MCP: it uses MCP's namespaced ``_meta`` maps
and does not alter JSON-RPC methods or tool semantics.  Agent-authored metadata
contains only structured intent.  The gateway independently constructs the
ActionRequest from the actual ``params.name`` and ``params.arguments`` fields.
"""

from __future__ import annotations

from typing import Any, cast

from rosetta.adapters import MCPToolCall, parse_mcp_request

from .model import (
    ActionManifest,
    ActionRequest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    SafetyTransaction,
    TaskContext,
)
from .profiles import ACTION_TOOL_CALL, PROFILE_TOOL

MCP_CORE_METADATA_KEY = "org.rosettaprotocol/core"
MCP_CORE_EXTENSION_URI = "https://rosettaprotocol.org/extensions/mcp/core/v1"
MCP_CORE_SCHEMA_URI = "https://rosettaprotocol.org/schemas/core/mcp-intent-1.0.json"


class MCPBindingError(ValueError):
    pass


def build_mcp_transaction(
    message: dict[str, Any],
    *,
    subject: IdentityRef,
    task: TaskContext,
    enforcement_point_id: str,
    strict_extension: bool = True,
) -> SafetyTransaction:
    call = parse_mcp_request(message)
    if call is None:
        raise MCPBindingError("message is not an MCP tools/call request")
    metadata = _metadata(message)
    if metadata is None:
        if strict_extension:
            raise MCPBindingError("MCP request does not carry Rosetta Core intent metadata")
        manifest = _fallback_manifest(call)
    else:
        manifest = manifest_from_mcp_metadata(metadata, call)
    request = ActionRequest(
        manifest_id=manifest.manifest_id,
        subject=subject,
        task=task,
        profile=manifest.profile,
        action_type=manifest.action_type,
        resource=f"mcp:tool:{call.tool_name}",
        parameters={"tool_name": call.tool_name, "arguments": call.arguments},
        enforcement_point_id=enforcement_point_id,
        data_classes=manifest.data_classes,
        recipients=manifest.expected_recipients,
        requested_effect=manifest.expected_effect,
        request_id=str(call.request_id),
    )
    transaction = SafetyTransaction(subject=subject, task=task, manifest=manifest)
    transaction.attach_request(request)
    return transaction


def manifest_from_mcp_metadata(metadata: dict[str, Any], call: MCPToolCall) -> ActionManifest:
    allowed = {
        "manifestId",
        "profile",
        "actionType",
        "purpose",
        "humanSummary",
        "reversibility",
        "impact",
        "dataClasses",
        "expectedRecipients",
        "expectedResources",
        "expectedEffect",
        "authorizationRef",
        "taskId",
        "traceId",
        "parentTaskId",
        "delegationPath",
    }
    unexpected = set(metadata) - allowed
    if unexpected:
        raise MCPBindingError(f"unexpected Rosetta Core MCP fields: {sorted(unexpected)}")
    profile = metadata.get("profile", PROFILE_TOOL)
    action_type = metadata.get("actionType", ACTION_TOOL_CALL)
    if profile != PROFILE_TOOL or action_type != ACTION_TOOL_CALL:
        raise MCPBindingError("MCP tools/call must use the Rosetta tool profile and action type")
    purpose = _required_string(metadata, "purpose")
    human_summary = _required_string(metadata, "humanSummary")
    reversibility = _enum_value(metadata, "reversibility", Reversibility)
    impact = _enum_value(metadata, "impact", ImpactClass)
    expected_resources = tuple(metadata.get("expectedResources", ()))
    actual_resource = f"mcp:tool:{call.tool_name}"
    if expected_resources and actual_resource not in expected_resources:
        raise MCPBindingError("intent metadata does not declare the observed MCP tool resource")
    return ActionManifest(
        manifest_id=str(metadata.get("manifestId") or __import__("uuid").uuid4()),
        profile=profile,
        action_type=action_type,
        purpose=purpose,
        human_summary=human_summary,
        reversibility=reversibility,
        impact=impact,
        data_classes=_string_array(metadata, "dataClasses"),
        expected_recipients=_string_array(metadata, "expectedRecipients"),
        expected_resources=expected_resources or (actual_resource,),
        expected_effect=_object(metadata, "expectedEffect"),
    )


def mcp_intent_metadata(
    manifest: ActionManifest,
    task: TaskContext | None = None,
    *,
    authorization_ref: str = "",
) -> dict[str, Any]:
    if manifest.profile != PROFILE_TOOL or manifest.action_type != ACTION_TOOL_CALL:
        raise MCPBindingError("MCP intent metadata requires the tool action profile")
    value: dict[str, Any] = {
        "manifestId": manifest.manifest_id,
        "profile": manifest.profile,
        "actionType": manifest.action_type,
        "purpose": manifest.purpose,
        "humanSummary": manifest.human_summary,
        "reversibility": manifest.reversibility.value,
        "impact": manifest.impact.value,
        "dataClasses": list(manifest.data_classes),
        "expectedRecipients": list(manifest.expected_recipients),
        "expectedResources": list(manifest.expected_resources),
        "expectedEffect": manifest.expected_effect,
    }
    if task is not None:
        value.update(
            {
                "taskId": task.task_id,
                "traceId": task.trace_id,
                "parentTaskId": task.parent_task_id,
                "delegationPath": list(task.delegation_path),
            }
        )
    if authorization_ref:
        # This is an untrusted correlation hint only. Authority is supplied by
        # an independent AuthorizationProvider at the enforcement point.
        value["authorizationRef"] = authorization_ref
    return value


def inject_mcp_intent(
    message: dict[str, Any],
    manifest: ActionManifest,
    task: TaskContext | None = None,
    *,
    authorization_ref: str = "",
) -> dict[str, Any]:
    result = __import__("copy").deepcopy(message)
    call = parse_mcp_request(result)
    if call is None:
        raise MCPBindingError("message is not an MCP tools/call request")
    params = result.setdefault("params", {})
    meta = params.setdefault("_meta", {})
    if not isinstance(meta, dict):
        raise MCPBindingError("MCP params._meta must be an object")
    meta[MCP_CORE_METADATA_KEY] = mcp_intent_metadata(
        manifest, task, authorization_ref=authorization_ref
    )
    return cast(dict[str, Any], result)


def attach_mcp_receipt(
    response: dict[str, Any],
    transaction: SafetyTransaction,
) -> dict[str, Any]:
    """Attach a Core receipt to either an MCP result or JSON-RPC error.

    MCP tool results carry metadata in ``result._meta``.  JSON-RPC protocol
    errors have no result object, so Rosetta uses the standard ``error.data``
    extension point without changing the error code or message.
    """
    result = __import__("copy").deepcopy(response)
    receipt = {
        "transactionId": transaction.transaction_id,
        "transactionHash": transaction.transaction_hash,
        "state": transaction.state.value,
        "requestFingerprint": (
            transaction.request.request_fingerprint if transaction.request else ""
        ),
        "decision": transaction.decision.to_dict() if transaction.decision else None,
        "effectReceipt": transaction.effect.to_dict() if transaction.effect else None,
    }
    payload = result.get("result")
    if isinstance(payload, dict):
        meta = payload.setdefault("_meta", {})
        if not isinstance(meta, dict):
            raise MCPBindingError("MCP result._meta must be an object")
        meta[MCP_CORE_METADATA_KEY] = receipt
        return cast(dict[str, Any], result)
    error = result.get("error")
    if isinstance(error, dict):
        data = error.setdefault("data", {})
        if not isinstance(data, dict):
            raise MCPBindingError("MCP error.data must be an object")
        data[MCP_CORE_METADATA_KEY] = receipt
        return cast(dict[str, Any], result)
    raise MCPBindingError("MCP response must contain a result or error object")


def extract_mcp_receipt(response: dict[str, Any]) -> dict[str, Any] | None:
    result = response.get("result")
    if isinstance(result, dict):
        meta = result.get("_meta")
        if isinstance(meta, dict):
            value = meta.get(MCP_CORE_METADATA_KEY)
            if value is not None:
                if not isinstance(value, dict):
                    raise MCPBindingError("Rosetta Core MCP receipt metadata must be an object")
                return value
    error = response.get("error")
    if isinstance(error, dict):
        data = error.get("data")
        if isinstance(data, dict):
            value = data.get(MCP_CORE_METADATA_KEY)
            if value is not None:
                if not isinstance(value, dict):
                    raise MCPBindingError("Rosetta Core MCP error receipt must be an object")
                return value
    return None


def tool_capability_metadata(*, required: bool = False) -> dict[str, Any]:
    return {
        "extension": MCP_CORE_EXTENSION_URI,
        "schema": MCP_CORE_SCHEMA_URI,
        "required": required,
        "coreVersion": "1.0",
    }


def _metadata(message: dict[str, Any]) -> dict[str, Any] | None:
    params = message.get("params")
    if not isinstance(params, dict):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return None
    value = meta.get(MCP_CORE_METADATA_KEY)
    if value is None:
        return None
    if not isinstance(value, dict):
        raise MCPBindingError("Rosetta Core MCP metadata must be an object")
    return value


def _fallback_manifest(call: MCPToolCall) -> ActionManifest:
    return ActionManifest(
        profile=PROFILE_TOOL,
        action_type=ACTION_TOOL_CALL,
        purpose="unstructured_mcp_tool_request",
        human_summary=f"Invoke MCP tool {call.tool_name}",
        reversibility=Reversibility.UNKNOWN,
        impact=ImpactClass.HIGH,
        expected_resources=(f"mcp:tool:{call.tool_name}",),
        expected_effect={"status": "unknown"},
    )


def _required_string(value: dict[str, Any], key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item.strip():
        raise MCPBindingError(f"Rosetta Core MCP field {key} must be a non-empty string")
    return item.strip()


def _string_array(value: dict[str, Any], key: str) -> tuple[str, ...]:
    item = value.get(key, [])
    if not isinstance(item, list) or not all(isinstance(element, str) for element in item):
        raise MCPBindingError(f"Rosetta Core MCP field {key} must be an array of strings")
    return tuple(item)


def _object(value: dict[str, Any], key: str) -> dict[str, Any]:
    item = value.get(key, {})
    if not isinstance(item, dict):
        raise MCPBindingError(f"Rosetta Core MCP field {key} must be an object")
    return item


def _enum_value(value: dict[str, Any], key: str, enum_type: type[Any]) -> Any:
    item = value.get(key)
    try:
        return enum_type(item)
    except (TypeError, ValueError) as exc:
        raise MCPBindingError(f"Rosetta Core MCP field {key} has an invalid value") from exc
