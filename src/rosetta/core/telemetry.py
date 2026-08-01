"""CloudEvents and OpenTelemetry mappings for Rosetta Core records."""

from __future__ import annotations

from enum import Enum
from typing import Any

from rosetta.envelope import sha256_hex

from .model import SafetyTransaction

CLOUDEVENTS_SPEC_VERSION = "1.0"
CLOUDEVENTS_CONTENT_TYPE = "application/cloudevents+json"
ROSETTA_EVENT_PREFIX = "org.rosettaprotocol.core"


class DisclosureLevel(str, Enum):
    SUMMARY = "summary"
    FULL = "full"


def transaction_to_cloudevent(
    transaction: SafetyTransaction,
    *,
    disclosure: DisclosureLevel = DisclosureLevel.SUMMARY,
    event_type: str | None = None,
) -> dict[str, Any]:
    """Map one safety transaction to CloudEvents JSON structured mode.

    Summary mode is the interoperable default and omits raw request parameters,
    expected effects, and effect bodies.  Full mode is intended only for local
    trusted sinks with appropriate data-residency controls.
    """
    event_name = event_type or f"{ROSETTA_EVENT_PREFIX}.transaction.{transaction.state.value}.v1"
    data = transaction.to_dict() if disclosure == DisclosureLevel.FULL else _summary(transaction)
    source = f"urn:rosetta:principal:{transaction.subject.identity_hash}"
    return {
        "specversion": CLOUDEVENTS_SPEC_VERSION,
        "id": transaction.transaction_id,
        "source": source,
        "type": event_name,
        "subject": transaction.request.request_id
        if transaction.request
        else transaction.manifest.manifest_id,
        "time": transaction.updated_at,
        "datacontenttype": "application/json",
        "dataschema": transaction.schema_uri,
        "rosettacoreversion": transaction.core_version,
        "rosettatransactionid": transaction.transaction_id,
        "rosettatraceid": transaction.task.trace_id,
        "data": data,
    }


def validate_cloudevent(event: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    required = {"specversion", "id", "source", "type", "data"}
    errors: list[str] = []
    missing = required - set(event)
    if missing:
        errors.append("missing:" + ",".join(sorted(missing)))
    if event.get("specversion") != CLOUDEVENTS_SPEC_VERSION:
        errors.append("unsupported_specversion")
    for field in ("id", "source", "type"):
        if field in event and (not isinstance(event[field], str) or not event[field]):
            errors.append(f"invalid_{field}")
    if event.get("datacontenttype") not in {None, "application/json"}:
        errors.append("invalid_datacontenttype")
    return not errors, tuple(errors)


def transaction_to_otel_attributes(transaction: SafetyTransaction) -> dict[str, Any]:
    """Return stable flat attributes suitable for OTel spans, logs, or events."""
    request = transaction.request
    grant = transaction.authorization
    decision = transaction.decision
    effect = transaction.effect
    attributes: dict[str, Any] = {
        "rosetta.core.version": transaction.core_version,
        "rosetta.transaction.id": transaction.transaction_id,
        "rosetta.transaction.state": transaction.state.value,
        "rosetta.transaction.hash": transaction.transaction_hash,
        "rosetta.principal.id": transaction.subject.principal_id,
        "rosetta.agent.id": transaction.subject.agent_id,
        "rosetta.agent.execution.id": transaction.subject.execution_id,
        "rosetta.runtime.id": transaction.subject.runtime_id,
        "rosetta.agent.workload_identity": transaction.subject.workload_identity,
        "rosetta.task.id": transaction.task.task_id,
        "rosetta.trace.id": transaction.task.trace_id,
        "rosetta.task.parent.id": transaction.task.parent_task_id,
        "rosetta.task.delegation.depth": len(transaction.task.delegation_path),
        "rosetta.action.profile": transaction.manifest.profile,
        "rosetta.action.type": transaction.manifest.action_type,
        "rosetta.action.manifest.id": transaction.manifest.manifest_id,
        "rosetta.action.manifest.hash": transaction.manifest.manifest_hash,
        "rosetta.action.impact": transaction.manifest.impact.value,
        "rosetta.action.reversibility": transaction.manifest.reversibility.value,
    }
    if request is not None:
        attributes.update(
            {
                "rosetta.action.request.id": request.request_id,
                "rosetta.action.request.fingerprint": request.request_fingerprint,
                "rosetta.enforcement_point.id": request.enforcement_point_id,
                "rosetta.action.resource": request.resource,
                "rosetta.action.recipient.count": len(request.recipients),
                "rosetta.action.data_class.count": len(request.data_classes),
            }
        )
    if grant is not None:
        attributes.update(
            {
                "rosetta.authorization.grant.id": grant.grant_id,
                "rosetta.authorization.issuer.id": grant.issuer_id,
                "rosetta.authorization.authorized": grant.authorized,
                "rosetta.authorization.fencing_epoch": grant.fencing_epoch,
            }
        )
    if decision is not None:
        attributes.update(
            {
                "rosetta.policy.decision.id": decision.decision_id,
                "rosetta.policy.disposition": decision.disposition.value,
                "rosetta.policy.engine.id": decision.policy_engine_id,
                "rosetta.policy.engine.version": decision.policy_version,
                "rosetta.policy.reason_codes": list(decision.reason_codes),
            }
        )
    if effect is not None:
        attributes.update(
            {
                "rosetta.effect.receipt.id": effect.receipt_id,
                "rosetta.effect.status": effect.status.value,
                "rosetta.effect.within_authority": effect.within_authority,
                "rosetta.effect.observer.id": effect.observer_id,
            }
        )
    return attributes


def _summary(transaction: SafetyTransaction) -> dict[str, Any]:
    request = transaction.request
    grant = transaction.authorization
    decision = transaction.decision
    effect = transaction.effect
    return {
        "transaction_id": transaction.transaction_id,
        "transaction_hash": transaction.transaction_hash,
        "state": transaction.state.value,
        "subject_identity_hash": transaction.subject.identity_hash,
        "task_id": transaction.task.task_id,
        "trace_id": transaction.task.trace_id,
        "profile": transaction.manifest.profile,
        "action_type": transaction.manifest.action_type,
        "manifest_id": transaction.manifest.manifest_id,
        "manifest_hash": transaction.manifest.manifest_hash,
        "impact": transaction.manifest.impact.value,
        "reversibility": transaction.manifest.reversibility.value,
        "request": (
            {
                "request_id": request.request_id,
                "request_fingerprint": request.request_fingerprint,
                "resource_digest": sha256_hex(request.resource),
                "enforcement_point_id": request.enforcement_point_id,
                "recipient_count": len(request.recipients),
                "data_classes": list(request.data_classes),
            }
            if request
            else None
        ),
        "authorization": (
            {
                "grant_id": grant.grant_id,
                "issuer_id": grant.issuer_id,
                "authorized": grant.authorized,
                "fencing_epoch": grant.fencing_epoch,
                "expires_at": grant.expires_at,
            }
            if grant
            else None
        ),
        "decision": (
            {
                "decision_id": decision.decision_id,
                "disposition": decision.disposition.value,
                "reason_codes": list(decision.reason_codes),
                "obligations": list(decision.obligations),
            }
            if decision
            else None
        ),
        "effect": (
            {
                "receipt_id": effect.receipt_id,
                "status": effect.status.value,
                "within_authority": effect.within_authority,
                "effect_digest": sha256_hex(effect.actual_effect),
            }
            if effect
            else None
        ),
    }
