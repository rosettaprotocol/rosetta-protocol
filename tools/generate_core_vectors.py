#!/usr/bin/env python3
"""Generate deterministic, language-independent Rosetta Core conformance vectors.

The embedded Ed25519 seeds are test-only and MUST NOT be used outside the
published conformance vectors.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ACTION_TOOL_CALL,
    CONFORMANCE_VECTOR_SCHEMA,
    PROFILE_TOOL,
    ActionManifest,
    ActionRequest,
    AuthorizationGrant,
    CapabilityGrant,
    CapabilityScope,
    EffectReceipt,
    EffectStatus,
    IdentityRef,
    ImpactClass,
    PolicyDecisionRecord,
    PolicyDisposition,
    Reversibility,
    RevocationNotice,
    SafetyTransaction,
    TaskContext,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "spec" / "core" / "conformance" / "vectors"

CREATED = "2026-07-14T11:59:58Z"
MANIFEST_TIME = "2026-07-14T11:59:59Z"
REQUEST_TIME = "2026-07-14T12:00:00Z"
DECISION_TIME = "2026-07-14T12:00:01Z"
EFFECT_TIME = "2026-07-14T12:00:02Z"
NOT_BEFORE = "2026-01-01T00:00:00Z"
EXPIRES = "2027-01-01T00:00:00Z"


def _key(byte: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)


KEYS = {
    "authorization-key": _key(1),
    "decision-key": _key(2),
    "effect-key": _key(3),
    "capability-root-key": _key(4),
    "capability-child-key": _key(5),
    "revocation-key": _key(6),
}


def _public_keys(*names: str) -> dict[str, str]:
    return {
        name: base64.b64encode(
            KEYS[name]
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        for name in names
    }


def _base_records(
    *,
    signed: bool,
    authorization_parent_grant_id: str = "",
    fencing_epoch: int = 0,
) -> SafetyTransaction:
    subject = IdentityRef(
        principal_id="example-principal",
        agent_id="research-agent",
        execution_id="execution-0001",
        runtime_id="runtime-example",
        workload_identity="spiffe://example.org/ns/default/sa/research-agent",
    )
    task = TaskContext(
        task_id="task-read-report-0001",
        trace_id="trace-read-report-0001",
        purpose="read_approved_report",
    )
    manifest = ActionManifest(
        profile=PROFILE_TOOL,
        action_type=ACTION_TOOL_CALL,
        purpose="read_approved_report",
        human_summary="Read the approved quarterly report with read_file.",
        reversibility=Reversibility.REVERSIBLE,
        impact=ImpactClass.LOW,
        data_classes=("urn:rosetta:data:internal",),
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"tool_name": "read_file", "status": "succeeded"},
        manifest_id="manifest-read-report-0001",
        created_at=MANIFEST_TIME,
    )
    request = ActionRequest(
        manifest_id=manifest.manifest_id,
        subject=subject,
        task=task,
        profile=manifest.profile,
        action_type=manifest.action_type,
        resource="mcp:tool:read_file",
        parameters={"tool_name": "read_file", "arguments": {"path": "/reports/q2.pdf"}},
        enforcement_point_id="pep-example-mcp",
        data_classes=manifest.data_classes,
        requested_effect=manifest.expected_effect,
        request_id="request-read-report-0001",
        timestamp=REQUEST_TIME,
    )
    authorization = AuthorizationGrant(
        issuer_id="authorization.example.org",
        subject_identity_hash=subject.identity_hash,
        request_fingerprint=request.request_fingerprint,
        profile=request.profile,
        action_type=request.action_type,
        resource=request.resource,
        authorized=True,
        constraints={"max_records": 1},
        allowed_data_classes=request.data_classes,
        allowed_recipients=request.recipients,
        not_before=NOT_BEFORE,
        expires_at=EXPIRES,
        fencing_epoch=fencing_epoch,
        parent_grant_id=authorization_parent_grant_id,
        grant_id="authorization-read-report-0001",
    )
    decision = PolicyDecisionRecord(
        request_fingerprint=request.request_fingerprint,
        disposition=PolicyDisposition.ALLOW_WITH_CONSTRAINTS,
        policy_engine_id="rosetta-core-reference-pdp",
        policy_version="1.0",
        reason_codes=("AUTHORIZED_WITH_CONSTRAINTS",),
        constraints=authorization.constraints,
        obligations=("emit_effect_receipt", "preserve_request_decision_effect_linkage"),
        decision_id="decision-read-report-0001",
        timestamp=DECISION_TIME,
        expires_at=EXPIRES,
    )
    effect = EffectReceipt(
        request_fingerprint=request.request_fingerprint,
        decision_id=decision.decision_id,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep-example-mcp",
        action_type=request.action_type,
        resource=request.resource,
        actual_effect={"tool_name": "read_file", "status": "succeeded", "records_affected": 1},
        data_classes=request.data_classes,
        within_authority=True,
        receipt_id="effect-read-report-0001",
        timestamp=EFFECT_TIME,
    )
    if signed:
        authorization.sign(KEYS["authorization-key"], "authorization-key")
        decision.sign(KEYS["decision-key"], "decision-key")
        effect.sign(KEYS["effect-key"], "effect-key")
    return SafetyTransaction(
        subject=subject,
        task=task,
        manifest=manifest,
        transaction_id="transaction-read-report-0001",
        request=request,
        authorization=authorization,
        decision=decision,
        effect=effect,
        created_at=CREATED,
        updated_at=EFFECT_TIME,
    )


def _capabilities(subject: IdentityRef) -> tuple[CapabilityGrant, CapabilityGrant]:
    delegator = IdentityRef(
        principal_id="delegating-principal",
        agent_id="delegating-agent",
        execution_id="delegator-execution-0001",
        runtime_id="delegator-runtime",
        workload_identity="spiffe://delegator.example.org/ns/default/sa/delegator",
    )
    root = CapabilityGrant(
        issuer_id="trust-anchor.example.org",
        subject=delegator,
        scope=CapabilityScope(
            profiles=(PROFILE_TOOL,),
            action_types=(ACTION_TOOL_CALL,),
            resource_patterns=("mcp:tool:*",),
            data_classes=("urn:rosetta:data:internal",),
            max_impact=ImpactClass.HIGH,
            constraints={"max_records": 10},
        ),
        not_before=NOT_BEFORE,
        expires_at=EXPIRES,
        fencing_epoch=3,
        delegable=True,
        grant_id="capability-root-0001",
    )
    root.sign(KEYS["capability-root-key"], "capability-root-key")
    child = CapabilityGrant(
        issuer_id=delegator.identity_hash,
        subject=subject,
        scope=CapabilityScope(
            profiles=(PROFILE_TOOL,),
            action_types=(ACTION_TOOL_CALL,),
            resource_patterns=("mcp:tool:read_file",),
            data_classes=("urn:rosetta:data:internal",),
            max_impact=ImpactClass.LOW,
            constraints={"max_records": 1},
        ),
        not_before="2026-02-01T00:00:00Z",
        expires_at="2026-12-31T00:00:00Z",
        fencing_epoch=3,
        parent_grant_id=root.grant_id,
        delegable=False,
        grant_id="capability-child-0001",
    )
    child.sign(KEYS["capability-child-key"], "capability-child-key")
    return root, child


def _vector(
    case_id: str,
    description: str,
    level: str,
    transaction: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
    conformant: bool,
    issue_codes: list[str] | None = None,
    kind: str = "transaction_conformance",
) -> dict[str, Any]:
    return {
        "schema": CONFORMANCE_VECTOR_SCHEMA,
        "case_id": case_id,
        "description": description,
        "kind": kind,
        "level": level,
        "transaction": transaction,
        "context": context or {},
        "expected": {
            "conformant": conformant,
            "issue_codes": sorted(issue_codes or []),
            "transaction_hash": transaction.get("transaction_hash", "") if conformant else "",
        },
    }


def generate() -> list[dict[str, Any]]:
    core = _base_records(signed=False)
    high = _base_records(signed=True)
    root, child = _capabilities(high.subject)
    federated = _base_records(
        signed=True,
        authorization_parent_grant_id=child.grant_id,
        fencing_epoch=child.fencing_epoch,
    )
    public_all = _public_keys(
        "authorization-key",
        "decision-key",
        "effect-key",
        "capability-root-key",
        "capability-child-key",
        "revocation-key",
    )
    common_signed = {
        "public_keys": _public_keys("authorization-key", "decision-key", "effect-key"),
        "complete_mediation_asserted": True,
    }
    federated_context = {
        "public_keys": public_all,
        "capability_grant": child.to_dict(),
        "parent_capability_grant": root.to_dict(),
        "capability_chain": [root.to_dict()],
        "revocations": [],
        "complete_mediation_asserted": True,
    }

    outside = _base_records(signed=False).to_dict()
    outside_effect = dict(outside["effect"])
    outside_effect["recipients"] = ["external.example"]
    outside_effect["within_authority"] = False
    outside["effect"] = outside_effect
    outside["transaction_hash"] = SafetyTransaction.from_dict(
        {**outside, "effect": {**outside_effect, "recipients": []}, "transaction_hash": ""}
    ).transaction_hash
    # Recompute the altered transaction hash without bypassing model validation.
    outside.pop("transaction_hash", None)
    from rosetta.envelope import sha256_hex

    outside["transaction_hash"] = sha256_hex(outside)

    rejected = high.to_dict()
    rejected["authorization"] = None
    rejected.pop("transaction_hash", None)
    rejected["transaction_hash"] = sha256_hex(
        {key: value for key, value in rejected.items() if key != "transaction_hash"}
    )

    revoked = RevocationNotice(
        issuer_id="trust-anchor.example.org",
        target_grant_id=root.grant_id,
        fencing_epoch=4,
        reason="test ancestor revocation",
        effective_at="2026-07-14T11:00:00Z",
        notice_id="revocation-root-0001",
    )
    revoked.sign(KEYS["revocation-key"], "revocation-key")
    revoked_context = copy.deepcopy(federated_context)
    revoked_context["revocations"] = [revoked.to_dict()]

    bad_issuer_child = CapabilityGrant.from_dict(child.to_dict())
    bad_issuer_child.issuer_id = "incorrect-issuer"
    bad_issuer_child.signature = ""
    bad_issuer_child.key_id = ""
    bad_issuer_child.sign(KEYS["capability-child-key"], "capability-child-key")
    bad_issuer_context = copy.deepcopy(federated_context)
    bad_issuer_context["capability_grant"] = bad_issuer_child.to_dict()

    denied_executed = _base_records(signed=False)
    assert denied_executed.decision is not None
    denied_executed.decision.disposition = PolicyDisposition.DENY
    denied_executed.decision.reason_codes = ("POLICY_DENIED",)

    invalid_signature = _base_records(signed=True)
    assert invalid_signature.effect is not None
    invalid_signature.effect.signature = base64.b64encode(bytes(64)).decode("ascii")

    expanded_child = CapabilityGrant.from_dict(child.to_dict())
    expanded_child.scope = CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=("mcp:tool:*",),
        data_classes=("urn:rosetta:data:internal",),
        max_impact=ImpactClass.CRITICAL,
        constraints={"max_records": 100},
    )
    expanded_child.signature = ""
    expanded_child.key_id = ""
    expanded_child.sign(KEYS["capability-child-key"], "capability-child-key")
    expanded_context = copy.deepcopy(federated_context)
    expanded_context["capability_grant"] = expanded_child.to_dict()

    wrong_subject_child = CapabilityGrant.from_dict(child.to_dict())
    wrong_subject_child.subject = IdentityRef(
        principal_id="other-principal",
        agent_id="other-agent",
        execution_id="other-execution",
        runtime_id="other-runtime",
        workload_identity="spiffe://example.org/ns/default/sa/other-agent",
    )
    wrong_subject_child.signature = ""
    wrong_subject_child.key_id = ""
    wrong_subject_child.sign(KEYS["capability-child-key"], "capability-child-key")
    wrong_subject_context = copy.deepcopy(federated_context)
    wrong_subject_context["capability_grant"] = wrong_subject_child.to_dict()

    return [
        _vector(
            "core-valid-complete",
            "A complete unsigned lifecycle satisfies the portable Rosetta Core invariants.",
            "core",
            core.to_dict(),
            conformant=True,
        ),
        _vector(
            "enforced-valid-complete-mediation",
            "A complete lifecycle with an asserted mediated boundary satisfies Enforced conformance.",
            "enforced",
            core.to_dict(),
            context={"complete_mediation_asserted": True},
            conformant=True,
        ),
        _vector(
            "high-assurance-valid-signed",
            "Signed authorization, decision, and effect records satisfy High Assurance conformance.",
            "high_assurance",
            high.to_dict(),
            context=common_signed,
            conformant=True,
        ),
        _vector(
            "federated-valid-delegation-chain",
            "A signed attenuating capability chain bound to workload identity satisfies Federated conformance.",
            "federated",
            federated.to_dict(),
            context=federated_context,
            conformant=True,
        ),
        _vector(
            "enforced-effect-outside-request",
            "An observed recipient outside the request is non-conformant.",
            "enforced",
            outside,
            context={"complete_mediation_asserted": True},
            conformant=False,
            issue_codes=["EFFECT_OUTSIDE_AUTHORITY"],
        ),
        _vector(
            "model-rejects-authority-without-grant",
            "An allow decision cannot create authority when independent authorization is absent.",
            "core",
            rejected,
            conformant=False,
            issue_codes=["MODEL_REJECTED"],
            kind="transaction_rejection",
        ),
        _vector(
            "federated-revoked-ancestor",
            "Revocation of an ancestor invalidates every descendant capability.",
            "federated",
            federated.to_dict(),
            context=revoked_context,
            conformant=False,
            issue_codes=["REVOKED_CAPABILITY_USED"],
        ),
        _vector(
            "federated-delegation-issuer-mismatch",
            "A child capability not issued by its parent subject is non-conformant.",
            "federated",
            federated.to_dict(),
            context=bad_issuer_context,
            conformant=False,
            issue_codes=["DELEGATION_ISSUER_MISMATCH"],
        ),
        _vector(
            "enforced-denied-action-executed",
            "A denied action that nevertheless produces a successful effect violates enforced conformance.",
            "enforced",
            denied_executed.to_dict(),
            context={"complete_mediation_asserted": True},
            conformant=False,
            issue_codes=["EFFECT_OUTSIDE_AUTHORITY", "NON_ALLOW_DECISION_EXECUTED"],
        ),
        _vector(
            "high-assurance-invalid-effect-signature",
            "A tampered effect signature is rejected at High Assurance conformance.",
            "high_assurance",
            invalid_signature.to_dict(),
            context=common_signed,
            conformant=False,
            issue_codes=["EFFECT_SIGNATURE_INVALID"],
        ),
        _vector(
            "federated-delegation-expands-authority",
            "A child capability that expands its parent scope is non-conformant.",
            "federated",
            federated.to_dict(),
            context=expanded_context,
            conformant=False,
            issue_codes=["DELEGATION_EXPANDS_AUTHORITY"],
        ),
        _vector(
            "federated-capability-subject-mismatch",
            "A delegated capability for a different workload cannot authorize the transaction subject.",
            "federated",
            federated.to_dict(),
            context=wrong_subject_context,
            conformant=False,
            issue_codes=["CAPABILITY_SUBJECT_MISMATCH"],
        ),
    ]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    vectors = generate()
    for vector in vectors:
        path = OUT / f"{vector['case_id']}.json"
        path.write_text(json.dumps(vector, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"vectors": len(vectors), "output": str(OUT)}, indent=2))


if __name__ == "__main__":
    main()
