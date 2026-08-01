from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator, FormatChecker

from rosetta.core import (
    ACTION_TOOL_CALL,
    PROFILE_TOOL,
    CapabilityGrant,
    CapabilityScope,
    CoreConformanceValidator,
    ImpactClass,
    RevocationNotice,
    RiskSeverity,
    RiskSignal,
    authorization_detail_for_request,
    run_conformance_suite,
    sign_transaction_attestation,
    transaction_to_otel_attributes,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import RosettaCoreRuntime

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "spec" / "core" / "schemas"
VECTORS = ROOT / "spec" / "core" / "conformance" / "vectors"


def _validate(name: str, value: object) -> None:
    schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(value)


def _complete(core_transaction):
    runtime = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    )
    runtime.evaluate(core_transaction)
    runtime.record_not_executed(core_transaction, observer_id="pep", reason="test")
    return core_transaction


def test_all_universal_record_schemas_validate_reference_objects(
    core_transaction,
    future_timestamp,
) -> None:
    transaction = _complete(core_transaction)
    request = transaction.request
    assert request is not None
    scope = CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=("mcp:tool:*",),
        data_classes=request.data_classes,
        max_impact=ImpactClass.LOW,
    )
    capability = CapabilityGrant(
        issuer_id="issuer",
        subject=transaction.subject,
        scope=scope,
        not_before=request.timestamp,
        expires_at=future_timestamp,
        grant_id="capability-test",
    )
    revocation = RevocationNotice(
        issuer_id="issuer",
        target_grant_id=capability.grant_id,
        fencing_epoch=1,
        reason="test",
    )
    detail = authorization_detail_for_request(request)
    signal = RiskSignal("test.signal", RiskSeverity.LOW, 0.5, "test")
    key = Ed25519PrivateKey.generate()
    attestation = sign_transaction_attestation(
        transaction,
        issuer_id="pep",
        key_id="pep-key",
        private_key=key,
    )
    report = CoreConformanceValidator().validate(transaction)

    _validate("identity-ref-1.0.json", transaction.subject.to_dict())
    _validate("task-context-1.0.json", transaction.task.to_dict())
    _validate("capability-scope-1.0.json", scope.to_dict())
    _validate("capability-grant-1.0.json", capability.to_dict())
    _validate("revocation-notice-1.0.json", revocation.to_dict())
    _validate("rar-authorization-detail-1.0.json", detail.to_dict())
    _validate(
        "risk-signal-1.0.json",
        {
            "signal_type": signal.signal_type,
            "severity": signal.severity.value,
            "confidence": signal.confidence,
            "source": signal.source,
            "evidence_ref": signal.evidence_ref,
            "details": signal.details,
        },
    )
    _validate("signed-attestation-1.0.json", attestation.to_dict())
    _validate("conformance-report-1.0.json", report.to_dict())
    _validate("otel-attributes-1.0.json", transaction_to_otel_attributes(transaction))


def test_normative_conformance_vectors_and_result_schema() -> None:
    result = run_conformance_suite(VECTORS)
    assert result.passed, result.to_dict()
    assert result.to_dict()["total"] >= 8
    _validate("conformance-suite-result-1.0.json", result.to_dict())
    vector_schema = json.loads((SCHEMAS / "conformance-vector-1.0.json").read_text())
    validator = Draft202012Validator(vector_schema, format_checker=FormatChecker())
    for path in VECTORS.glob("*.json"):
        validator.validate(json.loads(path.read_text()))


def test_federated_full_signed_chain_conforms() -> None:
    vectors = {
        path.stem: json.loads(path.read_text(encoding="utf-8")) for path in VECTORS.glob("*.json")
    }
    valid = vectors["federated-valid-delegation-chain"]
    result = run_conformance_suite(VECTORS / "federated-valid-delegation-chain.json")
    assert result.passed
    context = valid["context"]
    assert len(context["capability_chain"]) == 1
    assert context["capability_grant"]["parent_grant_id"]
    for encoded in context["public_keys"].values():
        raw = base64.b64decode(encoded, validate=True)
        assert len(raw) == 32


def test_revoked_ancestor_and_bad_delegation_issuer_are_rejected() -> None:
    for case in (
        "federated-revoked-ancestor.json",
        "federated-delegation-issuer-mismatch.json",
    ):
        result = run_conformance_suite(VECTORS / case)
        assert result.passed, result.to_dict()
        assert result.cases[0].actual["conformant"] is False


def test_public_key_vector_encoding_is_raw_ed25519() -> None:
    key = Ed25519PrivateKey.generate().public_key()
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert len(raw) == 32
