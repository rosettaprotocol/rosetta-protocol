from __future__ import annotations

import copy

import pytest

from rosetta.core import (
    ActionManifest,
    ActionRequest,
    AuthorizationGrant,
    EffectReceipt,
    EffectStatus,
    IdentityRef,
    PolicyDecisionRecord,
    PolicyDisposition,
    SafetyTransaction,
    TransactionState,
)


def _grant(transaction: SafetyTransaction, *, authorized: bool = True) -> AuthorizationGrant:
    request = transaction.request
    assert request is not None
    return AuthorizationGrant(
        issuer_id="independent-authorizer",
        subject_identity_hash=request.subject.identity_hash,
        request_fingerprint=request.request_fingerprint,
        profile=request.profile,
        action_type=request.action_type,
        resource=request.resource,
        authorized=authorized,
        allowed_data_classes=request.data_classes,
    )


def _decision(
    transaction: SafetyTransaction, disposition: PolicyDisposition
) -> PolicyDecisionRecord:
    request = transaction.request
    assert request is not None
    return PolicyDecisionRecord(
        request_fingerprint=request.request_fingerprint,
        disposition=disposition,
        policy_engine_id="test-pdp",
        policy_version="1",
        reason_codes=("TEST",),
    )


def test_manifest_hash_rejects_tampering(core_transaction: SafetyTransaction) -> None:
    value = core_transaction.manifest.to_dict()
    value["purpose"] = "tampered"
    with pytest.raises(ValueError, match="manifest_hash"):
        ActionManifest.from_dict(value)


def test_request_fingerprint_rejects_tampering(core_transaction: SafetyTransaction) -> None:
    request = core_transaction.request
    assert request is not None
    value = request.to_dict()
    value["resource"] = "mcp:tool:delete_file"
    with pytest.raises(ValueError, match="request_fingerprint"):
        ActionRequest.from_dict(value)


def test_transaction_lifecycle_and_roundtrip(core_transaction: SafetyTransaction) -> None:
    assert core_transaction.state == TransactionState.REQUEST_OBSERVED
    core_transaction.attach_authorization(_grant(core_transaction))
    core_transaction.attach_decision(_decision(core_transaction, PolicyDisposition.ALLOW))
    request = core_transaction.request
    decision = core_transaction.decision
    assert request is not None and decision is not None
    receipt = EffectReceipt(
        request_fingerprint=request.request_fingerprint,
        decision_id=decision.decision_id,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep-1",
        action_type=request.action_type,
        resource=request.resource,
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=request.data_classes,
        within_authority=True,
    )
    core_transaction.attach_effect(receipt)
    assert core_transaction.state == TransactionState.EXECUTED
    restored = SafetyTransaction.from_dict(core_transaction.to_dict())
    assert restored.to_dict() == core_transaction.to_dict()
    assert restored.transaction_hash == core_transaction.transaction_hash


def test_allow_decision_cannot_exist_without_authority(core_transaction: SafetyTransaction) -> None:
    with pytest.raises(ValueError, match="active bound authorization"):
        core_transaction.attach_decision(_decision(core_transaction, PolicyDisposition.ALLOW))


def test_denial_can_exist_without_positive_authority(core_transaction: SafetyTransaction) -> None:
    core_transaction.attach_authorization(_grant(core_transaction, authorized=False))
    core_transaction.attach_decision(_decision(core_transaction, PolicyDisposition.DENY))
    assert core_transaction.state == TransactionState.DENIED


def test_lifecycle_records_are_immutable_once_attached(core_transaction: SafetyTransaction) -> None:
    with pytest.raises(ValueError, match="request is immutable"):
        request = core_transaction.request
        assert request is not None
        core_transaction.attach_request(request)
    core_transaction.attach_authorization(_grant(core_transaction))
    with pytest.raises(ValueError, match="authorization is immutable"):
        core_transaction.attach_authorization(_grant(core_transaction))


def test_identity_rejects_unicode_format_characters() -> None:
    with pytest.raises(ValueError, match="control or formatting"):
        IdentityRef("principal\u200b", "agent", "execution", "runtime")


def test_transaction_hash_changes_with_decision(core_transaction: SafetyTransaction) -> None:
    before = core_transaction.transaction_hash
    core_transaction.attach_authorization(_grant(core_transaction))
    core_transaction.attach_decision(_decision(core_transaction, PolicyDisposition.ALLOW))
    assert core_transaction.transaction_hash != before


def test_transaction_from_dict_detects_nested_tampering(
    core_transaction: SafetyTransaction,
) -> None:
    core_transaction.attach_authorization(_grant(core_transaction))
    core_transaction.attach_decision(_decision(core_transaction, PolicyDisposition.ALLOW))
    value = copy.deepcopy(core_transaction.to_dict())
    value["request"]["parameters"]["arguments"]["path"] = "/secrets/key.pem"
    with pytest.raises(ValueError, match="request_fingerprint"):
        SafetyTransaction.from_dict(value)
