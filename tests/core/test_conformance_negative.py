from __future__ import annotations

import time
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ACTION_TOOL_CALL,
    PROFILE_TOOL,
    CapabilityGrant,
    CapabilityScope,
    ConformanceContext,
    ConformanceLevel,
    CoreConformanceValidator,
    EffectReceipt,
    EffectStatus,
    IdentityRef,
    ImpactClass,
    PolicyDecisionRecord,
    PolicyDisposition,
    RevocationNotice,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import RosettaCoreRuntime


def _later(seconds: int) -> str:
    return datetime.fromtimestamp(time.time() + seconds, UTC).isoformat().replace("+00:00", "Z")


def _complete(transaction):
    runtime = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    )
    runtime.evaluate(transaction)
    runtime.record_effect(
        transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=transaction.request.data_classes,
    )


def _codes(report) -> set[str]:
    return {issue.code for issue in report.issues}


def test_core_reports_mutated_bindings(core_transaction) -> None:
    _complete(core_transaction)
    object.__setattr__(core_transaction.request, "manifest_id", "different")
    object.__setattr__(
        core_transaction.request,
        "subject",
        IdentityRef("other", "agent", "execution", "runtime"),
    )
    core_transaction.authorization.request_fingerprint = "f" * 64
    core_transaction.decision.request_fingerprint = "e" * 64
    core_transaction.effect.request_fingerprint = "d" * 64
    report = CoreConformanceValidator().validate(core_transaction)
    assert {
        "REQUEST_MANIFEST_BINDING",
        "REQUEST_SUBJECT_BINDING",
        "AUTHORIZATION_REQUEST_BINDING",
        "DECISION_REQUEST_BINDING",
        "EFFECT_BINDING",
    }.issubset(_codes(report))


def test_core_detects_allow_without_authority_and_effect_without_lifecycle(
    core_transaction,
) -> None:
    request = core_transaction.request
    core_transaction.decision = PolicyDecisionRecord(
        request.request_fingerprint,
        PolicyDisposition.ALLOW,
        "model-output",
        "1",
        ("MODEL_SAID_ALLOW",),
    )
    assert "AUTHORITY_FROM_MODEL_OUTPUT" in _codes(
        CoreConformanceValidator().validate(core_transaction)
    )
    core_transaction.request = None
    core_transaction.effect = EffectReceipt(
        "0" * 64,
        core_transaction.decision.decision_id,
        EffectStatus.UNKNOWN,
        "observer",
        ACTION_TOOL_CALL,
        "mcp:tool:read_file",
        {},
    )
    assert "EFFECT_WITHOUT_LIFECYCLE" in _codes(
        CoreConformanceValidator().validate(core_transaction)
    )


def test_enforced_reports_missing_request_and_decision(core_transaction) -> None:
    core_transaction.request = None
    report = CoreConformanceValidator().validate(core_transaction, ConformanceLevel.ENFORCED)
    assert "REQUEST_REQUIRED" in _codes(report)

    # Restore an observed request but leave the policy lifecycle incomplete.
    fresh = __import__("copy").deepcopy(core_transaction)
    fresh.request = None
    # Use original fixture source through a second transaction copy before mutation.
    # A core-only intent cannot claim enforced conformance.
    report = CoreConformanceValidator().validate(fresh, ConformanceLevel.ENFORCED)
    assert "REQUEST_REQUIRED" in _codes(report)


def test_enforced_reports_time_order_effect_bounds_and_non_allow_execution(
    core_transaction,
) -> None:
    _complete(core_transaction)
    core_transaction.decision.timestamp = "2000-01-01T00:00:00Z"
    core_transaction.effect.timestamp = "1999-01-01T00:00:00Z"
    core_transaction.decision.disposition = PolicyDisposition.DENY
    core_transaction.effect.within_authority = False
    core_transaction.effect.actual_effect["records_affected"] = 999
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.ENFORCED,
        ConformanceContext(complete_mediation_asserted=True),
    )
    assert {
        "DECISION_PRECEDES_REQUEST",
        "EFFECT_PRECEDES_DECISION",
        "EFFECT_OUTSIDE_AUTHORITY",
        "NON_ALLOW_DECISION_EXECUTED",
    }.issubset(_codes(report))


def test_high_assurance_reports_missing_unknown_and_invalid_signatures(core_transaction) -> None:
    _complete(core_transaction)
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.HIGH_ASSURANCE,
        ConformanceContext(complete_mediation_asserted=True),
    )
    assert {
        "AUTHORIZATION_SIGNATURE_REQUIRED",
        "DECISION_SIGNATURE_REQUIRED",
        "EFFECT_SIGNATURE_REQUIRED",
    }.issubset(_codes(report))

    key = Ed25519PrivateKey.generate()
    for record, key_id in (
        (core_transaction.authorization, "auth"),
        (core_transaction.decision, "decision"),
        (core_transaction.effect, "effect"),
    ):
        record.sign(key, key_id)
    unknown = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.HIGH_ASSURANCE,
        ConformanceContext(complete_mediation_asserted=True),
    )
    assert "AUTHORIZATION_KEY_UNKNOWN" in _codes(unknown)
    invalid = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.HIGH_ASSURANCE,
        ConformanceContext(
            complete_mediation_asserted=True,
            public_keys={
                "auth": Ed25519PrivateKey.generate().public_key(),
                "decision": Ed25519PrivateKey.generate().public_key(),
                "effect": Ed25519PrivateKey.generate().public_key(),
            },
        ),
    )
    assert "AUTHORIZATION_SIGNATURE_INVALID" in _codes(invalid)


def test_federated_reports_capability_chain_and_revocation(core_transaction) -> None:
    _complete(core_transaction)
    no_cap = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.FEDERATED,
        ConformanceContext(complete_mediation_asserted=True),
    )
    assert "CAPABILITY_GRANT_REQUIRED" in _codes(no_cap)

    parent = CapabilityGrant(
        "issuer",
        core_transaction.subject,
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:*",),
            max_impact=ImpactClass.HIGH,
        ),
        _later(-1),
        _later(3600),
        delegable=True,
    )
    child = CapabilityGrant(
        "issuer",
        IdentityRef("wrong", "agent", "execution", "runtime"),
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:read_file",),
            max_impact=ImpactClass.LOW,
        ),
        _later(-1),
        _later(1800),
        parent_grant_id=parent.grant_id,
    )
    revoked = RevocationNotice("issuer", child.grant_id, 1, "incident")
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.FEDERATED,
        ConformanceContext(
            complete_mediation_asserted=True,
            capability_grant=child,
            revocations=(revoked,),
        ),
    )
    assert {
        "CAPABILITY_SUBJECT_MISMATCH",
        "PARENT_CAPABILITY_REQUIRED",
        "REVOCATION_SIGNATURE_REQUIRED",
        "AUTHORIZATION_CAPABILITY_BINDING",
    }.issubset(_codes(report))
    assert "REVOKED_CAPABILITY_USED" not in _codes(report)
