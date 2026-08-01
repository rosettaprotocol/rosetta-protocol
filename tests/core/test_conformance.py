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
    EffectStatus,
    ImpactClass,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.policy import (
    CorePolicyConfig,
    CoreReferenceMonitor,
    DefaultCorePolicyDecisionPoint,
)
from rosetta.core.runtime import RosettaCoreRuntime, RuntimeSigningConfig


def _later(seconds: int) -> str:
    return datetime.fromtimestamp(time.time() + seconds, UTC).isoformat().replace("+00:00", "Z")


def _complete(core_transaction, *, signed: bool = False):
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    authorizer = StaticRuleAuthorizer(
        (StaticAuthorizationRule(authorized=True, rule_id="allow"),),
        private_key=keys[0] if signed else None,
        key_id="auth" if signed else "",
    )
    runtime = RosettaCoreRuntime(
        authorizer,
        monitor=CoreReferenceMonitor(
            DefaultCorePolicyDecisionPoint(CorePolicyConfig(require_signed_authorization=signed))
        ),
        signing=(
            RuntimeSigningConfig(keys[1], "decision", keys[2], "effect")
            if signed
            else RuntimeSigningConfig()
        ),
    )
    runtime.evaluate(core_transaction)
    runtime.record_effect(
        core_transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=core_transaction.request.data_classes,
    )
    return keys


def test_core_conformance_for_complete_transaction(core_transaction) -> None:
    _complete(core_transaction)
    report = CoreConformanceValidator().validate(core_transaction)
    assert report.conformant, report.to_dict()


def test_enforced_requires_complete_mediation_assertion(core_transaction) -> None:
    _complete(core_transaction)
    report = CoreConformanceValidator().validate(core_transaction, ConformanceLevel.ENFORCED)
    assert not report.conformant
    assert any(issue.code == "COMPLETE_MEDIATION_NOT_ATTESTED" for issue in report.issues)
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.ENFORCED,
        ConformanceContext(complete_mediation_asserted=True),
    )
    assert report.conformant


def test_high_assurance_requires_valid_signatures(core_transaction) -> None:
    keys = _complete(core_transaction, signed=True)
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.HIGH_ASSURANCE,
        ConformanceContext(
            public_keys={
                "auth": keys[0].public_key(),
                "decision": keys[1].public_key(),
                "effect": keys[2].public_key(),
            },
            complete_mediation_asserted=True,
        ),
    )
    assert report.conformant, report.to_dict()


def test_federated_requires_workload_identity_and_capability(core_transaction) -> None:
    _complete(core_transaction)
    capability = CapabilityGrant(
        "issuer",
        core_transaction.subject,
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:*",),
            data_classes=("urn:rosetta:data:internal",),
            max_impact=ImpactClass.LOW,
        ),
        _later(-1),
        _later(3600),
    )
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.FEDERATED,
        ConformanceContext(
            capability_grant=capability,
            complete_mediation_asserted=True,
        ),
    )
    assert not report.conformant
    codes = {issue.code for issue in report.issues}
    assert "AUTHORIZATION_SIGNATURE_REQUIRED" in codes
    assert "WORKLOAD_IDENTITY_REQUIRED" not in codes
