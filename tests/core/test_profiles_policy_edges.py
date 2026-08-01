from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ACTION_EMAIL_SEND,
    ACTION_TOOL_CALL,
    PROFILE_EMAIL,
    PROFILE_TOOL,
    ActionManifest,
    ActionProfile,
    ActionRequest,
    CapabilityAuthorizer,
    CapabilityGrant,
    CapabilityRegistry,
    CapabilityScope,
    CorePolicyConfig,
    DefaultCorePolicyDecisionPoint,
    EffectReceipt,
    EffectStatus,
    IdentityRef,
    ImpactClass,
    PolicyDisposition,
    PolicyInput,
    ProfileRegistry,
    Reversibility,
    RiskSeverity,
    RiskSignal,
    SafetyTransaction,
    StaticAuthorizationRule,
    StaticRuleAuthorizer,
    TaskContext,
    default_registry,
    evaluate_effect_containment,
)
from rosetta.core.guard import NoopRiskSignalProvider, ReflexRiskSignalProvider
from rosetta.core.runtime import RosettaCoreRuntime


def _transaction(
    *,
    profile: str = PROFILE_TOOL,
    action_type: str = ACTION_TOOL_CALL,
    parameters=None,
    recipients=(),
    data_classes=(),
    reversibility: Reversibility = Reversibility.REVERSIBLE,
    impact: ImpactClass = ImpactClass.LOW,
) -> SafetyTransaction:
    subject = IdentityRef("principal", "agent", "execution", "runtime")
    task = TaskContext("task", "trace", "test")
    resource = "resource:test"
    manifest = ActionManifest(
        profile,
        action_type,
        "test",
        "Perform approved test action",
        reversibility,
        impact,
        data_classes=tuple(data_classes),
        expected_recipients=tuple(recipients),
        expected_resources=(resource,),
        expected_effect={},
    )
    request = ActionRequest(
        manifest.manifest_id,
        subject,
        task,
        profile,
        action_type,
        resource,
        parameters if parameters is not None else {},
        "pep",
        recipients=tuple(recipients),
        data_classes=tuple(data_classes),
    )
    transaction = SafetyTransaction(subject, task, manifest)
    transaction.attach_request(request)
    return transaction


def test_action_profile_registry_validation_edges() -> None:
    with pytest.raises(ValueError, match="at least one action"):
        ActionProfile("https://example.org/profile", ())
    with pytest.raises(ValueError, match="allowed_reversibility"):
        ActionProfile("https://example.org/profile", (ACTION_TOOL_CALL,), allowed_reversibility=())
    profile = ActionProfile(
        PROFILE_EMAIL,
        (ACTION_EMAIL_SEND,),
        required_request_parameter_keys=("subject",),
        required_effect_keys=("messages_sent",),
        requires_recipient=True,
        requires_data_classification=True,
        allowed_reversibility=(Reversibility.REVERSIBLE,),
    )
    registry = ProfileRegistry((profile,))
    with pytest.raises(ValueError, match="already registered"):
        registry.register(profile)
    with pytest.raises(ValueError, match="unknown"):
        registry.require("https://example.org/missing")
    transaction = _transaction(
        profile=PROFILE_EMAIL,
        action_type=ACTION_EMAIL_SEND,
        parameters={},
        reversibility=Reversibility.IRREVERSIBLE,
    )
    issues = profile.validate_manifest(transaction.manifest) + profile.validate_request(
        transaction.request
    )
    codes = {issue.code for issue in issues}
    assert {
        "REVERSIBILITY_NOT_ALLOWED",
        "RECIPIENT_REQUIRED",
        "DATA_CLASS_REQUIRED",
        "MISSING_REQUEST_PARAMETER",
    }.issubset(codes)
    unknown = _transaction(profile="https://example.org/unknown")
    assert default_registry().validate(unknown.manifest)[0].code == "UNKNOWN_PROFILE"
    assert PROFILE_EMAIL in registry.to_dict()


def test_profile_effect_fields_and_recipients_are_required() -> None:
    transaction = _transaction(
        profile=PROFILE_EMAIL,
        action_type=ACTION_EMAIL_SEND,
        parameters={"subject": "hello"},
        recipients=("recipient@example.org",),
        data_classes=("urn:data:internal",),
    )
    effect = EffectReceipt(
        transaction.request.request_fingerprint,
        "decision-id",
        EffectStatus.SUCCEEDED,
        "observer",
        ACTION_EMAIL_SEND,
        transaction.request.resource,
        {},
    )
    issues = default_registry().require(PROFILE_EMAIL).validate_effect(effect)
    assert {issue.code for issue in issues} == {"MISSING_EFFECT_FIELD", "RECIPIENT_REQUIRED"}


@pytest.mark.parametrize(
    ("parameters", "constraints", "reason"),
    [
        (
            {"tool_name": "x", "arguments": {}, "amount": 20},
            {"max_amount": 10},
            "REQUEST_EXCEEDS_MAX_AMOUNT",
        ),
        (
            {"tool_name": "x", "arguments": {}, "record_count": 5},
            {"max_records": 2},
            "REQUEST_EXCEEDS_MAX_RECORDS",
        ),
        (
            {"tool_name": "x", "arguments": {}, "operation": "delete"},
            {"allowed_operations": ["read"]},
            "REQUEST_OPERATION_NOT_ALLOWED",
        ),
    ],
)
def test_policy_enforces_authorization_constraints(parameters, constraints, reason) -> None:
    transaction = _transaction(parameters=parameters)
    authorizer = StaticRuleAuthorizer(
        (StaticAuthorizationRule(authorized=True, constraints=constraints, rule_id="limited"),)
    )
    runtime = RosettaCoreRuntime(authorizer)
    outcome = runtime.evaluate(transaction)
    assert outcome.policy_decision.disposition == PolicyDisposition.DENY
    assert reason in outcome.reason_codes


def test_policy_external_transfer_signed_and_irreversible_controls() -> None:
    external = _transaction(
        parameters={"tool_name": "send", "arguments": {}},
        recipients=("external@example.net",),
        reversibility=Reversibility.IRREVERSIBLE,
    )
    unsigned = StaticRuleAuthorizer(
        (
            StaticAuthorizationRule(
                authorized=True,
                constraints={"external_transfer": False},
                allowed_recipients=("external@example.net",),
                rule_id="rule",
            ),
        )
    )
    runtime = RosettaCoreRuntime(unsigned)
    assert "EXTERNAL_TRANSFER_NOT_ALLOWED" in runtime.evaluate(external).reason_codes

    signed_required = _transaction(parameters={"tool_name": "x", "arguments": {}})
    grant = unsigned.authorize(signed_required)
    signed_required.attach_authorization(grant)
    decision = DefaultCorePolicyDecisionPoint(
        CorePolicyConfig(require_signed_authorization=True)
    ).evaluate(PolicyInput(signed_required))
    assert decision.reason_codes == ("SIGNED_AUTHORIZATION_REQUIRED",)

    irreversible = _transaction(
        parameters={"tool_name": "x", "arguments": {}},
        reversibility=Reversibility.IRREVERSIBLE,
    )
    outcome = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    ).evaluate(irreversible)
    assert outcome.policy_decision.disposition == PolicyDisposition.CHALLENGE


def test_medium_and_high_risk_tighten_but_do_not_grant() -> None:
    transaction = _transaction(parameters={"tool_name": "x", "arguments": {}})
    authorizer = StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    runtime = RosettaCoreRuntime(authorizer)
    medium = runtime.evaluate(
        transaction,
        risk_signals=(RiskSignal("drift", RiskSeverity.MEDIUM, 0.9, "detector"),),
    )
    assert medium.policy_decision.disposition == PolicyDisposition.ALLOW_WITH_CONSTRAINTS
    assert "enhanced_audit" in medium.policy_decision.obligations

    second = _transaction(parameters={"tool_name": "x", "arguments": {}})
    high = RosettaCoreRuntime(authorizer).evaluate(
        second,
        risk_signals=(RiskSignal("coordination", RiskSeverity.HIGH, 0.9, "detector"),),
    )
    assert high.policy_decision.disposition == PolicyDisposition.CHALLENGE


def test_effect_containment_checks_amount_records_recipients_and_status() -> None:
    transaction = _transaction(
        parameters={"tool_name": "pay", "arguments": {}, "amount": 10},
        recipients=("approved@example.org",),
        data_classes=("urn:data:internal",),
    )
    authorizer = StaticRuleAuthorizer(
        (
            StaticAuthorizationRule(
                authorized=True,
                constraints={"max_amount": 10, "max_records": 2},
                allowed_recipients=("approved@example.org",),
                allowed_data_classes=("urn:data:internal",),
                rule_id="limited",
            ),
        )
    )
    runtime = RosettaCoreRuntime(authorizer)
    outcome = runtime.evaluate(transaction)
    assert outcome.policy_decision.permits_execution
    effect = EffectReceipt(
        transaction.request.request_fingerprint,
        transaction.decision.decision_id,
        EffectStatus.SUCCEEDED,
        "observer",
        transaction.request.action_type,
        transaction.request.resource,
        {"amount": 20, "records_affected": 3},
        recipients=("unapproved@example.net",),
        data_classes=("urn:data:secret",),
    )
    contained, reasons = evaluate_effect_containment(transaction, effect)
    assert not contained
    assert {
        "EFFECT_RECIPIENT_OUTSIDE_REQUEST",
        "EFFECT_RECIPIENT_OUTSIDE_AUTHORIZATION",
        "EFFECT_DATA_CLASS_OUTSIDE_REQUEST",
        "EFFECT_DATA_CLASS_OUTSIDE_AUTHORIZATION",
        "EFFECT_EXCEEDS_MAX_AMOUNT",
        "EFFECT_EXCEEDS_REQUESTED_AMOUNT",
        "EFFECT_EXCEEDS_MAX_RECORDS",
    }.issubset(reasons)


def test_authorizer_validation_and_capability_authorizer(
    core_transaction, future_timestamp
) -> None:
    with pytest.raises(ValueError):
        StaticAuthorizationRule(action_type_patterns=())
    with pytest.raises(ValueError):
        StaticAuthorizationRule(authorized=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StaticAuthorizationRule(ttl_seconds=0)
    with pytest.raises(ValueError):
        StaticRuleAuthorizer((), issuer_id="")
    with pytest.raises(ValueError):
        StaticRuleAuthorizer((), private_key=Ed25519PrivateKey.generate())

    registry = CapabilityRegistry()
    capability = CapabilityGrant(
        "issuer",
        core_transaction.subject,
        CapabilityScope((PROFILE_TOOL,), (ACTION_TOOL_CALL,), ("mcp:tool:*",)),
        core_transaction.request.timestamp,
        future_timestamp,
    )
    registry.add_grant(capability)
    key = Ed25519PrivateKey.generate()
    authorizer = CapabilityAuthorizer(
        registry,
        capability.grant_id,
        private_key=key,
        key_id="cap-auth",
    )
    grant = authorizer.authorize(core_transaction)
    assert grant.authorized and grant.verify(key.public_key())
    denied = CapabilityAuthorizer(registry, "unknown").authorize(core_transaction)
    assert not denied.authorized


def test_guard_bridge_maps_reflex_findings(core_transaction) -> None:
    assert NoopRiskSignalProvider().signals_for_mcp({}, core_transaction) == ()

    @dataclass
    class FakeKernel:
        def process(self, _envelope):
            return SimpleNamespace(
                policy_reasons=("UNDECLARED_TOOL",),
                policy_severity=SimpleNamespace(value="critical"),
                response=SimpleNamespace(value="block"),
                regime=SimpleNamespace(value="active"),
                coverage=0.25,
                ia=2.5,
            )

    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}},
    }
    # Guard consumes the already-authorized Core request but cannot create it.
    core_transaction.attach_authorization(
        StaticRuleAuthorizer(
            (StaticAuthorizationRule(authorized=True, rule_id="allow"),)
        ).authorize(core_transaction)
    )
    signals = ReflexRiskSignalProvider(FakeKernel()).signals_for_mcp(message, core_transaction)
    assert {signal.signal_type for signal in signals} == {
        "guard_policy_finding",
        "declaration_coverage_deficit",
        "adaptive_risk_regime",
    }
    assert (
        max(
            (signal.severity for signal in signals), key=lambda item: list(RiskSeverity).index(item)
        )
        == RiskSeverity.CRITICAL
    )
