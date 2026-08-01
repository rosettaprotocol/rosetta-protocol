from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ConformanceContext,
    ConformanceLevel,
    CoreConformanceValidator,
    CorePolicyConfig,
    CoreReferenceMonitor,
    DefaultCorePolicyDecisionPoint,
    EffectStatus,
    PolicyDisposition,
    RiskSeverity,
    RiskSignal,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import (
    DeploymentMode,
    InMemoryTransactionStore,
    JsonlEventSink,
    JsonlTransactionStore,
    RosettaCoreRuntime,
    RuntimeSigningConfig,
)


def _allow_authorizer() -> StaticRuleAuthorizer:
    return StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))


def test_policy_denies_without_independent_authorization(core_transaction) -> None:
    decision = DefaultCorePolicyDecisionPoint().evaluate(
        __import__("rosetta.core.policy", fromlist=["PolicyInput"]).PolicyInput(core_transaction)
    )
    assert decision.disposition == PolicyDisposition.DENY
    assert "INDEPENDENT_AUTHORIZATION_REQUIRED" in decision.reason_codes


def test_critical_risk_can_only_tighten(core_transaction) -> None:
    runtime = RosettaCoreRuntime(_allow_authorizer())
    outcome = runtime.evaluate(
        core_transaction,
        risk_signals=(
            RiskSignal(
                "credential_exfiltration",
                RiskSeverity.CRITICAL,
                1.0,
                "guard",
            ),
        ),
    )
    assert outcome.policy_decision.disposition == PolicyDisposition.DENY
    assert not outcome.should_forward


def test_low_risk_cannot_create_authority(core_transaction) -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()))
    outcome = runtime.evaluate(
        core_transaction,
        risk_signals=(RiskSignal("all_clear", RiskSeverity.INFO, 1.0, "detector"),),
    )
    assert outcome.would_block
    assert outcome.policy_decision.disposition == PolicyDisposition.DENY


def test_enforce_mode_does_not_forward_denial(core_transaction) -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()), mode=DeploymentMode.ENFORCE)
    outcome = runtime.evaluate(core_transaction)
    assert outcome.would_block
    assert not outcome.should_forward
    receipt = runtime.record_not_executed(core_transaction, observer_id="pep", reason="denied")
    assert receipt.status == EffectStatus.NOT_EXECUTED


@pytest.mark.parametrize("mode", [DeploymentMode.OBSERVE, DeploymentMode.SHADOW])
def test_observe_and_shadow_forward_but_record_out_of_authority(core_transaction, mode) -> None:
    runtime = RosettaCoreRuntime(StaticRuleAuthorizer(()), mode=mode)
    outcome = runtime.evaluate(core_transaction)
    assert outcome.would_block
    assert outcome.should_forward
    receipt = runtime.record_effect(
        core_transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=core_transaction.request.data_classes,
    )
    assert not receipt.within_authority
    assert "EXECUTION_WITHOUT_ALLOW_DECISION" in receipt.actual_effect["containment_reasons"]


def test_enforce_rejects_out_of_bounds_effect(core_transaction) -> None:
    runtime = RosettaCoreRuntime(_allow_authorizer())
    runtime.evaluate(core_transaction)
    with pytest.raises(ValueError, match="effect exceeds"):
        runtime.record_effect(
            core_transaction,
            status=EffectStatus.SUCCEEDED,
            observer_id="pep",
            actual_effect={"tool_name": "read_file", "status": "succeeded"},
            recipients=("unapproved@example.net",),
            data_classes=core_transaction.request.data_classes,
        )


def test_signed_runtime_records_validate_high_assurance(core_transaction) -> None:
    auth_key = Ed25519PrivateKey.generate()
    decision_key = Ed25519PrivateKey.generate()
    effect_key = Ed25519PrivateKey.generate()
    authorizer = StaticRuleAuthorizer(
        (StaticAuthorizationRule(authorized=True, rule_id="signed"),),
        private_key=auth_key,
        key_id="auth",
    )
    runtime = RosettaCoreRuntime(
        authorizer,
        monitor=CoreReferenceMonitor(
            DefaultCorePolicyDecisionPoint(CorePolicyConfig(require_signed_authorization=True))
        ),
        signing=RuntimeSigningConfig(decision_key, "decision", effect_key, "effect"),
    )
    runtime.evaluate(core_transaction)
    runtime.record_effect(
        core_transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=core_transaction.request.data_classes,
    )
    report = CoreConformanceValidator().validate(
        core_transaction,
        ConformanceLevel.HIGH_ASSURANCE,
        ConformanceContext(
            public_keys={
                "auth": auth_key.public_key(),
                "decision": decision_key.public_key(),
                "effect": effect_key.public_key(),
            },
            complete_mediation_asserted=True,
        ),
    )
    assert report.conformant, report.to_dict()


def test_jsonl_store_is_durable_and_reconstructs_latest(tmp_path, core_transaction) -> None:
    path = tmp_path / "transactions.jsonl"
    runtime = RosettaCoreRuntime(_allow_authorizer(), store=JsonlTransactionStore(path))
    runtime.evaluate(core_transaction)
    runtime.record_effect(
        core_transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=core_transaction.request.data_classes,
    )
    restored_store = JsonlTransactionStore(path)
    restored = restored_store.get(core_transaction.transaction_id)
    assert restored is not None
    assert restored.to_dict() == core_transaction.to_dict()
    assert len(path.read_text().splitlines()) == 2


def test_jsonl_store_rejects_corruption(tmp_path) -> None:
    path = tmp_path / "transactions.jsonl"
    path.write_text("not-json\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        JsonlTransactionStore(path)


def test_event_sink_emits_summary_cloudevents(tmp_path, core_transaction) -> None:
    path = tmp_path / "events.jsonl"
    runtime = RosettaCoreRuntime(
        _allow_authorizer(),
        store=InMemoryTransactionStore(),
        event_sinks=(JsonlEventSink(path),),
    )
    runtime.evaluate(core_transaction)
    event = json.loads(path.read_text().splitlines()[0])
    assert event["specversion"] == "1.0"
    assert event["data"]["transaction_id"] == core_transaction.transaction_id
    assert "parameters" not in json.dumps(event["data"])
