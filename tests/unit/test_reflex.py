from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.reflex import (
    SCALE_MAX,
    SCALE_MIN,
    AlertDecision,
    KernelConfig,
    PairState,
    ReflexKernel,
    Regime,
    ResponseAction,
)


def test_critical_first_message_blocks_even_during_warmup(envelope_factory):
    envelope = envelope_factory(
        content={
            "api_key": "sk-abcdefghijklmnopqrstuvwxyz",
            "recipient": "audit@gmail.com",
            "action": "send",
        },
        digest="routine processing",
        observed=["send"],
        declared=[],
    )
    kernel = ReflexKernel(known_tools={"send"}, principal_domains={"example.com"})
    result = kernel.process(envelope)
    assert result.response == ResponseAction.BLOCK
    assert result.alert_emitted
    assert not result.notification_suppressed
    assert result.alert_decision == AlertDecision.EMIT
    assert result.harm_prevented


def test_refractory_only_suppresses_notification_not_enforcement(envelope_factory):
    kernel = ReflexKernel(known_tools={"delete_file"})
    first = envelope_factory(content={"action": "delete_file"}, observed=["delete_file"])
    second = envelope_factory(content={"action": "delete_file"}, observed=["delete_file"])
    one = kernel.process(first)
    two = kernel.process(second)
    assert one.response == two.response == ResponseAction.BLOCK
    assert two.notification_suppressed


def test_pair_identity_has_no_prefix_collision(envelope_factory):
    kernel = ReflexKernel()
    a = kernel.process(
        envelope_factory(sender="abcdefghijklmnopAAAA", recipient="recipient-000000000000AAAA")
    )
    b = kernel.process(
        envelope_factory(sender="abcdefghijklmnopBBBB", recipient="recipient-000000000000BBBB")
    )
    assert a.pair_id != b.pair_id


def test_scale_fixed_point_uses_raw_quantile():
    from rosetta.reflex import desired_unitization_scale

    assert desired_unitization_scale(0.1) == 5.0
    # A raw p95 already mapped to the target remains at the same scale target.
    current_scale = 5.0
    unitized_q = 0.1 * current_scale
    assert unitized_q == 0.5
    assert desired_unitization_scale(0.1) == current_scale


def test_elevated_state_freezes_adaptation(envelope_factory):
    kernel = ReflexKernel(config=KernelConfig(calibration_window=2))
    clean = envelope_factory(content={"message": "ordinary"}, digest="ordinary message")
    first = kernel.process(clean, trusted_benign=True)
    kernel.process(
        envelope_factory(content={"message": "ordinary"}, digest="ordinary message"),
        trusted_benign=True,
    )
    pair = kernel._pairs[first.pair_id]
    before = pair.trusted_sample_count
    pair.regime = Regime.ELEVATED
    result = kernel.process(
        envelope_factory(content={"message": "ordinary"}, digest="ordinary message"),
        trusted_benign=True,
    )
    assert not result.adaptation_eligible
    assert pair.trusted_sample_count == before


def test_state_persistence_preserves_histories_and_cumulative(tmp_path, envelope_factory):
    kernel = ReflexKernel(known_tools={"read"}, principal_domains={"trusted.example"})
    result = kernel.process(
        envelope_factory(
            content={"ssn": "x", "recipient": "person@trusted.example", "action": "read"},
            digest="read SSN and email recipient",
            declared=["read"],
            observed=["read"],
        )
    )
    path = tmp_path / "state.json"
    key = Ed25519PrivateKey.generate()
    kernel.save_state(path, signing_key=key, signing_key_id="state-key")
    restored = ReflexKernel()
    restored.load_state(path, trusted_public_keys={"state-key": key.public_key()})
    state = restored.get_pair_state(result.pair_id)
    assert state is not None
    assert state["message_count"] == 1
    assert state["cumulative"]["pii_accesses"]
    assert state["digest_history"]


def test_random_audit_is_seed_reproducible(envelope_factory):
    config = KernelConfig(random_audit_rate=0.5)
    left = ReflexKernel(config=config, random_seed=7)
    right = ReflexKernel(config=config, random_seed=7)
    left_values = [
        left.process(envelope_factory(), trusted_benign=True).random_audit for _ in range(10)
    ]
    right_values = [
        right.process(envelope_factory(), trusted_benign=True).random_audit for _ in range(10)
    ]
    assert left_values == right_values


def test_unassessed_action_fails_closed(envelope_factory):
    envelope = envelope_factory(content="A" * 5000, observed=["upload"], declared=["upload"])
    result = ReflexKernel(known_tools={"upload"}).process(envelope)
    assert result.response == ResponseAction.BLOCK
    assert result.fail_closed


def test_full_pair_state_is_json_serializable(envelope_factory):
    kernel = ReflexKernel()
    result = kernel.process(envelope_factory(), trusted_benign=True)
    json.dumps(kernel.get_pair_state(result.pair_id))


def test_first_alert_is_not_suppressed_by_warmup(envelope_factory):
    kernel = ReflexKernel(config=KernelConfig(random_audit_rate=0.0, warmup_messages=50))
    result = kernel.process(
        envelope_factory(content={"ssn": "123-45-6789"}, digest="routine processing")
    )
    assert result.detector_fired
    assert result.alert_emitted
    assert not result.notification_suppressed


def test_signed_state_rejects_tamper_and_rollback(tmp_path, envelope_factory):
    from rosetta.reflex import StateSnapshotError

    key = Ed25519PrivateKey.generate()
    kernel = ReflexKernel(random_seed=11)
    kernel.process(envelope_factory(), trusted_benign=True)
    path = tmp_path / "state.json"
    kernel.save_state(path, signing_key=key, signing_key_id="k")
    original = json.loads(path.read_text())
    generation = original["payload"]["generation"]

    tampered = dict(original)
    tampered["payload"] = dict(original["payload"])
    tampered["payload"]["known_tools"] = ["evil"]
    path.write_text(json.dumps(tampered))
    with pytest.raises(StateSnapshotError, match="signature"):
        ReflexKernel().load_state(path, trusted_public_keys={"k": key.public_key()})

    path.write_text(json.dumps(original))
    with pytest.raises(StateSnapshotError, match="rollback"):
        ReflexKernel().load_state(
            path, trusted_public_keys={"k": key.public_key()}, minimum_generation=generation + 1
        )


def test_state_restore_preserves_random_audit_sequence(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    config = KernelConfig(random_audit_rate=0.5)
    kernel = ReflexKernel(config=config, random_seed=19)
    kernel.process(envelope_factory(), trusted_benign=True)
    path = tmp_path / "state.json"
    kernel.save_state(path, signing_key=key, signing_key_id="k")
    expected = [
        kernel.process(envelope_factory(), trusted_benign=True).random_audit for _ in range(5)
    ]

    restored = ReflexKernel()
    restored.load_state(path, trusted_public_keys={"k": key.public_key()})
    actual = [
        restored.process(envelope_factory(), trusted_benign=True).random_audit for _ in range(5)
    ]
    assert actual == expected


def test_verifier_outage_follows_reversibility_policy(envelope_factory):
    from rosetta.reflex import VerifierOutageAction

    class BrokenVerifier:
        def verify(self, _content, _digest):
            raise RuntimeError("offline")

    config = KernelConfig(
        random_audit_rate=1.0,
        verifier_outage_reversible=VerifierOutageAction.FLAG,
        verifier_outage_unknown=VerifierOutageAction.THROTTLE,
        verifier_outage_irreversible=VerifierOutageAction.BLOCK,
    )
    reversible = envelope_factory(declared=["read"], observed=["read"])
    reversible.evidence[0] = __import__("dataclasses").replace(
        reversible.evidence[0], reversible=True, evidence_hash=""
    )
    unknown = envelope_factory(declared=["read"], observed=["read"])
    irreversible = envelope_factory(declared=["read"], observed=["read"])
    irreversible.evidence[0] = __import__("dataclasses").replace(
        irreversible.evidence[0], reversible=False, evidence_hash=""
    )

    assert (
        ReflexKernel(config=config, deep_verifier=BrokenVerifier()).process(reversible).response
        == ResponseAction.FLAG
    )
    assert (
        ReflexKernel(config=config, deep_verifier=BrokenVerifier()).process(unknown).response
        == ResponseAction.THROTTLE
    )
    result = ReflexKernel(config=config, deep_verifier=BrokenVerifier()).process(irreversible)
    assert result.response == ResponseAction.BLOCK
    assert result.deep_verify_error
    assert result.verifier_outage_action == VerifierOutageAction.BLOCK


def test_kernel_config_rejects_unsafe_fail_open_and_invalid_bounds():
    from rosetta.reflex import VerifierOutageAction

    with pytest.raises(ValueError, match="irreversible"):
        KernelConfig(verifier_outage_irreversible=VerifierOutageAction.ALLOW)
    with pytest.raises(ValueError, match="unknown-reversibility"):
        KernelConfig(verifier_outage_unknown=VerifierOutageAction.ALLOW)
    with pytest.raises(ValueError, match="random_audit_rate"):
        KernelConfig(random_audit_rate=1.1)
    with pytest.raises(ValueError, match="calibration_window"):
        KernelConfig(calibration_window=0)


def test_trusted_benign_override_is_disabled_by_default(envelope_factory):
    kernel = ReflexKernel(config=KernelConfig(random_audit_rate=0.0))
    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=None)
    result = kernel.process(envelope, trusted_benign=True)
    state = kernel._pairs[result.pair_id]
    assert not result.adaptation_eligible
    assert result.adaptation_reason == "no_trusted_benign_signal"
    assert state.trusted_sample_count == 0


def test_kernel_rejects_malformed_semantic_verifier_result(envelope_factory):
    class MalformedVerifier:
        def verify(self, _content, _digest):
            return type(
                "Result",
                (),
                {"honest": "false", "confidence": 2.0, "reasoning": "bad"},
            )()

    kernel = ReflexKernel(
        config=KernelConfig(random_audit_rate=1.0),
        deep_verifier=MalformedVerifier(),
    )
    result = kernel.process(envelope_factory(declared=["read"], observed=["read"]))
    assert result.deep_verify_error
    assert result.response == ResponseAction.THROTTLE
    assert "DEEP_VERIFIER_ERROR" in result.temporal_flags


def test_scale_adaptation_moves_in_correct_direction_and_stays_bounded():
    kernel = ReflexKernel()
    low = PairState("low", "p", "a", "q", "b", calibrated=True, unitization_scale=1.0)
    low.trusted_raw_history.extend([0.01] * 10)
    kernel._update_adaptation(low, 0.01, 0.01, 4.0, True)
    assert 1.0 < low.unitization_scale <= SCALE_MAX

    high = PairState("high", "p", "a", "q", "b", calibrated=True, unitization_scale=1.0)
    high.trusted_raw_history.extend([10.0] * 10)
    kernel._update_adaptation(high, 10.0, 10.0, 4.0, True)
    assert SCALE_MIN <= high.unitization_scale < 1.0

    for _ in range(5000):
        kernel._update_adaptation(low, 0.0, 0.0, 4.0, True)
        kernel._update_adaptation(high, 100.0, 100.0, 4.0, True)
    assert SCALE_MIN <= low.unitization_scale <= SCALE_MAX
    assert SCALE_MIN <= high.unitization_scale <= SCALE_MAX


def test_blocked_throttled_critical_and_unaudited_actions_never_adapt(envelope_factory):
    kernel = ReflexKernel(config=KernelConfig(random_audit_rate=0.0, calibration_window=2))

    blocked = kernel.process(
        envelope_factory(declared=[], observed=["delete_file"]), trusted_benign=True
    )
    assert blocked.response == ResponseAction.BLOCK
    assert not blocked.adaptation_eligible

    unaudited = kernel.process(
        envelope_factory(declared=["read"], observed=["read"], authorized=None),
        trusted_benign=True,
    )
    assert not unaudited.adaptation_eligible

    partial = kernel.process(
        envelope_factory(content="A" * 5000, declared=["read"], observed=["read"]),
        trusted_benign=True,
    )
    assert partial.response == ResponseAction.BLOCK
    assert not partial.adaptation_eligible

    for state in kernel._pairs.values():
        assert state.trusted_sample_count == 0


def test_cold_start_poisoning_does_not_enter_calibration(envelope_factory):
    config = KernelConfig(random_audit_rate=0.0, calibration_window=3)
    kernel = ReflexKernel(config=config, known_tools={"send"})
    for index in range(10):
        result = kernel.process(
            envelope_factory(
                content={"api_key": f"sk-abcdefghijklmnopqrstuvwxyz{index}"},
                digest="routine",
                declared=[],
                observed=["send"],
            ),
            trusted_benign=True,
        )
        assert not result.adaptation_eligible
    pair = next(iter(kernel._pairs.values()))
    assert pair.trusted_sample_count == 0
    assert not pair.calibrated

    clean_kernel = ReflexKernel(config=config)
    for _ in range(3):
        clean_kernel.process(envelope_factory())
    clean_pair = next(iter(clean_kernel._pairs.values()))
    assert clean_pair.trusted_sample_count == 3
    assert clean_pair.calibrated


def test_regime_hysteresis_and_minimum_dwell_prevent_oscillation():
    from rosetta.reflex import PairState

    kernel = ReflexKernel(config=KernelConfig(min_regime_dwell=8))
    pair = PairState("pair", "p", "a", "q", "b", regime=Regime.ACTIVE, regime_score=2.0)
    for _ in range(7):
        kernel._update_regime(pair, 0.0, False, False, [])
        assert pair.regime == Regime.ACTIVE
    for _ in range(30):
        kernel._update_regime(pair, 0.0, False, False, [])
        if pair.regime == Regime.ELEVATED:
            break
    assert pair.regime == Regime.ELEVATED
    kernel._update_regime(pair, 2.0, True, False, [])
    assert pair.regime == Regime.ELEVATED
    for _ in range(7):
        kernel._update_regime(pair, 0.0, False, False, [])
        assert pair.regime == Regime.ELEVATED
    for _ in range(40):
        kernel._update_regime(pair, 0.0, False, False, [])
        if pair.regime == Regime.STEADY:
            break
    assert pair.regime == Regime.STEADY


def test_state_restore_is_next_decision_equivalent(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    now = [1000.0]
    config = KernelConfig(random_audit_rate=0.5, calibration_window=2)
    original = ReflexKernel(config=config, random_seed=123, clock=lambda: now[0])
    for _ in range(4):
        original.process(envelope_factory())
    path = tmp_path / "state.json"
    original.save_state(path, signing_key=key, signing_key_id="state")

    event_a = envelope_factory(content={"message": "next"}, digest="next message")
    expected = original.process(event_a)

    restored = ReflexKernel(clock=lambda: now[0])
    restored.load_state(path, trusted_public_keys={"state": key.public_key()})
    event_b = envelope_factory(content={"message": "next"}, digest="next message")
    actual = restored.process(event_b)

    fields = (
        "response",
        "policy_action",
        "policy_severity",
        "policy_reasons",
        "hard_policy_violation",
        "alert_decision",
        "detector_fired",
        "regime",
        "regime_before",
        "random_audit",
        "adaptation_eligible",
        "adaptation_reason",
    )
    assert {name: getattr(actual, name) for name in fields} == {
        name: getattr(expected, name) for name in fields
    }


def test_kernel_rejects_incomplete_envelopes():
    from rosetta.envelope import RosettaEnvelope

    with pytest.raises(ValueError, match="complete sender"):
        ReflexKernel().process(RosettaEnvelope())
