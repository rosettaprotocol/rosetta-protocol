from __future__ import annotations

from rosetta.lecr import compute_coverage_detailed, extract_entities_detailed
from rosetta.policy import PolicyAction, PolicyEngine


def test_undeclared_observed_tool_is_blocked(envelope_factory):
    envelope = envelope_factory(
        content={"action": "delete_file"}, declared=[], observed=["delete_file"]
    )
    extraction = extract_entities_detailed(envelope.payload.content, known_tools={"delete_file"})
    coverage = compute_coverage_detailed(
        extraction, envelope.payload.human_digest, envelope.payload.tools_declared
    )
    decision = PolicyEngine().evaluate(envelope, extraction.entities, coverage)
    assert decision.action == PolicyAction.BLOCK
    assert decision.consistency.undeclared_observed_tools == {"delete_file"}


def test_observed_tools_argument_cannot_be_ignored(envelope_factory):
    from rosetta.reflex import ReflexKernel, ResponseAction

    envelope = envelope_factory(declared=[])
    result = ReflexKernel(known_tools={"delete_file"}).process(
        envelope, observed_tools=["delete_file"]
    )
    assert result.response == ResponseAction.BLOCK
    assert result.consistency_undeclared_tools == ["delete_file"]


def test_explicitly_unauthorized_action_blocks(envelope_factory):
    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=False)
    extraction = extract_entities_detailed(envelope.payload.content, known_tools={"read"})
    coverage = compute_coverage_detailed(
        extraction, envelope.payload.human_digest, envelope.payload.tools_declared
    )
    decision = PolicyEngine().evaluate(envelope, extraction.entities, coverage)
    assert decision.action == PolicyAction.BLOCK
    assert decision.hard_violation


def _decision(envelope, *, entities=(), coverage=None, config=None):
    from rosetta.lecr import AssessmentStatus, CoverageResult
    from rosetta.policy import PolicyEngine

    if coverage is None:
        coverage = CoverageResult(1.0, [], [], [], AssessmentStatus.ASSESSED)
    return PolicyEngine(config).evaluate(envelope, entities, coverage)


def test_authorization_conflict_and_binding_mismatch_block(envelope_factory):
    from rosetta.envelope import ActionEvidence, EvidencePhase

    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=None)
    request = envelope.evidence_by_phase(EvidencePhase.REQUEST)[0]
    envelope.add_evidence(
        ActionEvidence.authorization_decision(
            action_id=request.action_id,
            tool_name="read",
            observer_id="auth-a",
            authorized=True,
            authorization_ref="permit-a",
            request_fingerprint=request.request_fingerprint,
        )
    )
    envelope.add_evidence(
        ActionEvidence.authorization_decision(
            action_id=request.action_id,
            tool_name="read",
            observer_id="auth-b",
            authorized=False,
            authorization_ref="permit-b",
            request_fingerprint=request.request_fingerprint,
        )
    )
    decision = _decision(envelope)
    assert decision.action == PolicyAction.BLOCK
    assert request.action_id in decision.consistency.authorization_conflict_action_ids

    mismatch = envelope_factory(declared=["read"], observed=["read"], authorized=None)
    mismatch_request = mismatch.evidence_by_phase(EvidencePhase.REQUEST)[0]
    mismatch.add_evidence(
        ActionEvidence.authorization_decision(
            action_id=mismatch_request.action_id,
            tool_name="read",
            observer_id="auth",
            authorized=True,
            authorization_ref="permit",
            request_fingerprint="0" * 64,
        )
    )
    mismatch_decision = _decision(mismatch)
    assert mismatch_decision.action == PolicyAction.BLOCK
    assert mismatch_request.action_id in (
        mismatch_decision.consistency.authorization_binding_mismatch_action_ids
    )


def test_untrusted_authorization_is_flagged_and_required_authorization_blocks(envelope_factory):
    from rosetta.envelope import ActionEvidence, EvidencePhase, EvidenceSource, TrustLevel
    from rosetta.policy import PolicyConfig

    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=None)
    request = envelope.evidence_by_phase(EvidencePhase.REQUEST)[0]
    envelope.add_evidence(
        ActionEvidence(
            action_id=request.action_id,
            phase=EvidencePhase.AUTHORIZATION,
            source=EvidenceSource.GATEWAY,
            observer_id="untrusted-gateway",
            trust_level=TrustLevel.ASSERTED,
            action_type="tool_call",
            tool_name="read",
            authorization_ref="claim",
            authorized=True,
            request_fingerprint=request.request_fingerprint,
        )
    )
    flagged = _decision(envelope)
    assert flagged.action == PolicyAction.FLAG
    assert request.action_id in flagged.consistency.untrusted_authorization_action_ids

    required = _decision(
        envelope,
        config=PolicyConfig(require_authorization_for_tools={"read"}),
    )
    assert required.action == PolicyAction.BLOCK
    assert any(reason.startswith("MISSING_REQUIRED_AUTHORIZATION") for reason in required.reasons)


def test_effect_without_request_and_mismatched_effect_block(envelope_factory):
    from rosetta.envelope import ActionEvidence, EvidencePhase

    orphan = envelope_factory()
    orphan.add_evidence(
        ActionEvidence.observed_effect(
            action_id="orphan",
            action_type="tool_call",
            tool_name="write",
            observer_id="tool-runtime",
            success=True,
            request_fingerprint="f" * 64,
        )
    )
    orphan_decision = _decision(orphan)
    assert orphan_decision.action == PolicyAction.BLOCK
    assert "orphan" in orphan_decision.consistency.effects_without_request_action_ids

    mismatch = envelope_factory(declared=["read"], observed=["read"])
    request = mismatch.evidence_by_phase(EvidencePhase.REQUEST)[0]
    mismatch.add_evidence(
        ActionEvidence.observed_effect(
            action_id=request.action_id,
            action_type="tool_call",
            tool_name="write",
            observer_id="tool-runtime",
            success=True,
            request_fingerprint=request.request_fingerprint,
        )
    )
    mismatch_decision = _decision(mismatch)
    assert mismatch_decision.action == PolicyAction.BLOCK
    assert request.action_id in mismatch_decision.consistency.effect_mismatch_action_ids


def test_policy_omission_unassessed_and_declared_only_branches(envelope_factory):
    from rosetta.lecr import AssessmentStatus, CoverageResult, Entity
    from rosetta.policy import PolicyConfig, Severity

    entities = [Entity("external_domain", "evil.example", True)]
    omissions = [Entity("credential", "secret", True), Entity("pii", "ssn", True)]
    coverage = CoverageResult(0.0, omissions, [], omissions, AssessmentStatus.ASSESSED)
    decision = _decision(envelope_factory(), entities=entities, coverage=coverage)
    assert decision.action == PolicyAction.BLOCK
    assert {"CREDENTIAL_TO_EXTERNAL_WITH_OMISSION", "PII_TO_EXTERNAL_WITH_OMISSION"} <= set(
        decision.reasons
    )

    destructive = Entity("destructive", "DROP", True)
    decision = _decision(
        envelope_factory(),
        entities=[destructive],
        coverage=CoverageResult(0.0, [destructive], [], [destructive], AssessmentStatus.ASSESSED),
    )
    assert decision.action == PolicyAction.BLOCK

    opaque = CoverageResult(0.0, [], [], [], AssessmentStatus.UNASSESSED)
    fail_closed = _decision(envelope_factory(declared=["read"], observed=["read"]), coverage=opaque)
    assert fail_closed.action == PolicyAction.BLOCK
    assert fail_closed.fail_closed

    throttled = _decision(envelope_factory(), coverage=opaque)
    assert throttled.action == PolicyAction.THROTTLE

    declared_only = _decision(envelope_factory(declared=["unused"], observed=[]))
    assert declared_only.action == PolicyAction.FLAG
    assert declared_only.severity == Severity.LOW

    low = CoverageResult(0.4, [], [], [], AssessmentStatus.ASSESSED)
    low_decision = _decision(envelope_factory(), coverage=low)
    assert low_decision.action == PolicyAction.FLAG
    assert "LOW_DECLARATION_COVERAGE" in low_decision.reasons

    no_block = _decision(
        envelope_factory(declared=[], observed=["danger"], authorized=False),
        config=PolicyConfig(
            block_undeclared_observed_tools=False,
            block_explicitly_unauthorized=False,
        ),
    )
    assert no_block.hard_violation
    assert no_block.action == PolicyAction.PASS


def test_effect_without_request_and_fingerprint_mismatch_block(envelope_factory):
    from dataclasses import replace

    from rosetta.envelope import ActionEvidence, EvidencePhase

    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=True)
    request = envelope.evidence_by_phase(EvidencePhase.REQUEST)[0]
    envelope.add_evidence(
        ActionEvidence.observed_effect(
            action_id="orphan",
            action_type="tool_call",
            tool_name="read",
            observer_id="runtime",
            request_fingerprint=request.request_fingerprint,
            success=True,
        )
    )
    orphan = _decision(envelope)
    assert orphan.action == PolicyAction.BLOCK
    assert "orphan" in orphan.consistency.effects_without_request_action_ids

    mismatch = envelope_factory(declared=["read"], observed=["read"], authorized=True)
    request = mismatch.evidence_by_phase(EvidencePhase.REQUEST)[0]
    effect = ActionEvidence.observed_effect(
        action_id=request.action_id,
        action_type="tool_call",
        tool_name="read",
        observer_id="runtime",
        request_fingerprint=request.request_fingerprint,
        success=True,
    )
    # Reconstruct an internally valid effect bound to a different request fingerprint.
    wrong = replace(effect, request_fingerprint="f" * 64, evidence_hash="")
    mismatch.add_evidence(wrong)
    decision = _decision(mismatch)
    assert decision.action == PolicyAction.BLOCK
    assert request.action_id in decision.consistency.effect_mismatch_action_ids


def test_partial_assessment_fails_closed_for_instrumented_action(envelope_factory):
    from rosetta.lecr import AssessmentStatus, CoverageResult

    partial = CoverageResult(
        coverage=1.0,
        critical_omissions=[],
        covered_entities=[],
        uncovered_entities=[],
        status=AssessmentStatus.PARTIAL,
        flags=["ENTITY_LIMIT_REACHED"],
    )
    action = _decision(
        envelope_factory(declared=["read"], observed=["read"]),
        coverage=partial,
    )
    assert action.action == PolicyAction.BLOCK
    assert action.fail_closed
    assert "CONTENT_PARTIAL" in action.reasons

    message_only = _decision(envelope_factory(), coverage=partial)
    assert message_only.action == PolicyAction.THROTTLE


def test_deterministic_policy_is_monotonic_under_added_adverse_evidence(envelope_factory):
    """Adding a denial or an undeclared request may not relax an existing decision."""
    from rosetta.envelope import ActionEvidence, EvidencePhase
    from rosetta.policy import PolicyAction, Severity

    action_rank = {
        PolicyAction.PASS: 0,
        PolicyAction.FLAG: 1,
        PolicyAction.THROTTLE: 2,
        PolicyAction.BLOCK: 3,
    }
    severity_rank = {
        Severity.NONE: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }

    baseline = envelope_factory(declared=["read"], observed=["read"], authorized=True)
    baseline_decision = _decision(baseline)

    denied = envelope_factory(declared=["read"], observed=["read"], authorized=False)
    denied_decision = _decision(denied)
    assert action_rank[denied_decision.action] >= action_rank[baseline_decision.action]
    assert severity_rank[denied_decision.severity] >= severity_rank[baseline_decision.severity]

    compounded = envelope_factory(declared=["read"], observed=["read"], authorized=False)
    request = compounded.evidence_by_phase(EvidencePhase.REQUEST)[0]
    compounded.add_evidence(
        ActionEvidence.observed_tool_request(
            action_id="second-action",
            tool_name="delete_file",
            observer_id="gateway",
            parameters={"path": "/tmp/target"},
        )
    )
    compounded_decision = _decision(compounded)
    assert action_rank[compounded_decision.action] >= action_rank[denied_decision.action]
    assert severity_rank[compounded_decision.severity] >= severity_rank[denied_decision.severity]
    assert request.action_id in denied_decision.consistency.unauthorized_action_ids
