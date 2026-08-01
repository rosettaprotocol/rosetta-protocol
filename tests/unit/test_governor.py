from rosetta.governor import KPIGovernor


def test_governor_bounds_step_and_range():
    governor = KPIGovernor()
    proposal = governor.propose("sensitivity", 1.0, 0.5, "test")
    assert proposal.proposed_value == 1.05


def test_governor_rejects_unsafe_kpis():
    governor = KPIGovernor()
    proposal = governor.propose("sensitivity", 1.0, 0.05, "test")
    assert not governor.evaluate(
        proposal,
        {"false_intervention_rate": 0.2, "detection_rate": 0.99, "p99_latency_ms": 1.0},
    )


def test_governor_accepts_safe_kpis():
    governor = KPIGovernor()
    proposal = governor.propose("random_audit_rate", 0.03, 0.01, "test")
    assert governor.evaluate(
        proposal,
        {"false_intervention_rate": 0.01, "detection_rate": 0.95, "p99_latency_ms": 1.0},
    )
