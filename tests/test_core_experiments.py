from __future__ import annotations

from rosetta.experiments import (
    run_core_lifecycle_benchmark,
    run_core_universal_validation,
)


def test_core_universal_validation() -> None:
    rows, summary = run_core_universal_validation()
    assert len(rows) == summary["total"]
    assert summary["authorized_forwarded"] is True
    assert summary["authorized_effect_within_authority"] is True
    assert summary["denied_blocked_before_forward"] is True
    assert summary["denied_recorded_not_executed"] is True
    assert summary["shadow_preserves_counterfactual_block"] is True
    assert summary["shadow_effect_marked_outside_authority"] is True
    assert summary["critical_risk_did_not_expand_authority"] is True
    assert summary["mcp_binding_resource"] == "mcp:tool:read_file"
    assert summary["a2a_binding_resource"] == "a2a:agent:agent-b"
    assert summary["conformance_passed"] is True
    assert summary["discovery_round_trip"] is True


def test_core_lifecycle_benchmark_is_complete() -> None:
    raw, summary = run_core_lifecycle_benchmark(20)
    assert len(raw) == 20
    assert summary["iterations"] == 20
    assert summary["p50_ms"] > 0
    assert summary["p99_ms"] >= summary["p50_ms"]
    assert summary["batch_throughput_lifecycles_per_second"] > 0
