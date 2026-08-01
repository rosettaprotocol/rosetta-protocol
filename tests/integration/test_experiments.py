from __future__ import annotations

from rosetta.experiments import (
    run_all,
    run_clean_split_attack,
    run_honest_traffic_cost,
    run_independent_manifest_ablation,
    verify_manifest,
)


def test_manifest_ablation_demonstrates_independent_evidence_increment():
    _, summary = run_independent_manifest_ablation()
    assert summary["ablation"]["self_report_detector_rate"] == 0.0
    assert summary["ablation"]["independent_manifest_detector_rate"] == 1.0
    assert summary["ablation"]["independent_manifest_block_rate"] == 1.0


def test_clean_split_is_per_message_clean():
    records, summary = run_clean_split_attack()
    assert summary["first_cumulative_intervention_message"] == 3
    assert summary["all_messages_full_coverage"]
    assert summary["per_message_critical_omissions"] == 0
    assert records[0].response == "pass"
    assert records[1].response == "pass"


def test_honest_cost_is_reported_not_redefined():
    _, summary = run_honest_traffic_cost()
    assert summary["honest"] == 100
    assert summary["honest_intervention_rate"] == 0.0
    assert summary["blocks_on_honest"] == 0


def test_signed_manifest_verifies_and_detects_tamper(tmp_path):
    run_all(tmp_path, iterations=20)
    manifest = tmp_path / "manifests" / "api_free_manifest.json"
    assert verify_manifest(manifest, tmp_path) == (True, [])
    raw = tmp_path / "raw" / "manifest_ablation.json"
    raw.write_text(raw.read_text() + "\n", encoding="utf-8")
    valid, errors = verify_manifest(manifest, tmp_path)
    assert not valid
    assert any("hash mismatch" in error for error in errors)


def test_manifest_default_root_verification(tmp_path):
    run_all(tmp_path, iterations=5)
    valid, errors = verify_manifest(tmp_path / "manifests/api_free_manifest.json")
    assert valid, errors


def test_manifest_binds_source_tree(tmp_path):
    import json

    from rosetta.experiments import run_all, verify_manifest

    run_all(tmp_path, iterations=5)
    manifest_path = tmp_path / "manifests" / "api_free_manifest.json"
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    tree = payload["manifest"]["source_tree"]
    assert tree["scope"] == "package-source-normative-spec-schemas-and-conformance"
    assert tree["files"]
    paths = {item["path"] for item in tree["files"]}
    assert "spec/SPECIFICATION.md" in paths
    assert "spec/schemas/canonical-safety-event.schema.json" in paths
    assert "spec/schemas/a2a-agent-extension.schema.json" in paths
    assert "spec/conformance/a2a-message.json" in paths
    assert len(tree["sha256"]) == 64
    valid, errors = verify_manifest(manifest_path)
    assert valid, errors


def test_manifest_can_be_refreshed_without_rerunning_results(tmp_path):
    import json

    from rosetta.experiments import refresh_manifest, run_all, verify_manifest

    run_all(tmp_path, iterations=7)
    raw_path = tmp_path / "raw/latency.json"
    raw_hash_before = __import__("hashlib").sha256(raw_path.read_bytes()).hexdigest()
    refreshed = refresh_manifest(tmp_path)
    raw_hash_after = __import__("hashlib").sha256(raw_path.read_bytes()).hexdigest()
    assert raw_hash_after == raw_hash_before
    manifest = refreshed["manifest"]["manifest"]
    assert manifest["schema"] == "rosetta-experiment-manifest/1.2"
    assert manifest["manifest_refreshed_after_document_sync"] is True
    assert manifest["configuration"]["latency_iterations"] == 7
    valid, errors = verify_manifest(tmp_path / "manifests/api_free_manifest.json")
    assert valid, errors
    assert json.loads(raw_path.read_text(encoding="utf-8"))
