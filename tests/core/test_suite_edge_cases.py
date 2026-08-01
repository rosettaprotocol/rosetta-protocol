from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    CONFORMANCE_VECTOR_SCHEMA,
    ConformanceCaseResult,
    ConformanceSuiteResult,
    run_conformance_suite,
    run_conformance_vector,
)

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "spec" / "core" / "conformance" / "vectors"


def _vector(name: str = "core-valid-complete") -> dict[str, object]:
    return json.loads((VECTORS / f"{name}.json").read_text(encoding="utf-8"))


def test_suite_result_serialization_and_failed_aggregate() -> None:
    good = ConformanceCaseResult("good", "transaction_conformance", {}, {}, True)
    bad = ConformanceCaseResult(
        "bad",
        "invalid_vector",
        {},
        {},
        False,
        ("invalid",),
    )
    result = ConformanceSuiteResult((good, bad), "2026-07-14T12:00:00Z")
    value = result.to_dict()
    assert result.passed is False
    assert value["passed_count"] == 1
    assert value["failed_count"] == 1
    assert value["cases"][1]["errors"] == ["invalid"]


def test_vector_requires_valid_header_and_objects() -> None:
    vector = _vector()
    for field, value, match in (
        ("case_id", "", "case_id"),
        ("schema", "https://example.invalid/schema", "unsupported"),
        ("kind", "unknown", "unsupported"),
        ("transaction", [], "must be objects"),
        ("expected", [], "must be objects"),
    ):
        invalid = copy.deepcopy(vector)
        invalid[field] = value
        with pytest.raises(ValueError, match=match):
            run_conformance_vector(invalid)


def test_vector_context_rejects_wrong_shapes_and_malformed_entries() -> None:
    vector = _vector()
    for context, match in (
        ([], "context must be an object"),
        ({"public_keys": []}, "public_keys must be an object"),
        ({"public_keys": {1: "value"}}, "identifiers and values must be strings"),
        ({"public_keys": {"key": "not-base64"}}, "invalid Ed25519 public key"),
        ({"capability_chain": {}}, "capability_chain must be an array"),
        ({"revocations": {}}, "revocations must be an array"),
        ({"capability_chain": ["bad"]}, "capability_chain entries must be objects"),
        ({"revocations": ["bad"]}, "revocations entries must be objects"),
    ):
        invalid = copy.deepcopy(vector)
        invalid["context"] = context
        with pytest.raises(ValueError, match=match):
            run_conformance_vector(invalid)


def test_vector_rejects_invalid_length_ed25519_public_key() -> None:
    vector = _vector()
    vector["context"] = {"public_keys": {"short": base64.b64encode(b"short").decode("ascii")}}
    with pytest.raises(ValueError, match="invalid Ed25519 public key"):
        run_conformance_vector(vector)


def test_vector_accepts_raw_ed25519_public_key_context() -> None:
    vector = _vector()
    key = Ed25519PrivateKey.generate().public_key()
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    vector["context"] = {"public_keys": {"unused": base64.b64encode(raw).decode("ascii")}}
    result = run_conformance_vector(vector)
    assert result.passed


def test_transaction_rejection_detects_unexpected_model_acceptance() -> None:
    vector = _vector()
    vector["kind"] = "transaction_rejection"
    vector["expected"] = {"conformant": False, "issue_codes": ["MODEL_REJECTED"]}
    result = run_conformance_vector(vector)
    assert not result.passed
    assert result.actual["conformant"] is True
    assert any("conformant mismatch" in error for error in result.errors)
    assert any("issue_codes mismatch" in error for error in result.errors)


def test_vector_reports_expectation_and_hash_mismatches() -> None:
    vector = _vector()
    vector["expected"] = {
        "conformant": False,
        "issue_codes": ["FAKE_ISSUE"],
        "transaction_hash": "0" * 64,
    }
    result = run_conformance_vector(vector)
    assert not result.passed
    assert len(result.errors) == 3
    assert result.errors[-1] == "transaction_hash mismatch"


def test_suite_records_invalid_json_and_non_object_vectors(tmp_path: Path) -> None:
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    (tmp_path / "array.json").write_text("[]", encoding="utf-8")
    (tmp_path / "ignored.json").write_text(json.dumps({"schema": "other"}), encoding="utf-8")
    result = run_conformance_suite(tmp_path)
    assert not result.passed
    assert result.to_dict()["failed_count"] == 2
    assert {case.kind for case in result.cases} == {"invalid_vector"}


def test_suite_rejects_empty_directory_and_non_vector_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no Rosetta Core conformance vectors"):
        run_conformance_suite(tmp_path)
    path = tmp_path / "ordinary.json"
    path.write_text(json.dumps({"schema": "not-rosetta"}), encoding="utf-8")
    with pytest.raises(ValueError, match="no Rosetta Core conformance vectors"):
        run_conformance_suite(path)


def test_vector_schema_constant_is_stable() -> None:
    assert CONFORMANCE_VECTOR_SCHEMA.endswith("/conformance-vector-1.0.json")
