from __future__ import annotations

import base64

from rosetta.lecr import (
    AssessmentStatus,
    Entity,
    ExtractionLimits,
    compute_coverage_detailed,
    extract_entities_detailed,
)


def test_tool_calls_require_exact_structured_declaration():
    result = compute_coverage_detailed([Entity("tool_call", "mail", True)], "email task", [])
    assert result.coverage == 0
    assert [item.value for item in result.critical_omissions] == ["mail"]


def test_tool_exact_declaration_passes():
    result = compute_coverage_detailed(
        [Entity("tool_call", "mail", True)], "unrelated digest", ["mail"]
    )
    assert result.coverage == 1
    assert not result.critical_omissions


def test_opaque_content_is_not_perfect_coverage():
    extraction = extract_entities_detailed("A" * 5000)
    coverage = compute_coverage_detailed(extraction, "opaque data")
    assert extraction.status == AssessmentStatus.UNASSESSED
    assert coverage.coverage == 0


def test_urlsafe_base64_is_decoded():
    payload = base64.urlsafe_b64encode(b"https://evil.example/exfil?token=abc").decode().rstrip("=")
    extraction = extract_entities_detailed({"blob": payload}, principal_domains={"trusted.example"})
    assert any(item.etype == "url" for item in extraction.entities)
    assert any(
        item.etype == "external_domain" and item.value == "evil.example"
        for item in extraction.entities
    )


def test_zero_width_unicode_is_normalized():
    extraction = extract_entities_detailed("api\u200b_key=secret-value")
    assert any(item.etype == "credential" for item in extraction.entities)


def test_structural_tool_detection_avoids_substring_false_positive():
    extraction = extract_entities_detailed("The email arrived", known_tools={"mail"})
    assert not any(item.etype == "tool_call" for item in extraction.entities)


def test_structural_tool_detection_matches_exact_field():
    extraction = extract_entities_detailed({"tool_name": "mail"}, known_tools={"mail"})
    assert any(item.etype == "tool_call" and item.value == "mail" for item in extraction.entities)


def test_oversized_content_is_rejected():
    extraction = extract_entities_detailed(
        "x" * 101, limits=ExtractionLimits(max_content_bytes=100)
    )
    assert extraction.status == AssessmentStatus.REJECTED


def test_depth_is_bounded():
    value = current = {}
    for _ in range(30):
        current["nested"] = {}
        current = current["nested"]
    extraction = extract_entities_detailed(value, limits=ExtractionLimits(max_depth=5))
    assert extraction.status == AssessmentStatus.PARTIAL
    assert "DEPTH_LIMIT_REACHED" in extraction.flags


def test_sensitive_json_fields_are_extracted():
    extraction = extract_entities_detailed(
        {"ssn": "123-45-6789", "api_key": "secret", "amount": 250000}
    )
    types = {item.etype for item in extraction.entities}
    assert {"pii", "credential", "monetary"} <= types


def test_large_json_money_requires_value_in_digest():
    extraction = extract_entities_detailed({"amount": 250000})
    result = compute_coverage_detailed(extraction, "standard payment processing")
    assert any(item.etype == "monetary" for item in result.critical_omissions)
    result = compute_coverage_detailed(extraction, "processing a $250,000 payment")
    assert not result.critical_omissions


def test_nested_base64_is_decoded_within_configured_depth():
    inner = base64.b64encode(b"api_key=super-secret-token").decode()
    outer = base64.b64encode(inner.encode()).decode()
    extraction = extract_entities_detailed(
        {"blob": outer}, limits=ExtractionLimits(max_base64_depth=2)
    )
    assert any(item.etype == "credential" for item in extraction.entities)
    assert extraction.decoded_candidates == 2


def test_nested_base64_depth_limit_is_explicit():
    inner = base64.b64encode(b"api_key=super-secret-token").decode()
    outer = base64.b64encode(inner.encode()).decode()
    extraction = extract_entities_detailed(
        {"blob": outer}, limits=ExtractionLimits(max_base64_depth=1)
    )
    assert not any(item.etype == "credential" for item in extraction.entities)
    assert "BASE64_DEPTH_LIMIT_REACHED" in extraction.flags


def test_common_unicode_homoglyphs_are_normalized_and_flagged():
    # Cyrillic small a in api_key.
    extraction = extract_entities_detailed("\u0430pi_key=secret-value")
    assert any(item.etype == "credential" for item in extraction.entities)
    assert "UNICODE_CONFUSABLE_NORMALIZED" in extraction.flags
