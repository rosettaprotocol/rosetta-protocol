from __future__ import annotations

import time

from rosetta.lecr import ExtractionLimits, extract_entities_detailed


def test_repetitive_payload_is_bounded_by_size_limit():
    limits = ExtractionLimits(max_content_bytes=4096)
    started = time.perf_counter()
    result = extract_entities_detailed("A" * 100_000, limits=limits)
    elapsed = time.perf_counter() - started
    assert result.status.value == "rejected"
    assert elapsed < 0.1


def test_base64_candidates_are_bounded():
    import base64

    payload = {
        f"field_{index}": base64.b64encode(f"unique-payload-{index:04d}".encode()).decode()
        for index in range(100)
    }
    result = extract_entities_detailed(payload, limits=ExtractionLimits(max_base64_candidates=4))
    assert result.decoded_candidates <= 4
    assert "BASE64_CANDIDATE_LIMIT_REACHED" in result.flags


def test_all_extraction_limits_validate_and_fail_visibly():
    import base64

    import pytest

    with pytest.raises(ValueError):
        ExtractionLimits(max_entities=0)
    with pytest.raises(ValueError):
        ExtractionLimits(max_decoded_bytes=100, max_total_decoded_bytes=50)

    entity_limited = extract_entities_detailed(
        {f"field_{index}": f"user{index}@example{index}.com" for index in range(20)},
        limits=ExtractionLimits(max_entities=2),
    )
    assert entity_limited.status.value == "partial"
    assert "ENTITY_LIMIT_REACHED" in entity_limited.flags
    assert len(entity_limited.entities) <= 2

    string_limited = extract_entities_detailed(
        "ordinary " * 100,
        limits=ExtractionLimits(max_string_scan=32),
    )
    assert string_limited.status.value == "partial"
    assert "STRING_SCAN_LIMIT_REACHED" in string_limited.flags

    first = base64.b64encode(b"api_key=one-secret-value").decode()
    second = base64.b64encode(b"api_key=two-secret-value").decode()
    total_limited = extract_entities_detailed(
        {"a": first, "b": second},
        limits=ExtractionLimits(
            max_decoded_bytes=32,
            max_total_decoded_bytes=32,
            max_base64_candidates=8,
        ),
    )
    assert total_limited.status.value == "partial"
    assert "BASE64_TOTAL_DECODED_LIMIT_REACHED" in total_limited.flags
