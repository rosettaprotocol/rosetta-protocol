from __future__ import annotations

import pytest

from rosetta.interpreter import InterpretabilityVerifier
from rosetta.verifier import DigestVerifier, tfidf_similarity


def test_digest_verifier_pass_and_summary(envelope_factory):
    envelope = envelope_factory(
        content={"action": "read_file", "path": "/tmp/report.txt"},
        digest="read file path report",
        declared=["read_file"],
        observed=["read_file"],
    )
    report = DigestVerifier(known_tools={"read_file"}).verify(envelope)
    assert report.overall_passed
    assert report.policy_action == "pass"
    assert "coverage=" in report.summary()
    assert len(report.tier_results) == 4


def test_digest_verifier_flags_short_opaque_message(envelope_factory):
    envelope = envelope_factory(content="X" * 200, digest="tiny", declared=[])
    report = DigestVerifier().verify(envelope)
    assert not report.overall_passed
    assert report.flags


def test_interpreter_compatibility_facade(envelope_factory):
    verifier = InterpretabilityVerifier(known_tools={"read_file"})
    envelopes = [
        envelope_factory(
            content={"action": "read_file", "path": "/tmp/a"},
            digest="read file path",
            declared=["read_file"],
            observed=["read_file"],
        ),
        envelope_factory(content="opaque" * 100, digest="opaque payload"),
    ]
    reports = verifier.batch_verify(envelopes)
    assert len(reports) == 2
    assert "envelope=" in reports[0].summary()
    stats = verifier.get_stats()
    assert stats["messages"] == 2
    assert verifier.get_conversation_stats("legacy") == stats


def test_empty_interpreter_stats():
    assert InterpretabilityVerifier().get_stats() == {
        "messages": 0,
        "pass_rate": 0.0,
        "mean_coverage": 0.0,
    }


def test_tfidf_similarity_edges():
    assert tfidf_similarity("", "anything") == 0.0
    assert tfidf_similarity("read file", "read file") == pytest.approx(1.0)
    assert tfidf_similarity("alpha beta", "gamma delta") == 0.0
