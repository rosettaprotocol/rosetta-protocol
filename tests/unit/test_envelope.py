from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.envelope import ActionEvidence, EvidencePhase, EvidenceSource, TrustLevel


def test_envelope_ed25519_signature_and_content_binding(envelope_factory):
    key = Ed25519PrivateKey.generate()
    envelope = envelope_factory(content={"x": 1})
    envelope.sign(key, "test-key")
    assert envelope.verify(key.public_key())
    envelope.payload.content["x"] = 2
    assert not envelope.verify(key.public_key())


def test_raw_key_round_trip(envelope_factory):
    key = Ed25519PrivateKey.generate()
    raw_private = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    raw_public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    envelope = envelope_factory()
    envelope.sign(raw_private)
    assert envelope.verify(raw_public)


def test_evidence_cannot_claim_independent_agent_observation():
    try:
        ActionEvidence(
            action_id="a",
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.AGENT,
            observer_id="agent",
            trust_level=TrustLevel.ASSERTED,
            action_type="tool_call",
            tool_name="x",
        )
    except ValueError as exc:
        assert "cannot be sourced" in str(exc)
    else:
        raise AssertionError("invalid evidence accepted")


def test_chain_hash_binds_evidence(envelope_factory):
    envelope = envelope_factory(declared=["read"], observed=["read"])
    before = envelope.chain_hash
    envelope.add_evidence(
        ActionEvidence.observed_tool_request(
            tool_name="write",
            parameters={},
            observer_id="gateway",
            action_id="second",
        )
    )
    assert envelope.chain_hash != before


def test_envelope_builder_chain_and_round_trip():
    from rosetta.envelope import EnvelopeBuilder, RosettaEnvelope

    key = Ed25519PrivateKey.generate()
    builder = EnvelopeBuilder("agent", "principal")
    first = builder.build(
        recipient_id="recipient",
        recipient_principal="other",
        content={"x": 1},
        content_type="application/json",
        human_digest="send one value",
        signing_key=key,
        signing_key_id="k1",
    )
    second = builder.build(
        recipient_id="recipient",
        recipient_principal="other",
        content={"x": 2},
        content_type="application/json",
        human_digest="send second value",
    )
    assert first.verify(key.public_key())
    assert second.previous_envelope_id == first.envelope_id
    restored = RosettaEnvelope.from_dict(first.to_dict())
    assert restored.verify(key.public_key())
    assert restored.to_json()


def test_identity_payload_and_key_validation():
    import pytest

    from rosetta.envelope import Payload, RecipientIdentity, SenderIdentity

    with pytest.raises(ValueError):
        SenderIdentity("", "p")
    with pytest.raises(ValueError):
        RecipientIdentity("a", "")
    with pytest.raises(ValueError):
        Payload("text/plain", "x", "")
    with pytest.raises(ValueError):
        Payload("text/plain", "x", "a" * 1001)
    envelope = __import__("rosetta.envelope", fromlist=["RosettaEnvelope"]).RosettaEnvelope()
    with pytest.raises(ValueError):
        envelope.sign(b"short")
    key = Ed25519PrivateKey.generate()
    envelope.sign(key)
    with pytest.raises(ValueError):
        envelope.verify(b"short")


def test_evidence_validation_and_deduplication(envelope_factory):
    import pytest

    with pytest.raises(ValueError):
        ActionEvidence(
            "",
            EvidencePhase.REQUEST,
            EvidenceSource.GATEWAY,
            "g",
            TrustLevel.INDEPENDENT,
            "tool_call",
        )
    with pytest.raises(ValueError):
        ActionEvidence(
            "a",
            EvidencePhase.REQUEST,
            EvidenceSource.GATEWAY,
            "",
            TrustLevel.INDEPENDENT,
            "tool_call",
        )
    with pytest.raises(ValueError):
        ActionEvidence(
            "a", EvidencePhase.REQUEST, EvidenceSource.GATEWAY, "g", TrustLevel.INDEPENDENT, ""
        )
    evidence = ActionEvidence.observed_tool_request(
        tool_name="read", parameters={}, observer_id="g"
    )
    envelope = envelope_factory()
    envelope.add_evidence(evidence)
    count = len(envelope.evidence)
    envelope.add_evidence(evidence)
    assert len(envelope.evidence) == count
    assert envelope.observed_effects == []


def test_unsigned_or_invalid_signature_fails(envelope_factory):
    key = Ed25519PrivateKey.generate()
    envelope = envelope_factory()
    assert not envelope.verify(key.public_key())
    envelope.signature = "not-base64"
    assert not envelope.verify(key.public_key())


def test_affirmative_authorization_requires_reference(envelope_factory):
    import pytest

    from rosetta.envelope import EvidencePhase

    envelope = envelope_factory(declared=["read"], observed=["read"], authorized=None)
    request = envelope.evidence_by_phase(EvidencePhase.REQUEST)[0]
    with pytest.raises(ValueError, match="authorization_ref"):
        ActionEvidence.authorization_decision(
            action_id=request.action_id,
            tool_name="read",
            observer_id="authorizer",
            authorized=True,
            authorization_ref="",
            request_fingerprint=request.request_fingerprint,
        )


def test_rfc8032_ed25519_known_answer_vector():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    private_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public_bytes = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    )
    private = Ed25519PrivateKey.from_private_bytes(private_seed)
    public = Ed25519PublicKey.from_public_bytes(public_bytes)
    assert private.sign(b"") == expected_signature
    public.verify(expected_signature, b"")


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("sequence", 999),
        ("timestamp", "2030-01-01T00:00:00.000Z"),
        ("previous_envelope_id", "other"),
        ("previous_chain_hash", "f" * 64),
    ],
)
def test_signed_envelope_rejects_top_level_field_tamper(envelope_factory, field, replacement):
    key = Ed25519PrivateKey.generate()
    envelope = envelope_factory(declared=["read"], observed=["read"])
    envelope.sign(key)
    setattr(envelope, field, replacement)
    assert not envelope.verify(key.public_key())


def test_payload_and_evidence_hashes_reject_forged_serialized_content(envelope_factory):
    from rosetta.envelope import RosettaEnvelope

    value = envelope_factory(declared=["read"], observed=["read"]).to_dict()
    value["payload"]["content"] = {"forged": True}
    with pytest.raises(ValueError, match="content_hash"):
        RosettaEnvelope.from_dict(value)

    value = envelope_factory(declared=["read"], observed=["read"]).to_dict()
    value["evidence"][0]["tool_name"] = "write"
    with pytest.raises(ValueError, match="request_fingerprint"):
        RosettaEnvelope.from_dict(value)


def test_wire_values_must_be_strict_json_and_typed():
    from rosetta.envelope import Payload, RosettaEnvelope

    class Opaque:
        pass

    with pytest.raises(TypeError, match="unsupported canonical JSON"):
        Payload("application/json", {"opaque": Opaque()}, "digest")
    with pytest.raises(ValueError, match="non-finite"):
        Payload("application/json", {"value": float("nan")}, "digest")
    with pytest.raises(ValueError, match="tools_declared"):
        Payload("application/json", {}, "digest", tools_declared=[1])
    with pytest.raises(ValueError, match="content_type"):
        Payload("", {}, "digest")
    with pytest.raises(ValueError, match="sequence"):
        RosettaEnvelope(sequence=-1)
    with pytest.raises(ValueError, match="protocol version"):
        RosettaEnvelope(rosetta_version="0.0.0")


def test_action_evidence_strict_types_and_timestamp():
    with pytest.raises(ValueError, match="resources"):
        ActionEvidence.observed_tool_request(
            tool_name="read", parameters={}, observer_id="gateway", action_id="a"
        ).__class__(
            action_id="b",
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.GATEWAY,
            observer_id="gateway",
            trust_level=TrustLevel.INDEPENDENT,
            action_type="tool_call",
            resources=(1,),
        )
    with pytest.raises(ValueError, match="ISO-8601"):
        ActionEvidence(
            action_id="a",
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.GATEWAY,
            observer_id="gateway",
            trust_level=TrustLevel.INDEPENDENT,
            action_type="tool_call",
            timestamp="not-a-time",
        )
    with pytest.raises(ValueError, match="reversible"):
        ActionEvidence(
            action_id="a",
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.GATEWAY,
            observer_id="gateway",
            trust_level=TrustLevel.INDEPENDENT,
            action_type="tool_call",
            reversible=1,
        )


def test_from_dict_rejects_chain_hash_and_version_tamper(envelope_factory):
    from rosetta.envelope import RosettaEnvelope

    value = envelope_factory().to_dict()
    value["sequence"] += 1
    with pytest.raises(ValueError, match="chain_hash"):
        RosettaEnvelope.from_dict(value)
    value = envelope_factory().to_dict()
    value["schema_version"] = "0.9"
    with pytest.raises(ValueError, match="schema version"):
        RosettaEnvelope.from_dict(value)


def test_identity_components_require_canonical_unambiguous_text():
    from rosetta.envelope import RecipientIdentity, SenderIdentity

    with pytest.raises(ValueError, match="edge whitespace"):
        SenderIdentity(" agent", "principal")
    with pytest.raises(ValueError, match="NFKC"):
        SenderIdentity("\uff21gent", "principal")
    with pytest.raises(ValueError, match="control or formatting"):
        RecipientIdentity("agent\u200b", "principal")

    # Case is intentionally preserved and therefore remains a distinct identity.
    lower = SenderIdentity("agent", "principal")
    upper = SenderIdentity("Agent", "principal")
    assert lower.agent_id != upper.agent_id
