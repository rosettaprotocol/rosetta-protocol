from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.ledger import AuditLedger
from rosetta.privacy import (
    DisclosureMode,
    MetadataPrivacyPolicy,
    PrivacyError,
    keyed_commitment,
    make_entity_reference,
)


def test_keyed_commitment_is_domain_separated_and_does_not_disclose_plaintext():
    key = b"k" * 32
    one = keyed_commitment("alice@example.com", key=key, context="email")
    two = keyed_commitment("alice@example.com", key=key, context="recipient")
    assert one != two
    assert len(one) == 64
    assert "alice" not in one
    reference = make_entity_reference("email", "alice@example.com", key=key)
    assert reference.category == "email"
    assert reference.commitment != one
    assert "alice" not in json.dumps(reference.to_dict())


def test_metadata_policy_redacts_or_commits_sensitive_fields_and_preserves_safe_fields():
    redacted = MetadataPrivacyPolicy().sanitize(
        {
            "case": "incident-7",
            "api_key": "sk-secret-value",
            "nested": {"password": "hunter2", "count": 3},
        }
    )
    assert redacted == {
        "case": "incident-7",
        "api_key": "[REDACTED]",
        "nested": {"password": "[REDACTED]", "count": 3},
    }

    committed = MetadataPrivacyPolicy(
        mode=DisclosureMode.COMMIT,
        commitment_key=b"c" * 32,
    ).sanitize({"token": "sensitive-token"})
    value = committed["token"]
    assert value.startswith("hmac-sha256:")
    assert "sensitive-token" not in value


def test_metadata_policy_rejects_unsafe_or_unbounded_values():
    with pytest.raises(PrivacyError):
        MetadataPrivacyPolicy(mode=DisclosureMode.COMMIT)
    with pytest.raises(PrivacyError):
        MetadataPrivacyPolicy(max_depth=1).sanitize({"a": {"b": {"c": 1}}})
    with pytest.raises(PrivacyError):
        MetadataPrivacyPolicy(max_items=2).sanitize({"a": 1, "b": 2})
    with pytest.raises(PrivacyError):
        MetadataPrivacyPolicy().sanitize({"bad": object()})
    with pytest.raises(PrivacyError):
        MetadataPrivacyPolicy().sanitize({"number": float("nan")})


def test_ledger_sanitizes_metadata_before_signing_and_persistence(tmp_path, envelope_factory):
    path = tmp_path / "audit.jsonl"
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(
        path,
        signing_key=key,
        signing_key_id="ledger-key",
        metadata_privacy_policy=MetadataPrivacyPolicy(
            mode=DisclosureMode.COMMIT,
            commitment_key=b"p" * 32,
        ),
    )
    entry = ledger.append(
        envelope_factory(),
        "flag",
        {"case": "case-1", "secret_key": "do-not-write-this"},
    )
    assert entry.metadata["case"] == "case-1"
    assert entry.metadata["secret_key"].startswith("hmac-sha256:")
    persisted = path.read_text(encoding="utf-8")
    assert "do-not-write-this" not in persisted
    assert ledger.verify_integrity() == (True, None)
