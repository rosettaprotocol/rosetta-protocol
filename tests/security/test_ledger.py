from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.ledger import AuditLedger, DynamicMerkleTree


def test_ledger_detects_entry_tamper(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    ledger.append(envelope_factory(), "pass")
    assert ledger.verify_integrity() == (True, None)
    ledger.entries[0].decision = "block"
    valid, reason = ledger.verify_integrity()
    assert not valid
    assert "signature/hash" in reason


def test_ledger_detects_merkle_leaf_tamper(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    ledger.append(envelope_factory(), "pass")
    ledger.merkle.leaves[0] = "0" * 64
    valid, reason = ledger.verify_integrity()
    assert not valid
    assert "merkle" in reason


def test_inclusion_proof_verifies(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    for index in range(5):
        ledger.append(envelope_factory(content={"i": index}), "pass")
    proof = ledger.inclusion_proof(3)
    assert DynamicMerkleTree.verify_proof(
        proof["entry_hash"], proof["index"], proof["proof"], proof["root"]
    )


def test_checkpoint_is_signed(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    ledger.append(envelope_factory(), "pass")
    checkpoint = ledger.checkpoint()
    assert ledger.verify_checkpoint(checkpoint)
    checkpoint.merkle_root = "0" * 64
    assert not ledger.verify_checkpoint(checkpoint)


def test_durable_reload_validates(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "ledger.jsonl"
    ledger = AuditLedger(path, signing_key=key, signing_key_id="k1")
    ledger.append(envelope_factory(), "pass")
    loaded = AuditLedger(path, signing_key=key, signing_key_id="k1")
    assert loaded.verify_integrity() == (True, None)


def test_persisted_checkpoint_detects_truncation_and_rollback(tmp_path, envelope_factory):
    import pytest

    key = Ed25519PrivateKey.generate()
    path = tmp_path / "ledger.jsonl"
    ledger = AuditLedger(path, signing_key=key, signing_key_id="k1")
    for index in range(3):
        ledger.append(envelope_factory(content={"i": index}), "pass")
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:2]) + "\n")
    with pytest.raises(ValueError, match=r"checkpoint|truncation|rollback"):
        AuditLedger(path, signing_key=key, signing_key_id="k1")


def test_anchored_prefix_allows_crash_tail_but_rejects_wrong_root(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "ledger.jsonl"
    ledger = AuditLedger(path, signing_key=key, signing_key_id="k1")
    ledger.append(envelope_factory(), "pass")
    checkpoint = ledger.checkpoint()
    ledger.append(envelope_factory(content={"tail": True}), "pass")
    assert ledger.verify_anchored_prefix(checkpoint)
    checkpoint.merkle_root = "0" * 64
    assert not ledger.verify_anchored_prefix(checkpoint)


def test_ledger_detects_sequence_order_chain_and_root_tamper(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    for index in range(3):
        ledger.append(envelope_factory(content={"i": index}), "pass")

    ledger.entries[0], ledger.entries[1] = ledger.entries[1], ledger.entries[0]
    valid, reason = ledger.verify_integrity()
    assert not valid
    assert "sequence mismatch" in reason

    clean = AuditLedger(tmp_path / "second.jsonl", signing_key=key, signing_key_id="k1")
    clean.append(envelope_factory(), "pass")
    clean.merkle.levels[-1][0] = "0" * 64
    valid, reason = clean.verify_integrity()
    assert not valid
    assert "merkle root mismatch" in reason


def test_inclusion_proof_rejects_wrong_index_hash_side_and_root(tmp_path, envelope_factory):
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(tmp_path / "ledger.jsonl", signing_key=key, signing_key_id="k1")
    for index in range(4):
        ledger.append(envelope_factory(content={"i": index}), "pass")
    proof = ledger.inclusion_proof(2)
    assert not DynamicMerkleTree.verify_proof(
        "0" * 64, proof["index"], proof["proof"], proof["root"]
    )
    assert not DynamicMerkleTree.verify_proof(
        proof["entry_hash"], proof["index"] + 1, proof["proof"], proof["root"]
    )
    bad_proof = [dict(item) for item in proof["proof"]]
    bad_proof[0]["side"] = "invalid"
    assert not DynamicMerkleTree.verify_proof(
        proof["entry_hash"], proof["index"], bad_proof, proof["root"]
    )
    assert not DynamicMerkleTree.verify_proof(
        proof["entry_hash"], proof["index"], proof["proof"], "f" * 64
    )
