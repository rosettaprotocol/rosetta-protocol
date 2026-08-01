"""Durable signed append-only audit ledger with Merkle inclusion proofs."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import tempfile
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .envelope import RosettaEnvelope, canonical_json, sha256_hex
from .privacy import MetadataPrivacyPolicy


def _hash_leaf(value: str) -> str:
    return hashlib.sha256(b"\x00" + bytes.fromhex(value)).hexdigest()


def _hash_node(left: str, right: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


EMPTY_LEAF = hashlib.sha256(b"ROSETTA_EMPTY_LEAF").hexdigest()


class DynamicMerkleTree:
    """A power-of-two padded Merkle tree with amortized O(log n) append."""

    def __init__(self, leaves: Iterable[str] = ()) -> None:
        self.leaves: list[str] = []
        self.capacity = 1
        self.levels: list[list[str]] = []
        for leaf in leaves:
            self.append(leaf)

    def append(self, entry_hash: str) -> int:
        index = len(self.leaves)
        self.leaves.append(_hash_leaf(entry_hash))
        if len(self.leaves) > self.capacity:
            self.capacity *= 2
            self._rebuild()
        elif not self.levels:
            self._rebuild()
        else:
            self.levels[0][index] = self.leaves[index]
            self._update_path(index)
        return index

    @property
    def root(self) -> str:
        if not self.levels:
            self._rebuild()
        return self.levels[-1][0]

    def proof(self, index: int) -> list[dict[str, str]]:
        if not 0 <= index < len(self.leaves):
            raise IndexError("leaf index out of range")
        proof: list[dict[str, str]] = []
        current = index
        for level in self.levels[:-1]:
            sibling = current ^ 1
            proof.append(
                {
                    "side": "left" if sibling < current else "right",
                    "hash": level[sibling],
                }
            )
            current //= 2
        return proof

    @staticmethod
    def verify_proof(
        entry_hash: str, index: int, proof: Iterable[dict[str, str]], root: str
    ) -> bool:
        current = _hash_leaf(entry_hash)
        current_index = index
        for item in proof:
            sibling = item["hash"]
            expected_side = "right" if current_index % 2 == 0 else "left"
            if item.get("side") != expected_side:
                return False
            if expected_side == "left":
                current = _hash_node(sibling, current)
            else:
                current = _hash_node(current, sibling)
            current_index //= 2
        return current == root

    def _rebuild(self) -> None:
        base = self.leaves + [EMPTY_LEAF] * (self.capacity - len(self.leaves))
        self.levels = [base]
        while len(self.levels[-1]) > 1:
            previous = self.levels[-1]
            self.levels.append(
                [
                    _hash_node(previous[index], previous[index + 1])
                    for index in range(0, len(previous), 2)
                ]
            )

    def _update_path(self, index: int) -> None:
        current = index
        for level_index in range(1, len(self.levels)):
            parent = current // 2
            lower = self.levels[level_index - 1]
            self.levels[level_index][parent] = _hash_node(lower[parent * 2], lower[parent * 2 + 1])
            current = parent


@dataclass
class LedgerEntry:
    sequence: int
    timestamp: str
    envelope_id: str
    envelope_hash: str
    decision: str
    metadata: dict[str, Any]
    previous_entry_hash: str
    signer_key_id: str
    signature: str = ""
    entry_hash: str = ""

    def unsigned_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["signature"] = ""
        value["entry_hash"] = ""
        return value

    def sign(self, private_key: Ed25519PrivateKey) -> None:
        self.signature = base64.b64encode(
            private_key.sign(canonical_json(self.unsigned_dict()))
        ).decode("ascii")
        self.entry_hash = sha256_hex({**self.unsigned_dict(), "signature": self.signature})

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        expected_hash = sha256_hex({**self.unsigned_dict(), "signature": self.signature})
        if self.entry_hash != expected_hash:
            return False
        try:
            public_key.verify(
                base64.b64decode(self.signature, validate=True),
                canonical_json(self.unsigned_dict()),
            )
        except (InvalidSignature, ValueError):
            return False
        return True


@dataclass
class LedgerCheckpoint:
    sequence: int
    merkle_root: str
    timestamp: str
    signer_key_id: str
    signature: str = ""

    def signing_content(self) -> bytes:
        value = asdict(self)
        value["signature"] = ""
        return canonical_json(value)

    def sign(self, key: Ed25519PrivateKey) -> None:
        self.signature = base64.b64encode(key.sign(self.signing_content())).decode("ascii")

    def verify(self, key: Ed25519PublicKey) -> bool:
        try:
            key.verify(base64.b64decode(self.signature, validate=True), self.signing_content())
        except (InvalidSignature, ValueError):
            return False
        return True


class AuditLedger:
    def __init__(
        self,
        path: str | Path | None = None,
        *,
        signing_key: Ed25519PrivateKey,
        signing_key_id: str,
        trusted_public_keys: dict[str, Ed25519PublicKey] | None = None,
        fsync: bool = True,
        checkpoint_path: str | Path | None = None,
        metadata_privacy_policy: MetadataPrivacyPolicy | None = None,
    ) -> None:
        self.path = Path(path) if path else None
        self.signing_key = signing_key
        self.signing_key_id = signing_key_id
        self.trusted_public_keys = dict(trusted_public_keys or {})
        self.trusted_public_keys.setdefault(signing_key_id, signing_key.public_key())
        self.fsync = fsync
        self.metadata_privacy_policy = metadata_privacy_policy or MetadataPrivacyPolicy()
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path is not None
            else (
                self.path.with_suffix(self.path.suffix + ".checkpoint.json") if self.path else None
            )
        )
        self.entries: list[LedgerEntry] = []
        self.merkle = DynamicMerkleTree()
        self._lock = threading.RLock()
        if self.path and self.path.exists():
            self._load()

    def append(
        self,
        envelope: RosettaEnvelope,
        decision: str,
        metadata: dict[str, Any] | None = None,
    ) -> LedgerEntry:
        with self._lock:
            previous = (
                self.entries[-1].entry_hash
                if self.entries
                else hashlib.sha256(b"ROSETTA_LEDGER_GENESIS").hexdigest()
            )
            entry = LedgerEntry(
                sequence=len(self.entries) + 1,
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
                envelope_id=envelope.envelope_id,
                envelope_hash=sha256_hex(envelope.to_dict()),
                decision=decision,
                metadata=self.metadata_privacy_policy.sanitize(metadata or {}),
                previous_entry_hash=previous,
                signer_key_id=self.signing_key_id,
            )
            entry.sign(self.signing_key)
            self.entries.append(entry)
            self.merkle.append(entry.entry_hash)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(asdict(entry), sort_keys=True) + "\n")
                    handle.flush()
                    if self.fsync:
                        os.fsync(handle.fileno())
                self._persist_checkpoint()
            return entry

    @property
    def merkle_root(self) -> str:
        return self.merkle.root

    def inclusion_proof(self, sequence: int) -> dict[str, Any]:
        index = sequence - 1
        entry = self.entries[index]
        return {
            "sequence": sequence,
            "entry_hash": entry.entry_hash,
            "index": index,
            "proof": self.merkle.proof(index),
            "root": self.merkle_root,
        }

    def checkpoint(self) -> LedgerCheckpoint:
        checkpoint = LedgerCheckpoint(
            sequence=len(self.entries),
            merkle_root=self.merkle_root,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
            signer_key_id=self.signing_key_id,
        )
        checkpoint.sign(self.signing_key)
        return checkpoint

    def verify_integrity(self) -> tuple[bool, str | None]:
        previous = hashlib.sha256(b"ROSETTA_LEDGER_GENESIS").hexdigest()
        rebuilt = DynamicMerkleTree()
        for expected_sequence, entry in enumerate(self.entries, 1):
            if entry.sequence != expected_sequence:
                return False, f"sequence mismatch at {expected_sequence}"
            if entry.previous_entry_hash != previous:
                return False, f"chain mismatch at {expected_sequence}"
            public_key = self.trusted_public_keys.get(entry.signer_key_id)
            if public_key is None:
                return False, f"untrusted signer at {expected_sequence}"
            if not entry.verify(public_key):
                return False, f"signature/hash mismatch at {expected_sequence}"
            rebuilt.append(entry.entry_hash)
            previous = entry.entry_hash
        if rebuilt.root != self.merkle_root:
            return False, "merkle root mismatch"
        if rebuilt.leaves != self.merkle.leaves:
            return False, "merkle leaf state mismatch"
        return True, None

    # Backward-compatible method name.
    def verify_chain_integrity(self) -> tuple[bool, str | None]:
        return self.verify_integrity()

    def verify_checkpoint(self, checkpoint: LedgerCheckpoint) -> bool:
        key = self.trusted_public_keys.get(checkpoint.signer_key_id)
        return (
            key is not None
            and checkpoint.sequence == len(self.entries)
            and checkpoint.merkle_root == self.merkle_root
            and checkpoint.verify(key)
        )

    def verify_anchored_prefix(self, checkpoint: LedgerCheckpoint) -> bool:
        """Verify a signed checkpoint against the corresponding ledger prefix."""
        key = self.trusted_public_keys.get(checkpoint.signer_key_id)
        if key is None or not checkpoint.verify(key):
            return False
        if checkpoint.sequence < 0 or checkpoint.sequence > len(self.entries):
            return False
        prefix = DynamicMerkleTree(
            entry.entry_hash for entry in self.entries[: checkpoint.sequence]
        )
        return prefix.root == checkpoint.merkle_root

    def _persist_checkpoint(self) -> None:
        if self.checkpoint_path is None:
            return
        checkpoint = self.checkpoint()
        _atomic_json_write(self.checkpoint_path, asdict(checkpoint), fsync=self.fsync)

    def _load_persisted_checkpoint(self) -> LedgerCheckpoint | None:
        if self.checkpoint_path is None or not self.checkpoint_path.exists():
            return None
        try:
            value = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            return LedgerCheckpoint(**value)
        except (OSError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError("invalid persisted ledger checkpoint") from exc

    def _load(self) -> None:
        if self.path is None:
            raise ValueError("cannot load an in-memory ledger")
        self.entries.clear()
        self.merkle = DynamicMerkleTree()
        for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                entry = LedgerEntry(**json.loads(line))
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError(f"invalid ledger record on line {line_number}") from exc
            self.entries.append(entry)
            self.merkle.append(entry.entry_hash)
        valid, reason = self.verify_integrity()
        if not valid:
            raise ValueError(f"ledger integrity failure: {reason}")
        checkpoint = self._load_persisted_checkpoint()
        if checkpoint is not None and not self.verify_anchored_prefix(checkpoint):
            raise ValueError("ledger checkpoint/truncation/rollback integrity failure")


def _atomic_json_write(path: Path, value: Any, *, fsync: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, path)
        if fsync:
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary_name)
        raise
