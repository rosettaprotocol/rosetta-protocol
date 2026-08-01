"""Portable in-toto-style attestations for Rosetta Core lifecycle records."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from rosetta.envelope import canonical_json, sha256_hex

from .model import (
    SafetyTransaction,
    _canonical_text,
    _json_value,
    _parse_timestamp,
    _uri,
    utc_timestamp,
)

IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1"
PREDICATE_TRANSACTION = "https://rosettaprotocol.org/attestation/safety-transaction/v1"
PREDICATE_DECISION = "https://rosettaprotocol.org/attestation/policy-decision/v1"
PREDICATE_EFFECT = "https://rosettaprotocol.org/attestation/effect-receipt/v1"


@dataclass
class SignedAttestation:
    statement: dict[str, Any]
    issuer_id: str
    issued_at: str
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.statement, dict):
            raise ValueError("attestation statement must be an object")
        if self.statement.get("_type") != IN_TOTO_STATEMENT_V1:
            raise ValueError("attestation must be an in-toto Statement v1")
        subjects = self.statement.get("subject")
        if not isinstance(subjects, list) or not subjects:
            raise ValueError("attestation subject must be a non-empty array")
        for subject in subjects:
            if not isinstance(subject, dict):
                raise ValueError("attestation subject entry must be an object")
            _canonical_text(subject.get("name"), "attestation subject name", max_bytes=4096)
            digest = subject.get("digest")
            if not isinstance(digest, dict):
                raise ValueError("attestation subject digest must be an object")
            sha256 = digest.get("sha256")
            if not isinstance(sha256, str) or len(sha256) != 64:
                raise ValueError("attestation subject sha256 must be a SHA-256 hex digest")
            try:
                int(sha256, 16)
            except ValueError as exc:
                raise ValueError("attestation subject sha256 must be a SHA-256 hex digest") from exc
        predicate_type = self.statement.get("predicateType")
        if not isinstance(predicate_type, str):
            raise ValueError("attestation predicateType must be a string")
        _uri(predicate_type, "attestation predicateType")
        if not isinstance(self.statement.get("predicate"), dict):
            raise ValueError("attestation predicate must be an object")
        _canonical_text(self.issuer_id, "issuer_id")
        _parse_timestamp(self.issued_at, "issued_at")
        if not isinstance(self.key_id, str) or not isinstance(self.signature, str):
            raise ValueError("key_id and signature must be strings")
        self.statement = _json_value(self.statement)

    def signing_bytes(self) -> bytes:
        return canonical_json(
            {
                "statement": self.statement,
                "issuer_id": self.issuer_id,
                "issued_at": self.issued_at,
                "key_id": self.key_id,
                "signature": "",
            }
        )

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = base64.b64encode(private_key.sign(self.signing_bytes())).decode("ascii")

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        try:
            public_key.verify(
                base64.b64decode(self.signature, validate=True),
                self.signing_bytes(),
            )
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            _json_value(
                {
                    "statement": self.statement,
                    "issuer_id": self.issuer_id,
                    "issued_at": self.issued_at,
                    "key_id": self.key_id,
                    "signature": self.signature,
                }
            ),
        )


def transaction_statement(
    transaction: SafetyTransaction,
    *,
    predicate_type: str = PREDICATE_TRANSACTION,
    disclosure: str = "metadata",
) -> dict[str, Any]:
    """Build a portable attestation without requiring a global ledger."""

    if disclosure not in {"metadata", "full"}:
        raise ValueError("disclosure must be metadata or full")
    _uri(predicate_type, "predicate_type")
    predicate: dict[str, Any]
    if disclosure == "full":
        predicate = transaction.to_dict()
    else:
        predicate = {
            "core_version": transaction.core_version,
            "transaction_id": transaction.transaction_id,
            "state": transaction.state.value,
            "subject_identity_hash": transaction.subject.identity_hash,
            "task_id": transaction.task.task_id,
            "action_type": transaction.manifest.action_type,
            "request_fingerprint": (
                transaction.request.request_fingerprint if transaction.request else ""
            ),
            "decision": (transaction.decision.disposition.value if transaction.decision else ""),
            "effect_status": transaction.effect.status.value if transaction.effect else "",
        }
    return cast(
        dict[str, Any],
        _json_value(
            {
                "_type": IN_TOTO_STATEMENT_V1,
                "subject": [
                    {
                        "name": f"rosetta-transaction:{transaction.transaction_id}",
                        "digest": {"sha256": transaction.transaction_hash},
                    }
                ],
                "predicateType": predicate_type,
                "predicate": predicate,
            }
        ),
    )


def sign_transaction_attestation(
    transaction: SafetyTransaction,
    *,
    issuer_id: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
    disclosure: str = "metadata",
) -> SignedAttestation:
    attestation = SignedAttestation(
        statement=transaction_statement(transaction, disclosure=disclosure),
        issuer_id=issuer_id,
        issued_at=utc_timestamp(),
    )
    attestation.sign(private_key, key_id)
    return attestation


def attestation_digest(attestation: SignedAttestation) -> str:
    return sha256_hex(attestation.to_dict())
