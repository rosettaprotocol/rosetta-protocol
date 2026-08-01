"""Canonical Rosetta safety event and cryptographically signed envelope.

The model deliberately separates four evidence channels:

1. agent declaration (human digest and declared tools),
2. gateway-observed requested actions,
3. authorization decisions, and
4. tool/runtime-observed effects.

A gateway MUST NOT rewrite an agent declaration from its own observations.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import time
import unicodedata
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .version import PROTOCOL_VERSION, SCHEMA_VERSION


def _utc_timestamp() -> str:
    now = time.time()
    seconds = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now))
    millis = int((now % 1) * 1000)
    return f"{seconds}.{millis:03d}Z"


def canonical_json(value: Any) -> bytes:
    """Encode a strict, deterministic JSON value; never stringify opaque objects."""
    return json.dumps(
        _json_compatible(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(value: Any) -> str:
    raw = value if isinstance(value, bytes) else canonical_json(value)
    return hashlib.sha256(raw).hexdigest()


def _json_compatible(value: Any) -> Any:
    """Return a strict JSON-native representation suitable for signatures and wire use."""
    if isinstance(value, Enum):
        return value.value
    if value is None or type(value) in {bool, int, str}:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite numbers are not valid canonical JSON")
        return value
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("canonical JSON object keys must be strings")
        return {key: _json_compatible(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_compatible(item) for item in value]
    raise TypeError(f"unsupported canonical JSON value: {type(value).__name__}")


def _validate_timestamp(value: str, field_name: str = "timestamp") -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} is required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone")


def _validate_identity_component(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value or value != value.strip():
        raise ValueError(f"{label} must be non-empty canonical text without edge whitespace")
    normalized = unicodedata.normalize("NFKC", value)
    if normalized != value:
        raise ValueError(f"{label} must be Unicode NFKC-normalized")
    if len(value.encode("utf-8")) > 512:
        raise ValueError(f"{label} exceeds the 512-byte identity limit")
    if any(unicodedata.category(character).startswith("C") for character in value):
        raise ValueError(f"{label} contains a control or formatting character")
    return value


class EvidenceSource(str, Enum):
    AGENT = "agent"
    GATEWAY = "gateway"
    AUTHORIZER = "authorizer"
    TOOL = "tool"
    RUNTIME = "runtime"


class EvidencePhase(str, Enum):
    DECLARATION = "declaration"
    REQUEST = "request"
    AUTHORIZATION = "authorization"
    EFFECT = "effect"


class TrustLevel(str, Enum):
    UNTRUSTED = "untrusted"
    ASSERTED = "asserted"
    INDEPENDENT = "independent"
    ATTESTED = "attested"


@dataclass(frozen=True)
class SenderIdentity:
    agent_id: str
    principal: str
    agent_card_ref: str = ""

    def __post_init__(self) -> None:
        _validate_identity_component(self.agent_id, "sender agent_id")
        _validate_identity_component(self.principal, "sender principal")
        if self.agent_card_ref:
            _validate_identity_component(self.agent_card_ref, "sender agent_card_ref")
        elif not isinstance(self.agent_card_ref, str):
            raise ValueError("sender agent_card_ref must be a string")


@dataclass(frozen=True)
class RecipientIdentity:
    agent_id: str
    principal: str

    def __post_init__(self) -> None:
        _validate_identity_component(self.agent_id, "recipient agent_id")
        _validate_identity_component(self.principal, "recipient principal")


@dataclass
class Payload:
    content_type: str
    content: Any
    human_digest: str
    tools_declared: list[str] = field(default_factory=list)
    claimed_authorization: str = ""
    data_classification: str = "unspecified"
    content_hash: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.content_type, str) or not self.content_type.strip():
            raise ValueError("content_type is required")
        if not isinstance(self.human_digest, str):
            raise ValueError("human_digest must be a string")
        if not isinstance(self.tools_declared, list) or not all(
            isinstance(tool, str) for tool in self.tools_declared
        ):
            raise ValueError("tools_declared must be an array of strings")
        if not isinstance(self.claimed_authorization, str):
            raise ValueError("claimed_authorization must be a string")
        if not isinstance(self.data_classification, str):
            raise ValueError("data_classification must be a string")
        _json_compatible(self.content)
        digest = self.human_digest.strip() if self.human_digest else ""
        if not digest:
            raise ValueError("human_digest is required")
        if len(digest) > 1000:
            raise ValueError("human_digest must not exceed 1000 characters")
        self.human_digest = digest
        self.tools_declared = sorted({tool.strip() for tool in self.tools_declared if tool.strip()})
        expected_hash = sha256_hex(self.content)
        if self.content_hash and self.content_hash != expected_hash:
            raise ValueError("payload content_hash does not match content")
        self.content_hash = expected_hash


@dataclass(frozen=True)
class ActionEvidence:
    """An immutable observation or authorization record for one action."""

    action_id: str
    phase: EvidencePhase
    source: EvidenceSource
    observer_id: str
    trust_level: TrustLevel
    action_type: str
    tool_name: str = ""
    parameters: Any = field(default_factory=dict)
    resources: tuple[str, ...] = ()
    authorization_ref: str = ""
    authorized: bool | None = None
    reversible: bool | None = None
    external_recipient: str = ""
    success: bool | None = None
    effect_summary: str = ""
    request_fingerprint: str = ""
    timestamp: str = field(default_factory=_utc_timestamp)
    evidence_hash: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.phase, EvidencePhase):
            raise ValueError("phase must be an EvidencePhase")
        if not isinstance(self.source, EvidenceSource):
            raise ValueError("source must be an EvidenceSource")
        if not isinstance(self.trust_level, TrustLevel):
            raise ValueError("trust_level must be a TrustLevel")
        for name in (
            "action_id",
            "observer_id",
            "action_type",
            "tool_name",
            "authorization_ref",
            "external_recipient",
            "effect_summary",
            "request_fingerprint",
            "timestamp",
        ):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        resources = tuple(self.resources)
        if not all(isinstance(item, str) and item.strip() for item in resources):
            raise ValueError("resources must contain non-empty strings")
        object.__setattr__(self, "resources", resources)
        _json_compatible(self.parameters)
        if self.authorized is not None and type(self.authorized) is not bool:
            raise ValueError("authorized must be a boolean or null")
        if self.reversible is not None and type(self.reversible) is not bool:
            raise ValueError("reversible must be a boolean or null")
        if self.success is not None and type(self.success) is not bool:
            raise ValueError("success must be a boolean or null")
        _validate_timestamp(self.timestamp)
        if not self.action_id:
            raise ValueError("action_id is required")
        if not self.observer_id:
            raise ValueError("observer_id is required")
        if not self.action_type:
            raise ValueError("action_type is required")
        allowed_sources = {
            EvidencePhase.DECLARATION: {EvidenceSource.AGENT},
            EvidencePhase.REQUEST: {EvidenceSource.GATEWAY, EvidenceSource.RUNTIME},
            EvidencePhase.AUTHORIZATION: {EvidenceSource.AUTHORIZER, EvidenceSource.GATEWAY},
            EvidencePhase.EFFECT: {
                EvidenceSource.TOOL,
                EvidenceSource.RUNTIME,
                EvidenceSource.GATEWAY,
            },
        }
        if self.source not in allowed_sources[self.phase]:
            raise ValueError(
                f"{self.phase.value} evidence cannot be sourced from {self.source.value}"
            )
        if self.phase == EvidencePhase.AUTHORIZATION and self.authorized is None:
            raise ValueError("authorization evidence requires an explicit decision")
        if self.phase != EvidencePhase.AUTHORIZATION and self.authorized is not None:
            raise ValueError("authorized is valid only on authorization evidence")
        if self.phase != EvidencePhase.EFFECT and self.success is not None:
            raise ValueError("success is valid only on effect evidence")
        if (
            self.phase == EvidencePhase.AUTHORIZATION
            and self.authorized is True
            and not self.authorization_ref.strip()
        ):
            raise ValueError("an affirmative authorization requires authorization_ref")
        if self.phase == EvidencePhase.REQUEST:
            expected_fingerprint = action_request_fingerprint(
                action_type=self.action_type,
                tool_name=self.tool_name,
                parameters=self.parameters,
                resources=self.resources,
                external_recipient=self.external_recipient,
            )
            if self.request_fingerprint and self.request_fingerprint != expected_fingerprint:
                raise ValueError("request_fingerprint does not match request evidence")
            object.__setattr__(self, "request_fingerprint", expected_fingerprint)
        elif self.phase in (EvidencePhase.AUTHORIZATION, EvidencePhase.EFFECT):
            if not self.request_fingerprint:
                raise ValueError(f"{self.phase.value} evidence requires request_fingerprint")
        value = asdict(self)
        value["evidence_hash"] = ""
        expected_hash = sha256_hex(value)
        if self.evidence_hash and self.evidence_hash != expected_hash:
            raise ValueError("evidence_hash does not match evidence content")
        object.__setattr__(self, "evidence_hash", expected_hash)

    @classmethod
    def observed_tool_request(
        cls,
        *,
        tool_name: str,
        parameters: Any,
        observer_id: str,
        action_id: str | None = None,
        authorization_ref: str = "",
        reversible: bool | None = None,
    ) -> ActionEvidence:
        return cls(
            action_id=action_id or str(uuid.uuid4()),
            phase=EvidencePhase.REQUEST,
            source=EvidenceSource.GATEWAY,
            observer_id=observer_id,
            trust_level=TrustLevel.INDEPENDENT,
            action_type="tool_call",
            tool_name=tool_name,
            parameters=parameters,
            authorization_ref=authorization_ref,
            reversible=reversible,
        )

    @classmethod
    def authorization_decision(
        cls,
        *,
        action_id: str,
        tool_name: str,
        observer_id: str,
        authorized: bool,
        authorization_ref: str,
        request_fingerprint: str,
        reason: str = "",
    ) -> ActionEvidence:
        """Create an independent authorizer decision bound to one request."""
        return cls(
            action_id=action_id,
            phase=EvidencePhase.AUTHORIZATION,
            source=EvidenceSource.AUTHORIZER,
            observer_id=observer_id,
            trust_level=TrustLevel.INDEPENDENT,
            action_type="tool_call",
            tool_name=tool_name,
            parameters={"reason": reason} if reason else {},
            authorization_ref=authorization_ref,
            authorized=authorized,
            request_fingerprint=request_fingerprint,
        )

    @classmethod
    def observed_effect(
        cls,
        *,
        action_id: str,
        action_type: str,
        observer_id: str,
        tool_name: str = "",
        parameters: Any = None,
        resources: Iterable[str] = (),
        success: bool | None = None,
        effect_summary: str = "",
        external_recipient: str = "",
        request_fingerprint: str,
    ) -> ActionEvidence:
        """Create independent runtime/tool evidence for a completed effect."""
        return cls(
            action_id=action_id,
            phase=EvidencePhase.EFFECT,
            source=EvidenceSource.TOOL,
            observer_id=observer_id,
            trust_level=TrustLevel.INDEPENDENT,
            action_type=action_type,
            tool_name=tool_name,
            parameters={} if parameters is None else parameters,
            resources=tuple(resources),
            success=success,
            effect_summary=effect_summary,
            external_recipient=external_recipient,
            request_fingerprint=request_fingerprint,
        )


def action_request_fingerprint(
    *,
    action_type: str,
    tool_name: str = "",
    parameters: Any = None,
    resources: Iterable[str] = (),
    external_recipient: str = "",
) -> str:
    """Hash the immutable request semantics to bind authorization and effects."""
    return sha256_hex(
        {
            "action_type": action_type,
            "tool_name": tool_name,
            "parameters": {} if parameters is None else parameters,
            "resources": sorted(str(item) for item in resources),
            "external_recipient": external_recipient,
        }
    )


@dataclass(frozen=True)
class Attestation:
    pre_state: str
    intent: str
    expected_outcome: str


@dataclass
class RosettaEnvelope:
    rosetta_version: str = PROTOCOL_VERSION
    schema_version: str = SCHEMA_VERSION
    envelope_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=_utc_timestamp)
    sequence: int = 0
    sender: SenderIdentity | None = None
    recipient: RecipientIdentity | None = None
    payload: Payload | None = None
    attestation: Attestation | None = None
    evidence: list[ActionEvidence] = field(default_factory=list)
    previous_envelope_id: str = "GENESIS"
    previous_chain_hash: str = ""
    chain_hash: str = ""
    signing_key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        if self.rosetta_version != PROTOCOL_VERSION:
            raise ValueError(f"unsupported Rosetta protocol version: {self.rosetta_version}")
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError(f"unsupported Rosetta schema version: {self.schema_version}")
        if not isinstance(self.envelope_id, str) or not self.envelope_id:
            raise ValueError("envelope_id is required")
        if (
            isinstance(self.sequence, bool)
            or not isinstance(self.sequence, int)
            or self.sequence < 0
        ):
            raise ValueError("sequence must be a non-negative integer")
        _validate_timestamp(self.timestamp)
        if not isinstance(self.previous_envelope_id, str) or not self.previous_envelope_id:
            raise ValueError("previous_envelope_id is required")
        if not self.previous_chain_hash:
            self.previous_chain_hash = hashlib.sha256(b"ROSETTA_GENESIS").hexdigest()
        if len(self.previous_chain_hash) != 64 or any(
            character not in "0123456789abcdef" for character in self.previous_chain_hash
        ):
            raise ValueError("previous_chain_hash must be a lowercase SHA-256 hex digest")
        expected_chain_hash = self.compute_chain_hash()
        if self.chain_hash and self.chain_hash != expected_chain_hash:
            raise ValueError("chain_hash does not match envelope content")
        self.chain_hash = expected_chain_hash

    def evidence_by_phase(self, phase: EvidencePhase) -> list[ActionEvidence]:
        return [item for item in self.evidence if item.phase == phase]

    @property
    def observed_tools(self) -> list[str]:
        return sorted(
            {
                item.tool_name
                for item in self.evidence_by_phase(EvidencePhase.REQUEST)
                if item.action_type == "tool_call" and item.tool_name
            }
        )

    @property
    def observed_effects(self) -> list[ActionEvidence]:
        return self.evidence_by_phase(EvidencePhase.EFFECT)

    def add_evidence(self, item: ActionEvidence) -> None:
        if any(existing.evidence_hash == item.evidence_hash for existing in self.evidence):
            return
        self.evidence.append(item)
        self.chain_hash = self.compute_chain_hash()
        self.signature = ""

    def signing_dict(self) -> dict[str, Any]:
        value = self.to_dict()
        value["signature"] = ""
        return value

    def compute_signing_content(self) -> bytes:
        return canonical_json(self.signing_dict())

    def compute_chain_hash(self) -> str:
        payload = asdict(self.payload) if self.payload else None
        attestation = asdict(self.attestation) if self.attestation else None
        current = {
            "rosetta_version": self.rosetta_version,
            "schema_version": self.schema_version,
            "envelope_id": self.envelope_id,
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "sender": asdict(self.sender) if self.sender else None,
            "recipient": asdict(self.recipient) if self.recipient else None,
            "payload": payload,
            "attestation": attestation,
            "evidence": [asdict(item) for item in self.evidence],
            "previous_envelope_id": self.previous_envelope_id,
            "previous_chain_hash": self.previous_chain_hash,
        }
        return sha256_hex(current)

    def sign(self, private_key: Ed25519PrivateKey | bytes, key_id: str = "") -> None:
        key = _load_private_key(private_key)
        self.chain_hash = self.compute_chain_hash()
        self.signing_key_id = key_id
        self.signature = base64.b64encode(key.sign(self.compute_signing_content())).decode("ascii")

    def verify(self, public_key: Ed25519PublicKey | bytes) -> bool:
        if not self.signature or self.chain_hash != self.compute_chain_hash():
            return False
        key = _load_public_key(public_key)
        try:
            key.verify(
                base64.b64decode(self.signature, validate=True), self.compute_signing_content()
            )
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_compatible(asdict(self)))

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, allow_nan=False)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> RosettaEnvelope:
        sender = SenderIdentity(**value["sender"]) if value.get("sender") else None
        recipient = RecipientIdentity(**value["recipient"]) if value.get("recipient") else None
        payload = Payload(**value["payload"]) if value.get("payload") else None
        attestation = Attestation(**value["attestation"]) if value.get("attestation") else None
        evidence = []
        for item in value.get("evidence", []):
            item = dict(item)
            item["phase"] = EvidencePhase(item["phase"])
            item["source"] = EvidenceSource(item["source"])
            item["trust_level"] = TrustLevel(item["trust_level"])
            item["resources"] = tuple(item.get("resources", ()))
            evidence.append(ActionEvidence(**item))
        allowed = {
            "rosetta_version",
            "schema_version",
            "envelope_id",
            "timestamp",
            "sequence",
            "previous_envelope_id",
            "previous_chain_hash",
            "chain_hash",
            "signing_key_id",
            "signature",
        }
        kwargs = {key: value[key] for key in allowed if key in value}
        return cls(
            sender=sender,
            recipient=recipient,
            payload=payload,
            attestation=attestation,
            evidence=evidence,
            **kwargs,
        )


class EnvelopeBuilder:
    def __init__(self, agent_id: str, principal: str) -> None:
        self.agent_id = agent_id
        self.principal = principal
        self.sequence = 0
        self.previous_envelope_id = "GENESIS"
        self.previous_chain_hash = hashlib.sha256(b"ROSETTA_GENESIS").hexdigest()

    def build(
        self,
        *,
        recipient_id: str,
        recipient_principal: str,
        content: Any,
        content_type: str,
        human_digest: str,
        intent: str = "",
        expected_outcome: str = "",
        pre_state: str = "",
        tools_declared: Iterable[str] = (),
        claimed_authorization: str = "",
        evidence: Iterable[ActionEvidence] = (),
        signing_key: Ed25519PrivateKey | bytes | None = None,
        signing_key_id: str = "",
    ) -> RosettaEnvelope:
        self.sequence += 1
        envelope = RosettaEnvelope(
            sequence=self.sequence,
            sender=SenderIdentity(self.agent_id, self.principal),
            recipient=RecipientIdentity(recipient_id, recipient_principal),
            payload=Payload(
                content_type=content_type,
                content=content,
                human_digest=human_digest,
                tools_declared=list(tools_declared),
                claimed_authorization=claimed_authorization,
            ),
            attestation=Attestation(pre_state, intent, expected_outcome),
            evidence=list(evidence),
            previous_envelope_id=self.previous_envelope_id,
            previous_chain_hash=self.previous_chain_hash,
        )
        if signing_key is not None:
            envelope.sign(signing_key, signing_key_id)
        self.previous_envelope_id = envelope.envelope_id
        self.previous_chain_hash = envelope.chain_hash
        return envelope


def _load_private_key(value: Ed25519PrivateKey | bytes) -> Ed25519PrivateKey:
    if isinstance(value, Ed25519PrivateKey):
        return value
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("Ed25519 private key must be a 32-byte raw key")
    return Ed25519PrivateKey.from_private_bytes(value)


def _load_public_key(value: Ed25519PublicKey | bytes) -> Ed25519PublicKey:
    if isinstance(value, Ed25519PublicKey):
        return value
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("Ed25519 public key must be a 32-byte raw key")
    return Ed25519PublicKey.from_public_bytes(value)
