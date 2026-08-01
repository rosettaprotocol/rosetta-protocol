"""Rosetta Core universal safety-transaction data model.

Rosetta Core is deliberately independent from Rosetta Guard/Reflex.  It defines
portable lifecycle records that bind an agent's structured intent, the action
observed at an enforcement point, an independently issued authorization, a
policy decision, and the effect observed after execution.

The data model is transport neutral and JSON-native.  MCP, A2A, HTTP, gRPC,
message queues, databases, and physical control systems map their native
operations into these records through adapters.
"""

from __future__ import annotations

import base64
import time
import unicodedata
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, cast
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from rosetta.envelope import canonical_json, sha256_hex

CORE_VERSION = "1.0"
CORE_SCHEMA_URI = "https://rosettaprotocol.org/schemas/core/safety-transaction-1.0.json"


def utc_timestamp() -> str:
    """Return a millisecond precision RFC3339 UTC timestamp."""
    now = datetime.now(timezone.utc)
    return now.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_timestamp(value: str, field_name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} is required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _canonical_text(value: Any, field_name: str, *, max_bytes: int = 1024) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if not value or value != value.strip():
        raise ValueError(f"{field_name} must be non-empty canonical text")
    if unicodedata.normalize("NFKC", value) != value:
        raise ValueError(f"{field_name} must be Unicode NFKC-normalized")
    if len(value.encode("utf-8")) > max_bytes:
        raise ValueError(f"{field_name} exceeds the {max_bytes}-byte limit")
    if any(unicodedata.category(character).startswith("C") for character in value):
        raise ValueError(f"{field_name} contains a control or formatting character")
    return value


def _optional_text(value: Any, field_name: str, *, max_bytes: int = 4096) -> str:
    if value == "":
        return ""
    return _canonical_text(value, field_name, max_bytes=max_bytes)


def _uri(value: str, field_name: str) -> str:
    _canonical_text(value, field_name, max_bytes=2048)
    parsed = urlparse(value)
    if not parsed.scheme:
        raise ValueError(f"{field_name} must be an absolute URI")
    if parsed.scheme in {"http", "https"} and not parsed.netloc:
        raise ValueError(f"{field_name} must include a host")
    return value


def _tuple_text(values: Any, field_name: str, *, max_items: int = 128) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError(f"{field_name} must be an array of strings")
    if len(values) > max_items:
        raise ValueError(f"{field_name} exceeds {max_items} entries")
    normalized = tuple(_canonical_text(item, field_name) for item in values)
    if len(set(normalized)) != len(normalized):
        raise ValueError(f"{field_name} must not contain duplicates")
    return normalized


def _json_value(value: Any) -> Any:
    """Validate and normalize through the canonical JSON encoder."""
    return __import__("json").loads(canonical_json(value))


def _signature_content(value: dict[str, Any]) -> bytes:
    copy = dict(value)
    copy["signature"] = ""
    return canonical_json(copy)


def _sign(value: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    return base64.b64encode(private_key.sign(_signature_content(value))).decode("ascii")


def _verify(value: dict[str, Any], signature: str, public_key: Ed25519PublicKey) -> bool:
    if not signature:
        return False
    try:
        public_key.verify(base64.b64decode(signature, validate=True), _signature_content(value))
    except (InvalidSignature, ValueError):
        return False
    return True


class Reversibility(str, Enum):
    REVERSIBLE = "reversible"
    PARTIALLY_REVERSIBLE = "partially_reversible"
    IRREVERSIBLE = "irreversible"
    UNKNOWN = "unknown"


class ImpactClass(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PolicyDisposition(str, Enum):
    ALLOW = "allow"
    ALLOW_WITH_CONSTRAINTS = "allow_with_constraints"
    CHALLENGE = "challenge"
    DENY = "deny"
    THROTTLE = "throttle"
    QUARANTINE = "quarantine"


class EffectStatus(str, Enum):
    NOT_EXECUTED = "not_executed"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    UNKNOWN = "unknown"


class TransactionState(str, Enum):
    INTENT_RECORDED = "intent_recorded"
    REQUEST_OBSERVED = "request_observed"
    AUTHORIZED = "authorized"
    DENIED = "denied"
    CHALLENGED = "challenged"
    EXECUTED = "executed"
    FAILED = "failed"


@dataclass(frozen=True)
class IdentityRef:
    """Portable identity for a principal-controlled agent execution."""

    principal_id: str
    agent_id: str
    execution_id: str
    runtime_id: str
    workload_identity: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.principal_id, "principal_id")
        _canonical_text(self.agent_id, "agent_id")
        _canonical_text(self.execution_id, "execution_id")
        _canonical_text(self.runtime_id, "runtime_id")
        _optional_text(self.workload_identity, "workload_identity", max_bytes=2048)

    @property
    def identity_hash(self) -> str:
        return sha256_hex(asdict(self))

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))


@dataclass(frozen=True)
class TaskContext:
    task_id: str
    trace_id: str
    purpose: str
    parent_task_id: str = ""
    delegation_path: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _canonical_text(self.task_id, "task_id")
        _canonical_text(self.trace_id, "trace_id")
        _canonical_text(self.purpose, "task purpose", max_bytes=4096)
        _optional_text(self.parent_task_id, "parent_task_id")
        object.__setattr__(
            self,
            "delegation_path",
            _tuple_text(self.delegation_path, "delegation_path", max_items=64),
        )
        if self.parent_task_id and self.parent_task_id == self.task_id:
            raise ValueError("parent_task_id cannot equal task_id")

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))


@dataclass(frozen=True)
class ActionManifest:
    """Structured, agent-authored declaration of intended action semantics."""

    profile: str
    action_type: str
    purpose: str
    human_summary: str
    reversibility: Reversibility
    impact: ImpactClass
    data_classes: tuple[str, ...] = ()
    expected_recipients: tuple[str, ...] = ()
    expected_resources: tuple[str, ...] = ()
    expected_effect: dict[str, Any] = field(default_factory=dict)
    manifest_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=utc_timestamp)
    manifest_hash: str = ""

    def __post_init__(self) -> None:
        _uri(self.profile, "profile")
        _uri(self.action_type, "action_type")
        _canonical_text(self.purpose, "purpose", max_bytes=4096)
        _canonical_text(self.human_summary, "human_summary", max_bytes=4096)
        if not isinstance(self.reversibility, Reversibility):
            raise ValueError("reversibility must be a Reversibility")
        if not isinstance(self.impact, ImpactClass):
            raise ValueError("impact must be an ImpactClass")
        object.__setattr__(self, "data_classes", _tuple_text(self.data_classes, "data_classes"))
        object.__setattr__(
            self,
            "expected_recipients",
            _tuple_text(self.expected_recipients, "expected_recipients"),
        )
        object.__setattr__(
            self,
            "expected_resources",
            _tuple_text(self.expected_resources, "expected_resources"),
        )
        object.__setattr__(self, "expected_effect", _json_value(self.expected_effect))
        _canonical_text(self.manifest_id, "manifest_id")
        _parse_timestamp(self.created_at, "created_at")
        value = asdict(self)
        value["manifest_hash"] = ""
        expected_hash = sha256_hex(value)
        if self.manifest_hash and self.manifest_hash != expected_hash:
            raise ValueError("manifest_hash does not match manifest content")
        object.__setattr__(self, "manifest_hash", expected_hash)

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ActionManifest:
        raw = dict(value)
        raw["reversibility"] = Reversibility(raw["reversibility"])
        raw["impact"] = ImpactClass(raw["impact"])
        for key in ("data_classes", "expected_recipients", "expected_resources"):
            raw[key] = tuple(raw.get(key, ()))
        return cls(**raw)


@dataclass(frozen=True)
class ActionRequest:
    """Action independently observed at a policy enforcement point."""

    manifest_id: str
    subject: IdentityRef
    task: TaskContext
    profile: str
    action_type: str
    resource: str
    parameters: Any
    enforcement_point_id: str
    recipients: tuple[str, ...] = ()
    data_classes: tuple[str, ...] = ()
    requested_effect: dict[str, Any] = field(default_factory=dict)
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_timestamp)
    request_fingerprint: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.manifest_id, "manifest_id")
        if not isinstance(self.subject, IdentityRef):
            raise ValueError("subject must be an IdentityRef")
        if not isinstance(self.task, TaskContext):
            raise ValueError("task must be a TaskContext")
        _uri(self.profile, "profile")
        _uri(self.action_type, "action_type")
        _canonical_text(self.resource, "resource", max_bytes=4096)
        object.__setattr__(self, "parameters", _json_value(self.parameters))
        _canonical_text(self.enforcement_point_id, "enforcement_point_id")
        object.__setattr__(self, "recipients", _tuple_text(self.recipients, "recipients"))
        object.__setattr__(self, "data_classes", _tuple_text(self.data_classes, "data_classes"))
        object.__setattr__(self, "requested_effect", _json_value(self.requested_effect))
        _canonical_text(self.request_id, "request_id")
        _parse_timestamp(self.timestamp, "request timestamp")
        expected = self.compute_fingerprint()
        if self.request_fingerprint and self.request_fingerprint != expected:
            raise ValueError("request_fingerprint does not match request semantics")
        object.__setattr__(self, "request_fingerprint", expected)

    def compute_fingerprint(self) -> str:
        return sha256_hex(
            {
                "manifest_id": self.manifest_id,
                "subject": self.subject.to_dict(),
                "task": self.task.to_dict(),
                "profile": self.profile,
                "action_type": self.action_type,
                "resource": self.resource,
                "parameters": self.parameters,
                "enforcement_point_id": self.enforcement_point_id,
                "recipients": sorted(self.recipients),
                "data_classes": sorted(self.data_classes),
                "requested_effect": self.requested_effect,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ActionRequest:
        raw = dict(value)
        raw["subject"] = IdentityRef(**raw["subject"])
        task = dict(raw["task"])
        task["delegation_path"] = tuple(task.get("delegation_path", ()))
        raw["task"] = TaskContext(**task)
        raw["recipients"] = tuple(raw.get("recipients", ()))
        raw["data_classes"] = tuple(raw.get("data_classes", ()))
        return cls(**raw)


@dataclass
class AuthorizationGrant:
    """Independent authorization bound to one immutable request fingerprint."""

    issuer_id: str
    subject_identity_hash: str
    request_fingerprint: str
    profile: str
    action_type: str
    resource: str
    authorized: bool
    constraints: dict[str, Any] = field(default_factory=dict)
    allowed_data_classes: tuple[str, ...] = ()
    allowed_recipients: tuple[str, ...] = ()
    not_before: str = field(default_factory=utc_timestamp)
    expires_at: str = ""
    fencing_epoch: int = 0
    parent_grant_id: str = ""
    grant_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.issuer_id, "issuer_id")
        _canonical_text(self.subject_identity_hash, "subject_identity_hash")
        if len(self.subject_identity_hash) != 64:
            raise ValueError("subject_identity_hash must be a SHA-256 hex digest")
        _canonical_text(self.request_fingerprint, "request_fingerprint")
        if len(self.request_fingerprint) != 64:
            raise ValueError("request_fingerprint must be a SHA-256 hex digest")
        _uri(self.profile, "profile")
        _uri(self.action_type, "action_type")
        _canonical_text(self.resource, "resource", max_bytes=4096)
        if type(self.authorized) is not bool:
            raise ValueError("authorized must be a boolean")
        self.constraints = _json_value(self.constraints)
        self.allowed_data_classes = _tuple_text(self.allowed_data_classes, "allowed_data_classes")
        self.allowed_recipients = _tuple_text(self.allowed_recipients, "allowed_recipients")
        start = _parse_timestamp(self.not_before, "not_before")
        if not self.expires_at:
            self.expires_at = (
                datetime.fromtimestamp(time.time() + 300, timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        end = _parse_timestamp(self.expires_at, "expires_at")
        if end <= start:
            raise ValueError("expires_at must be later than not_before")
        if isinstance(self.fencing_epoch, bool) or self.fencing_epoch < 0:
            raise ValueError("fencing_epoch must be a non-negative integer")
        _optional_text(self.parent_grant_id, "parent_grant_id")
        _canonical_text(self.grant_id, "grant_id")
        _optional_text(self.key_id, "key_id")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")

    def active(self, *, now: str | None = None, minimum_fencing_epoch: int = 0) -> bool:
        instant = _parse_timestamp(now or utc_timestamp(), "now")
        return (
            self.authorized
            and _parse_timestamp(self.not_before, "not_before")
            <= instant
            < _parse_timestamp(self.expires_at, "expires_at")
            and self.fencing_epoch >= minimum_fencing_epoch
        )

    def binds(self, request: ActionRequest) -> bool:
        return (
            self.subject_identity_hash == request.subject.identity_hash
            and self.request_fingerprint == request.request_fingerprint
            and self.profile == request.profile
            and self.action_type == request.action_type
            and self.resource == request.resource
            and (
                not self.allowed_data_classes
                or set(request.data_classes).issubset(self.allowed_data_classes)
            )
            and (
                not self.allowed_recipients
                or set(request.recipients).issubset(self.allowed_recipients)
            )
        )

    def signing_dict(self) -> dict[str, Any]:
        value = self.to_dict()
        value["signature"] = ""
        return value

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = _sign(self.to_dict(), private_key)

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        return _verify(self.to_dict(), self.signature, public_key)

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> AuthorizationGrant:
        raw = dict(value)
        raw["allowed_data_classes"] = tuple(raw.get("allowed_data_classes", ()))
        raw["allowed_recipients"] = tuple(raw.get("allowed_recipients", ()))
        return cls(**raw)


@dataclass
class PolicyDecisionRecord:
    request_fingerprint: str
    disposition: PolicyDisposition
    policy_engine_id: str
    policy_version: str
    reason_codes: tuple[str, ...]
    constraints: dict[str, Any] = field(default_factory=dict)
    obligations: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    decision_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_timestamp)
    expires_at: str = ""
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.request_fingerprint, "request_fingerprint")
        if len(self.request_fingerprint) != 64:
            raise ValueError("request_fingerprint must be a SHA-256 hex digest")
        if not isinstance(self.disposition, PolicyDisposition):
            raise ValueError("disposition must be a PolicyDisposition")
        _canonical_text(self.policy_engine_id, "policy_engine_id")
        _canonical_text(self.policy_version, "policy_version")
        self.reason_codes = _tuple_text(self.reason_codes, "reason_codes")
        if not self.reason_codes:
            raise ValueError("at least one reason_code is required")
        self.constraints = _json_value(self.constraints)
        self.obligations = _tuple_text(self.obligations, "obligations")
        self.evidence_refs = _tuple_text(self.evidence_refs, "evidence_refs")
        _canonical_text(self.decision_id, "decision_id")
        _parse_timestamp(self.timestamp, "decision timestamp")
        if self.expires_at and _parse_timestamp(
            self.expires_at, "decision expires_at"
        ) <= _parse_timestamp(self.timestamp, "decision timestamp"):
            raise ValueError("decision expires_at must be after timestamp")
        _optional_text(self.key_id, "key_id")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")

    @property
    def permits_execution(self) -> bool:
        return self.disposition in {
            PolicyDisposition.ALLOW,
            PolicyDisposition.ALLOW_WITH_CONSTRAINTS,
        }

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = _sign(self.to_dict(), private_key)

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        return _verify(self.to_dict(), self.signature, public_key)

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> PolicyDecisionRecord:
        raw = dict(value)
        raw["disposition"] = PolicyDisposition(raw["disposition"])
        for key in ("reason_codes", "obligations", "evidence_refs"):
            raw[key] = tuple(raw.get(key, ()))
        return cls(**raw)


@dataclass
class EffectReceipt:
    request_fingerprint: str
    decision_id: str
    status: EffectStatus
    observer_id: str
    action_type: str
    resource: str
    actual_effect: dict[str, Any]
    recipients: tuple[str, ...] = ()
    data_classes: tuple[str, ...] = ()
    within_authority: bool = False
    receipt_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_timestamp)
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.request_fingerprint, "request_fingerprint")
        if len(self.request_fingerprint) != 64:
            raise ValueError("request_fingerprint must be a SHA-256 hex digest")
        _canonical_text(self.decision_id, "decision_id")
        if not isinstance(self.status, EffectStatus):
            raise ValueError("status must be an EffectStatus")
        _canonical_text(self.observer_id, "observer_id")
        _uri(self.action_type, "action_type")
        _canonical_text(self.resource, "resource", max_bytes=4096)
        self.actual_effect = _json_value(self.actual_effect)
        self.recipients = _tuple_text(self.recipients, "recipients")
        self.data_classes = _tuple_text(self.data_classes, "data_classes")
        if type(self.within_authority) is not bool:
            raise ValueError("within_authority must be a boolean")
        _canonical_text(self.receipt_id, "receipt_id")
        _parse_timestamp(self.timestamp, "effect timestamp")
        _optional_text(self.key_id, "key_id")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = _sign(self.to_dict(), private_key)

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        return _verify(self.to_dict(), self.signature, public_key)

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> EffectReceipt:
        raw = dict(value)
        raw["status"] = EffectStatus(raw["status"])
        raw["recipients"] = tuple(raw.get("recipients", ()))
        raw["data_classes"] = tuple(raw.get("data_classes", ()))
        return cls(**raw)


@dataclass
class SafetyTransaction:
    """Complete Rosetta Core action lifecycle.

    The transaction permits progressive construction, but each attachment method
    enforces lifecycle ordering and immutable cross-record bindings.
    """

    subject: IdentityRef
    task: TaskContext
    manifest: ActionManifest
    transaction_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    core_version: str = CORE_VERSION
    schema_uri: str = CORE_SCHEMA_URI
    request: ActionRequest | None = None
    authorization: AuthorizationGrant | None = None
    decision: PolicyDecisionRecord | None = None
    effect: EffectReceipt | None = None
    created_at: str = field(default_factory=utc_timestamp)
    updated_at: str = field(default_factory=utc_timestamp)

    def __post_init__(self) -> None:
        if self.core_version != CORE_VERSION:
            raise ValueError(f"unsupported Rosetta Core version: {self.core_version}")
        if self.schema_uri != CORE_SCHEMA_URI:
            raise ValueError(f"unsupported Rosetta Core schema URI: {self.schema_uri}")
        if not isinstance(self.subject, IdentityRef):
            raise ValueError("subject must be an IdentityRef")
        if not isinstance(self.task, TaskContext):
            raise ValueError("task must be a TaskContext")
        if not isinstance(self.manifest, ActionManifest):
            raise ValueError("manifest must be an ActionManifest")
        _canonical_text(self.transaction_id, "transaction_id")
        _parse_timestamp(self.created_at, "created_at")
        _parse_timestamp(self.updated_at, "updated_at")
        if self.request is not None:
            self._validate_request(self.request)
        if self.authorization is not None:
            if self.request is None:
                raise ValueError("authorization cannot exist without request")
            self._validate_authorization(self.authorization)
        if self.decision is not None:
            if self.request is None:
                raise ValueError("decision cannot exist without request")
            self._validate_decision(self.decision)
        if self.effect is not None:
            if self.request is None or self.decision is None:
                raise ValueError("effect cannot exist without request and decision")
            self._validate_effect(self.effect)

    @property
    def state(self) -> TransactionState:
        if self.effect is not None:
            if self.effect.status == EffectStatus.SUCCEEDED:
                return TransactionState.EXECUTED
            return TransactionState.FAILED
        if self.decision is not None:
            if self.decision.disposition == PolicyDisposition.DENY:
                return TransactionState.DENIED
            if self.decision.disposition == PolicyDisposition.CHALLENGE:
                return TransactionState.CHALLENGED
            if self.authorization is not None and self.authorization.authorized:
                return TransactionState.AUTHORIZED
        if self.request is not None:
            return TransactionState.REQUEST_OBSERVED
        return TransactionState.INTENT_RECORDED

    def attach_request(self, request: ActionRequest) -> None:
        if self.request is not None:
            raise ValueError("request is immutable once attached")
        self._validate_request(request)
        self.request = request
        self._touch()

    def attach_authorization(self, authorization: AuthorizationGrant) -> None:
        if self.request is None:
            raise ValueError("request must be attached before authorization")
        if self.authorization is not None:
            raise ValueError("authorization is immutable once attached")
        self._validate_authorization(authorization)
        self.authorization = authorization
        self._touch()

    def attach_decision(self, decision: PolicyDecisionRecord) -> None:
        if self.request is None:
            raise ValueError("request must be attached before decision")
        if self.decision is not None:
            raise ValueError("decision is immutable once attached")
        self._validate_decision(decision)
        self.decision = decision
        self._touch()

    def attach_effect(self, effect: EffectReceipt) -> None:
        if self.request is None or self.decision is None:
            raise ValueError("request and decision must be attached before effect")
        if self.effect is not None:
            raise ValueError("effect is immutable once attached")
        self._validate_effect(effect)
        self.effect = effect
        self._touch()

    def _validate_request(self, request: ActionRequest) -> None:
        if request.manifest_id != self.manifest.manifest_id:
            raise ValueError("request manifest_id does not match transaction manifest")
        if request.subject != self.subject:
            raise ValueError("request subject does not match transaction subject")
        if request.task != self.task:
            raise ValueError("request task does not match transaction task")
        if request.profile != self.manifest.profile:
            raise ValueError("request profile does not match manifest profile")
        if request.action_type != self.manifest.action_type:
            raise ValueError("request action_type does not match manifest action_type")

    def _validate_authorization(self, authorization: AuthorizationGrant) -> None:
        if self.request is None or not authorization.binds(self.request):
            raise ValueError("authorization is not bound to the transaction request")

    def _validate_decision(self, decision: PolicyDecisionRecord) -> None:
        if self.request is None or decision.request_fingerprint != self.request.request_fingerprint:
            raise ValueError("policy decision is not bound to the transaction request")
        if decision.permits_execution and (
            self.authorization is None
            or not self.authorization.active()
            or not self.authorization.binds(self.request)
        ):
            raise ValueError("an allow decision requires an active bound authorization")

    def _validate_effect(self, effect: EffectReceipt) -> None:
        if self.request is None or self.decision is None:
            raise ValueError("effect requires request and decision")
        if effect.request_fingerprint != self.request.request_fingerprint:
            raise ValueError("effect is not bound to the transaction request")
        if effect.decision_id != self.decision.decision_id:
            raise ValueError("effect is not bound to the policy decision")
        if (
            effect.action_type != self.request.action_type
            or effect.resource != self.request.resource
        ):
            raise ValueError("effect action or resource differs from request")
        # The transaction is an evidence record, not a claim that enforcement
        # succeeded.  Observe/shadow deployments and compromised enforcement
        # points must be able to record an executed effect outside authority.
        # Enforced conformance and the runtime reject such effects where the
        # deployment promises prevention.

    def _touch(self) -> None:
        self.updated_at = utc_timestamp()

    @property
    def transaction_hash(self) -> str:
        return sha256_hex(self.to_dict(include_hash=False))

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        value: dict[str, Any] = {
            "core_version": self.core_version,
            "schema_uri": self.schema_uri,
            "transaction_id": self.transaction_id,
            "state": self.state.value,
            "subject": self.subject.to_dict(),
            "task": self.task.to_dict(),
            "manifest": self.manifest.to_dict(),
            "request": self.request.to_dict() if self.request else None,
            "authorization": self.authorization.to_dict() if self.authorization else None,
            "decision": self.decision.to_dict() if self.decision else None,
            "effect": self.effect.to_dict() if self.effect else None,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_hash:
            value["transaction_hash"] = sha256_hex(value)
        return cast(dict[str, Any], _json_value(value))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> SafetyTransaction:
        expected_hash = value.get("transaction_hash")
        raw = {key: item for key, item in value.items() if key not in {"state", "transaction_hash"}}
        raw["subject"] = IdentityRef(**raw["subject"])
        task = dict(raw["task"])
        task["delegation_path"] = tuple(task.get("delegation_path", ()))
        raw["task"] = TaskContext(**task)
        raw["manifest"] = ActionManifest.from_dict(raw["manifest"])
        if raw.get("request") is not None:
            raw["request"] = ActionRequest.from_dict(raw["request"])
        if raw.get("authorization") is not None:
            raw["authorization"] = AuthorizationGrant.from_dict(raw["authorization"])
        if raw.get("decision") is not None:
            raw["decision"] = PolicyDecisionRecord.from_dict(raw["decision"])
        if raw.get("effect") is not None:
            raw["effect"] = EffectReceipt.from_dict(raw["effect"])
        transaction = cls(**raw)
        if expected_hash and transaction.transaction_hash != expected_hash:
            raise ValueError("transaction_hash does not match transaction content")
        return transaction
