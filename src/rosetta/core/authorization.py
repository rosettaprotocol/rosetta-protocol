"""Delegated capability, revocation, and exact-request authorization for Rosetta Core."""

from __future__ import annotations

import base64
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from rosetta.envelope import canonical_json, sha256_hex

from .model import (
    ActionRequest,
    AuthorizationGrant,
    IdentityRef,
    ImpactClass,
    _canonical_text,
    _json_value,
    _optional_text,
    _parse_timestamp,
    _tuple_text,
    utc_timestamp,
)

_IMPACT_ORDER = {
    ImpactClass.LOW: 0,
    ImpactClass.MEDIUM: 1,
    ImpactClass.HIGH: 2,
    ImpactClass.CRITICAL: 3,
}


def _signing_content(value: dict[str, Any]) -> bytes:
    copy = dict(value)
    copy["signature"] = ""
    return canonical_json(copy)


@dataclass(frozen=True)
class CapabilityScope:
    """Portable capability scope from which exact action grants may be derived."""

    profiles: tuple[str, ...]
    action_types: tuple[str, ...]
    resource_patterns: tuple[str, ...]
    data_classes: tuple[str, ...] = ()
    recipient_patterns: tuple[str, ...] = ()
    max_impact: ImpactClass = ImpactClass.MEDIUM
    constraints: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "profiles", _tuple_text(self.profiles, "profiles"))
        object.__setattr__(self, "action_types", _tuple_text(self.action_types, "action_types"))
        object.__setattr__(
            self,
            "resource_patterns",
            _tuple_text(self.resource_patterns, "resource_patterns"),
        )
        if not self.profiles or not self.action_types or not self.resource_patterns:
            raise ValueError("profiles, action_types, and resource_patterns are required")
        object.__setattr__(
            self,
            "data_classes",
            _tuple_text(self.data_classes, "data_classes"),
        )
        object.__setattr__(
            self,
            "recipient_patterns",
            _tuple_text(self.recipient_patterns, "recipient_patterns"),
        )
        if not isinstance(self.max_impact, ImpactClass):
            raise ValueError("max_impact must be an ImpactClass")
        object.__setattr__(self, "constraints", _json_value(self.constraints))

    def permits(self, request: ActionRequest, impact: ImpactClass) -> bool:
        return (
            request.profile in self.profiles
            and request.action_type in self.action_types
            and any(fnmatchcase(request.resource, pattern) for pattern in self.resource_patterns)
            and (not self.data_classes or set(request.data_classes).issubset(self.data_classes))
            and (
                not self.recipient_patterns
                or all(
                    any(fnmatchcase(recipient, pattern) for pattern in self.recipient_patterns)
                    for recipient in request.recipients
                )
            )
            and _IMPACT_ORDER[impact] <= _IMPACT_ORDER[self.max_impact]
        )

    def attenuates(self, parent: CapabilityScope) -> bool:
        """Return True only when this scope cannot expand the parent authority."""
        return (
            set(self.profiles).issubset(parent.profiles)
            and set(self.action_types).issubset(parent.action_types)
            and all(
                any(_pattern_subset(child, candidate) for candidate in parent.resource_patterns)
                for child in self.resource_patterns
            )
            and (not parent.data_classes or set(self.data_classes).issubset(parent.data_classes))
            and (
                not parent.recipient_patterns
                or all(
                    any(
                        _pattern_subset(child, candidate) for candidate in parent.recipient_patterns
                    )
                    for child in self.recipient_patterns
                )
            )
            and _IMPACT_ORDER[self.max_impact] <= _IMPACT_ORDER[parent.max_impact]
            and _constraints_attenuate(self.constraints, parent.constraints)
        )

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["max_impact"] = self.max_impact.value
        return cast(dict[str, Any], _json_value(value))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> CapabilityScope:
        raw = dict(value)
        for key in (
            "profiles",
            "action_types",
            "resource_patterns",
            "data_classes",
            "recipient_patterns",
        ):
            raw[key] = tuple(raw.get(key, ()))
        raw["max_impact"] = ImpactClass(raw["max_impact"])
        return cls(**raw)


def _pattern_subset(child: str, parent: str) -> bool:
    """Conservative glob attenuation check.

    Exact child values can be tested against parent globs.  A child glob is
    accepted only when it is identical to its parent; this avoids accidentally
    proving arbitrary glob-language containment.
    """
    if any(character in child for character in "*?["):
        return child == parent
    return fnmatchcase(child, parent)


def _constraints_attenuate(child: dict[str, Any], parent: dict[str, Any]) -> bool:
    """Conservative numeric/set constraint attenuation."""
    for key, parent_value in parent.items():
        if key not in child:
            return False
        child_value = child[key]
        if isinstance(parent_value, bool):
            if child_value != parent_value:
                return False
        elif isinstance(parent_value, (int, float)) and not isinstance(parent_value, bool):
            if not isinstance(child_value, (int, float)) or isinstance(child_value, bool):
                return False
            if float(child_value) > float(parent_value):
                return False
        elif isinstance(parent_value, list):
            if not isinstance(child_value, list) or not set(child_value).issubset(parent_value):
                return False
        elif child_value != parent_value:
            return False
    return True


@dataclass
class CapabilityGrant:
    issuer_id: str
    subject: IdentityRef
    scope: CapabilityScope
    not_before: str
    expires_at: str
    fencing_epoch: int = 0
    parent_grant_id: str = ""
    delegable: bool = False
    grant_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.issuer_id, "issuer_id")
        if not isinstance(self.subject, IdentityRef):
            raise ValueError("subject must be an IdentityRef")
        if not isinstance(self.scope, CapabilityScope):
            raise ValueError("scope must be a CapabilityScope")
        start = _parse_timestamp(self.not_before, "not_before")
        end = _parse_timestamp(self.expires_at, "expires_at")
        if end <= start:
            raise ValueError("expires_at must be later than not_before")
        if isinstance(self.fencing_epoch, bool) or not isinstance(self.fencing_epoch, int):
            raise ValueError("fencing_epoch must be an integer")
        if self.fencing_epoch < 0:
            raise ValueError("fencing_epoch must be non-negative")
        _optional_text(self.parent_grant_id, "parent_grant_id")
        if type(self.delegable) is not bool:
            raise ValueError("delegable must be a boolean")
        _canonical_text(self.grant_id, "grant_id")
        _optional_text(self.key_id, "key_id")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")

    def active(self, *, now: str | None = None, minimum_fencing_epoch: int = 0) -> bool:
        instant = _parse_timestamp(now or utc_timestamp(), "now")
        return (
            _parse_timestamp(self.not_before, "not_before")
            <= instant
            < _parse_timestamp(self.expires_at, "expires_at")
            and self.fencing_epoch >= minimum_fencing_epoch
        )

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = base64.b64encode(
            private_key.sign(_signing_content(self.to_dict()))
        ).decode("ascii")

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        try:
            public_key.verify(
                base64.b64decode(self.signature, validate=True),
                _signing_content(self.to_dict()),
            )
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["scope"] = self.scope.to_dict()
        return cast(dict[str, Any], _json_value(value))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> CapabilityGrant:
        raw = dict(value)
        raw["subject"] = IdentityRef(**raw["subject"])
        raw["scope"] = CapabilityScope.from_dict(raw["scope"])
        return cls(**raw)


@dataclass
class RevocationNotice:
    issuer_id: str
    target_grant_id: str
    fencing_epoch: int
    reason: str
    effective_at: str = field(default_factory=utc_timestamp)
    notice_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        _canonical_text(self.issuer_id, "issuer_id")
        _canonical_text(self.target_grant_id, "target_grant_id")
        if isinstance(self.fencing_epoch, bool) or not isinstance(self.fencing_epoch, int):
            raise ValueError("fencing_epoch must be an integer")
        if self.fencing_epoch < 1:
            raise ValueError("fencing_epoch must be positive")
        _canonical_text(self.reason, "reason", max_bytes=4096)
        _parse_timestamp(self.effective_at, "effective_at")
        _canonical_text(self.notice_id, "notice_id")
        _optional_text(self.key_id, "key_id")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")

    def sign(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        _canonical_text(key_id, "key_id")
        self.key_id = key_id
        self.signature = base64.b64encode(
            private_key.sign(_signing_content(self.to_dict()))
        ).decode("ascii")

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        try:
            public_key.verify(
                base64.b64decode(self.signature, validate=True),
                _signing_content(self.to_dict()),
            )
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], _json_value(asdict(self)))


class CapabilityRegistry:
    """Local verifier for capability chains, revocation, and fencing epochs.

    A registry can operate in permissive development mode or require signatures
    for every capability and revocation.  Signature verification is performed
    when records enter the registry so an unsigned or unknown record can never
    become authority accidentally.
    """

    def __init__(
        self,
        *,
        trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_signed_grants: bool = False,
        require_signed_revocations: bool = False,
    ) -> None:
        self._grants: dict[str, CapabilityGrant] = {}
        self._revocations: dict[str, RevocationNotice] = {}
        self._minimum_epoch_by_subject: dict[str, int] = {}
        self._trusted_public_keys = dict(trusted_public_keys or {})
        self.require_signed_grants = require_signed_grants
        self.require_signed_revocations = require_signed_revocations

    def _verify_record(self, record: CapabilityGrant | RevocationNotice, *, required: bool) -> None:
        if not record.key_id or not record.signature:
            if required:
                raise ValueError("signed record is required")
            return
        key = self._trusted_public_keys.get(record.key_id)
        if key is None:
            raise ValueError(f"unknown signing key: {record.key_id}")
        if not record.verify(key):
            raise ValueError("record signature is invalid")

    def add_grant(self, grant: CapabilityGrant) -> None:
        self._verify_record(grant, required=self.require_signed_grants)
        if grant.grant_id in self._grants:
            raise ValueError(f"duplicate capability grant: {grant.grant_id}")
        if grant.parent_grant_id:
            parent = self._grants.get(grant.parent_grant_id)
            if parent is None:
                raise ValueError("parent capability grant is unknown")
            if not parent.delegable:
                raise ValueError("parent capability grant is not delegable")
            if grant.issuer_id != parent.subject.identity_hash:
                raise ValueError("delegated capability issuer is not the parent subject")
            if not grant.scope.attenuates(parent.scope):
                raise ValueError("delegated capability expands parent authority")
            if grant.fencing_epoch < parent.fencing_epoch:
                raise ValueError("delegated capability has a stale fencing epoch")
            if _parse_timestamp(grant.not_before, "not_before") < _parse_timestamp(
                parent.not_before, "parent not_before"
            ):
                raise ValueError("delegated capability begins before parent")
            if _parse_timestamp(grant.expires_at, "expires_at") > _parse_timestamp(
                parent.expires_at, "parent expires_at"
            ):
                raise ValueError("delegated capability outlives parent")
        self._grants[grant.grant_id] = grant

    def revoke(self, notice: RevocationNotice) -> None:
        self._verify_record(notice, required=self.require_signed_revocations)
        grant = self._grants.get(notice.target_grant_id)
        if grant is None:
            raise ValueError("revocation target is unknown")
        prior = self._revocations.get(notice.target_grant_id)
        if prior is not None and notice.fencing_epoch <= prior.fencing_epoch:
            raise ValueError("revocation fencing epoch must increase")
        self._revocations[notice.target_grant_id] = notice
        identity_hash = grant.subject.identity_hash
        self._minimum_epoch_by_subject[identity_hash] = max(
            notice.fencing_epoch,
            self._minimum_epoch_by_subject.get(identity_hash, 0),
        )

    def minimum_epoch(self, subject: IdentityRef) -> int:
        return self._minimum_epoch_by_subject.get(subject.identity_hash, 0)

    def valid_grant(
        self,
        grant_id: str,
        request: ActionRequest,
        impact: ImpactClass,
        *,
        now: str | None = None,
    ) -> CapabilityGrant | None:
        grant = self._grants.get(grant_id)
        if grant is None or grant.subject != request.subject:
            return None
        if not self._valid_chain(grant, now=now, seen=set()):
            return None
        if not grant.active(now=now, minimum_fencing_epoch=self.minimum_epoch(request.subject)):
            return None
        if not grant.scope.permits(request, impact):
            return None
        return grant

    def _valid_chain(
        self,
        grant: CapabilityGrant,
        *,
        now: str | None,
        seen: set[str],
    ) -> bool:
        if grant.grant_id in seen or grant.grant_id in self._revocations:
            return False
        seen.add(grant.grant_id)
        if not grant.active(now=now):
            return False
        if not grant.parent_grant_id:
            return True
        parent = self._grants.get(grant.parent_grant_id)
        if parent is None or not grant.scope.attenuates(parent.scope):
            return False
        if grant.issuer_id != parent.subject.identity_hash:
            return False
        if grant.fencing_epoch < parent.fencing_epoch:
            return False
        if _parse_timestamp(grant.not_before, "not_before") < _parse_timestamp(
            parent.not_before, "parent not_before"
        ):
            return False
        if _parse_timestamp(grant.expires_at, "expires_at") > _parse_timestamp(
            parent.expires_at, "parent expires_at"
        ):
            return False
        return self._valid_chain(parent, now=now, seen=seen)

    def authorize_request(
        self,
        grant_id: str,
        request: ActionRequest,
        impact: ImpactClass,
        *,
        issuer_id: str,
        ttl_seconds: int = 60,
    ) -> AuthorizationGrant:
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValueError("ttl_seconds must be within 1..3600")
        capability = self.valid_grant(grant_id, request, impact)
        now = utc_timestamp()
        expires = (
            datetime.fromtimestamp(time.time() + ttl_seconds, timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
        if capability is None:
            return AuthorizationGrant(
                issuer_id=issuer_id,
                subject_identity_hash=request.subject.identity_hash,
                request_fingerprint=request.request_fingerprint,
                profile=request.profile,
                action_type=request.action_type,
                resource=request.resource,
                authorized=False,
                constraints={},
                not_before=now,
                expires_at=expires,
                fencing_epoch=self.minimum_epoch(request.subject),
                parent_grant_id=grant_id,
            )
        capability_end = _parse_timestamp(capability.expires_at, "capability expires_at")
        requested_end = _parse_timestamp(expires, "authorization expires_at")
        if requested_end > capability_end:
            expires = capability.expires_at
        return AuthorizationGrant(
            issuer_id=issuer_id,
            subject_identity_hash=request.subject.identity_hash,
            request_fingerprint=request.request_fingerprint,
            profile=request.profile,
            action_type=request.action_type,
            resource=request.resource,
            authorized=True,
            constraints=capability.scope.constraints,
            allowed_data_classes=capability.scope.data_classes,
            allowed_recipients=capability.scope.recipient_patterns,
            not_before=now,
            expires_at=expires,
            fencing_epoch=capability.fencing_epoch,
            parent_grant_id=grant_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "grants": {key: value.to_dict() for key, value in sorted(self._grants.items())},
            "revocations": {
                key: value.to_dict() for key, value in sorted(self._revocations.items())
            },
            "minimum_epoch_by_subject": dict(sorted(self._minimum_epoch_by_subject.items())),
            "registry_hash": sha256_hex(
                {
                    "grants": {key: value.to_dict() for key, value in sorted(self._grants.items())},
                    "revocations": {
                        key: value.to_dict() for key, value in sorted(self._revocations.items())
                    },
                    "minimum_epoch_by_subject": dict(
                        sorted(self._minimum_epoch_by_subject.items())
                    ),
                }
            ),
        }

    @classmethod
    def from_dict(
        cls,
        value: dict[str, Any],
        *,
        trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
        require_signed_grants: bool = False,
        require_signed_revocations: bool = False,
    ) -> CapabilityRegistry:
        expected_hash = value.get("registry_hash")
        raw = {
            "grants": value.get("grants", {}),
            "revocations": value.get("revocations", {}),
            "minimum_epoch_by_subject": value.get("minimum_epoch_by_subject", {}),
        }
        if expected_hash and sha256_hex(raw) != expected_hash:
            raise ValueError("registry_hash does not match registry content")
        if not isinstance(raw["grants"], dict) or not isinstance(raw["revocations"], dict):
            raise ValueError("registry grants and revocations must be objects")
        if not isinstance(raw["minimum_epoch_by_subject"], dict):
            raise ValueError("minimum_epoch_by_subject must be an object")
        registry = cls(
            trusted_public_keys=trusted_public_keys,
            require_signed_grants=require_signed_grants,
            require_signed_revocations=require_signed_revocations,
        )
        pending: dict[str, CapabilityGrant] = {}
        for grant_id, grant_value in raw["grants"].items():
            if not isinstance(grant_value, dict):
                raise ValueError("capability grant must be an object")
            grant = CapabilityGrant.from_dict(grant_value)
            if grant.grant_id != grant_id:
                raise ValueError("capability grant key does not match grant_id")
            pending[grant_id] = grant
        while pending:
            progressed = False
            for grant_id, grant in tuple(pending.items()):
                if grant.parent_grant_id and grant.parent_grant_id not in registry._grants:
                    continue
                registry.add_grant(grant)
                del pending[grant_id]
                progressed = True
            if not progressed:
                raise ValueError("capability registry contains an unknown or cyclic parent chain")
        for target_id, notice_value in raw["revocations"].items():
            if not isinstance(notice_value, dict):
                raise ValueError("revocation notice must be an object")
            notice = RevocationNotice(**notice_value)
            if notice.target_grant_id != target_id:
                raise ValueError("revocation key does not match target_grant_id")
            registry.revoke(notice)
        computed_epochs = registry._minimum_epoch_by_subject
        supplied_epochs = raw["minimum_epoch_by_subject"]
        if supplied_epochs != computed_epochs:
            raise ValueError("minimum fencing epochs do not match registry records")
        return registry
