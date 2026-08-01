"""Independent authorization providers for Rosetta Core."""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .authorization import CapabilityRegistry
from .model import AuthorizationGrant, SafetyTransaction, utc_timestamp


def _expires_after(seconds: int) -> str:
    return (
        datetime.fromtimestamp(time.time() + seconds, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class StaticAuthorizationRule:
    action_type_patterns: tuple[str, ...] = ("*",)
    resource_patterns: tuple[str, ...] = ("*",)
    principal_patterns: tuple[str, ...] = ("*",)
    agent_patterns: tuple[str, ...] = ("*",)
    authorized: bool = False
    constraints: dict[str, Any] = field(default_factory=dict)
    allowed_data_classes: tuple[str, ...] = ()
    allowed_recipients: tuple[str, ...] = ()
    ttl_seconds: int = 60
    rule_id: str = "default-deny"

    def __post_init__(self) -> None:
        for name, patterns in (
            ("action_type_patterns", self.action_type_patterns),
            ("resource_patterns", self.resource_patterns),
            ("principal_patterns", self.principal_patterns),
            ("agent_patterns", self.agent_patterns),
        ):
            if not patterns or not all(isinstance(item, str) and item for item in patterns):
                raise ValueError(f"{name} must contain non-empty glob patterns")
        if type(self.authorized) is not bool:
            raise ValueError("authorized must be a boolean")
        if not isinstance(self.constraints, dict):
            raise ValueError("constraints must be an object")
        if not 1 <= self.ttl_seconds <= 3600:
            raise ValueError("ttl_seconds must be within 1..3600")
        if not self.rule_id:
            raise ValueError("rule_id is required")

    def matches(self, transaction: SafetyTransaction) -> bool:
        request = transaction.request
        if request is None:
            return False
        return (
            any(fnmatch.fnmatchcase(request.action_type, p) for p in self.action_type_patterns)
            and any(fnmatch.fnmatchcase(request.resource, p) for p in self.resource_patterns)
            and any(
                fnmatch.fnmatchcase(request.subject.principal_id, p)
                for p in self.principal_patterns
            )
            and any(fnmatch.fnmatchcase(request.subject.agent_id, p) for p in self.agent_patterns)
        )


class StaticRuleAuthorizer:
    """Ordered deny-by-default authorizer for development and edge deployments."""

    def __init__(
        self,
        rules: tuple[StaticAuthorizationRule, ...],
        *,
        issuer_id: str = "rosetta-static-authorizer",
        private_key: Ed25519PrivateKey | None = None,
        key_id: str = "",
    ) -> None:
        if not issuer_id:
            raise ValueError("issuer_id is required")
        if (private_key is None) != (not key_id):
            raise ValueError("private_key and key_id must be configured together")
        self.rules = rules
        self.issuer_id = issuer_id
        self.private_key = private_key
        self.key_id = key_id

    def authorize(self, transaction: SafetyTransaction) -> AuthorizationGrant:
        request = transaction.request
        if request is None:
            raise ValueError("transaction request is required")
        rule = next((candidate for candidate in self.rules if candidate.matches(transaction)), None)
        if rule is None:
            rule = StaticAuthorizationRule(rule_id="implicit-default-deny")
        now = utc_timestamp()
        grant = AuthorizationGrant(
            issuer_id=self.issuer_id,
            subject_identity_hash=request.subject.identity_hash,
            request_fingerprint=request.request_fingerprint,
            profile=request.profile,
            action_type=request.action_type,
            resource=request.resource,
            authorized=rule.authorized,
            constraints={**rule.constraints, "authorization_rule_id": rule.rule_id},
            allowed_data_classes=rule.allowed_data_classes,
            allowed_recipients=rule.allowed_recipients,
            not_before=now,
            expires_at=_expires_after(rule.ttl_seconds),
        )
        if self.private_key is not None:
            grant.sign(self.private_key, self.key_id)
        return grant


class DenyAllAuthorizer(StaticRuleAuthorizer):
    def __init__(self, *, issuer_id: str = "rosetta-default-deny") -> None:
        super().__init__((), issuer_id=issuer_id)


class CapabilityAuthorizer:
    """Convert an attenuating capability grant into exact request authorization."""

    def __init__(
        self,
        registry: CapabilityRegistry,
        capability_grant_id: str,
        *,
        issuer_id: str = "rosetta-capability-authorizer",
        ttl_seconds: int = 60,
        private_key: Ed25519PrivateKey | None = None,
        key_id: str = "",
    ) -> None:
        if not capability_grant_id:
            raise ValueError("capability_grant_id is required")
        if (private_key is None) != (not key_id):
            raise ValueError("private_key and key_id must be configured together")
        self.registry = registry
        self.capability_grant_id = capability_grant_id
        self.issuer_id = issuer_id
        self.ttl_seconds = ttl_seconds
        self.private_key = private_key
        self.key_id = key_id

    def authorize(self, transaction: SafetyTransaction) -> AuthorizationGrant:
        request = transaction.request
        if request is None:
            raise ValueError("transaction request is required")
        grant = self.registry.authorize_request(
            self.capability_grant_id,
            request,
            transaction.manifest.impact,
            issuer_id=self.issuer_id,
            ttl_seconds=self.ttl_seconds,
        )
        if self.private_key is not None:
            grant.sign(self.private_key, self.key_id)
        return grant
