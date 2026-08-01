"""Privacy-preserving audit metadata and typed entity commitments.

The deterministic safety path should avoid copying raw secrets into durable audit records.
This module provides bounded JSON sanitization and optional keyed commitments without
claiming to implement a complete privacy-budget or confidential-computing system.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class PrivacyError(ValueError):
    """Raised when metadata cannot be safely represented within configured bounds."""


class DisclosureMode(str, Enum):
    REDACT = "redact"
    COMMIT = "commit"


@dataclass(frozen=True)
class EntityReference:
    """A typed, non-plaintext reference suitable for cross-principal findings."""

    category: str
    commitment: str
    count: int = 1
    classification: str = "RESTRICTED"

    def __post_init__(self) -> None:
        if not self.category or not self.category.strip():
            raise PrivacyError("entity-reference category must be non-empty")
        if len(self.commitment) != 64 or any(
            ch not in "0123456789abcdef" for ch in self.commitment
        ):
            raise PrivacyError("entity-reference commitment must be a lowercase SHA-256 hex digest")
        if self.count < 1:
            raise PrivacyError("entity-reference count must be positive")
        if not self.classification or not self.classification.strip():
            raise PrivacyError("entity-reference classification must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "commitment": self.commitment,
            "count": self.count,
            "classification": self.classification,
        }


def keyed_commitment(
    value: str | bytes,
    *,
    key: bytes,
    context: str = "rosetta-entity-v1",
) -> str:
    """Return a domain-separated HMAC-SHA256 commitment.

    A keyed commitment is used instead of a plain hash so low-entropy identifiers such as
    email addresses or account numbers are not exposed to trivial offline enumeration.
    """

    if len(key) < 16:
        raise PrivacyError("commitment key must be at least 128 bits")
    if not context or not context.strip():
        raise PrivacyError("commitment context must be non-empty")
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    message = context.encode("utf-8") + b"\x00" + raw
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def make_entity_reference(
    category: str,
    value: str | bytes,
    *,
    key: bytes,
    count: int = 1,
    classification: str = "RESTRICTED",
) -> EntityReference:
    return EntityReference(
        category=category,
        commitment=keyed_commitment(value, key=key, context=f"rosetta:{category}:v1"),
        count=count,
        classification=classification,
    )


_DEFAULT_SENSITIVE_TOKENS = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "bearer",
        "credential",
        "date_of_birth",
        "dob",
        "password",
        "passport",
        "private_key",
        "secret",
        "secret_key",
        "social_security",
        "ssn",
        "tax_id",
        "token",
    }
)


@dataclass(frozen=True)
class MetadataPrivacyPolicy:
    """Bound and sanitize JSON audit metadata before durable storage."""

    mode: DisclosureMode = DisclosureMode.REDACT
    commitment_key: bytes | None = field(default=None, repr=False)
    sensitive_key_tokens: frozenset[str] = _DEFAULT_SENSITIVE_TOKENS
    max_depth: int = 8
    max_items: int = 256
    max_string_bytes: int = 4096

    def __post_init__(self) -> None:
        if self.mode is DisclosureMode.COMMIT and (
            self.commitment_key is None or len(self.commitment_key) < 16
        ):
            raise PrivacyError("commit mode requires a commitment key of at least 128 bits")
        if self.max_depth < 1 or self.max_items < 1 or self.max_string_bytes < 1:
            raise PrivacyError("privacy bounds must be positive")
        if not self.sensitive_key_tokens:
            raise PrivacyError("at least one sensitive key token is required")

    def sanitize(self, value: Any) -> Any:
        counter = [0]
        return self._sanitize(value, path=(), depth=0, counter=counter)

    def _sanitize(
        self,
        value: Any,
        *,
        path: tuple[str, ...],
        depth: int,
        counter: list[int],
    ) -> Any:
        if depth > self.max_depth:
            raise PrivacyError("audit metadata exceeds maximum depth")
        counter[0] += 1
        if counter[0] > self.max_items:
            raise PrivacyError("audit metadata exceeds maximum item count")

        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                raise PrivacyError("audit metadata contains a non-finite number")
            return value
        if isinstance(value, str):
            if len(value.encode("utf-8")) > self.max_string_bytes:
                raise PrivacyError("audit metadata string exceeds maximum size")
            if path and self._is_sensitive_key(path[-1]):
                return self._protected_value(value, path)
            return value
        if isinstance(value, bytes):
            if len(value) > self.max_string_bytes:
                raise PrivacyError("audit metadata bytes exceed maximum size")
            return self._protected_value(value, path)
        if isinstance(value, Enum):
            return self._sanitize(value.value, path=path, depth=depth, counter=counter)
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str) or not key:
                    raise PrivacyError("audit metadata keys must be non-empty strings")
                result[key] = self._sanitize(
                    item,
                    path=(*path, key),
                    depth=depth + 1,
                    counter=counter,
                )
            return result
        if isinstance(value, (list, tuple)):
            return [
                self._sanitize(
                    item,
                    path=(*path, str(index)),
                    depth=depth + 1,
                    counter=counter,
                )
                for index, item in enumerate(value)
            ]
        raise PrivacyError(f"audit metadata contains unsupported type: {type(value).__name__}")

    def _is_sensitive_key(self, key: str) -> bool:
        normalized = "_".join(key.casefold().replace("-", "_").split())
        return any(token in normalized for token in self.sensitive_key_tokens)

    def _protected_value(self, value: str | bytes, path: tuple[str, ...]) -> str:
        if self.mode is DisclosureMode.REDACT:
            return "[REDACTED]"
        if self.commitment_key is None:  # defensive; validated in __post_init__
            raise PrivacyError("commitment key unavailable")
        context = "rosetta:audit:" + ".".join(path)
        return "hmac-sha256:" + keyed_commitment(
            value,
            key=self.commitment_key,
            context=context,
        )


def canonical_sanitized_json(value: Any, policy: MetadataPrivacyPolicy) -> bytes:
    """Sanitize and serialize metadata with strict, deterministic JSON semantics."""

    return json.dumps(
        policy.sanitize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
