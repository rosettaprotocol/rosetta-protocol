"""Protocol-neutral Rosetta Core discovery document.

The document is suitable for publication at ``/.well-known/rosetta-core.json``.
It complements protocol-native discovery: A2A continues to use Agent Cards and
MCP continues to use capabilities and namespaced metadata.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any, cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from rosetta.envelope import canonical_json
from rosetta.version import __version__

from .a2a import A2A_CORE_EXTENSION_URI
from .mcp import MCP_CORE_EXTENSION_URI
from .model import CORE_SCHEMA_URI, CORE_VERSION, _json_value
from .profiles import default_registry

DISCOVERY_WELL_KNOWN_PATH = "/.well-known/rosetta-core.json"
DISCOVERY_SCHEMA_URI = "https://rosettaprotocol.org/schemas/core/discovery-1.0.json"
DISCOVERY_MEDIA_TYPE = "application/rosetta-core-discovery+json"


class DiscoveryValidationError(ValueError):
    """Raised when a Core discovery document is malformed."""


@dataclass(frozen=True)
class DiscoveryBinding:
    protocol: str
    extension_uri: str
    version: str
    required: bool = False

    def __post_init__(self) -> None:
        _bounded_string(self.protocol, "protocol", max_length=64)
        _bounded_string(self.extension_uri, "extension_uri", max_length=512)
        _bounded_string(self.version, "version", max_length=32)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "extension_uri": self.extension_uri,
            "version": self.version,
            "required": self.required,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> DiscoveryBinding:
        _require_exact_fields(value, {"protocol", "extension_uri", "version", "required"})
        return cls(
            protocol=str(value["protocol"]),
            extension_uri=str(value["extension_uri"]),
            version=str(value["version"]),
            required=_strict_bool(value.get("required", False), "required"),
        )


@dataclass(frozen=True)
class DiscoveryKey:
    key_id: str
    public_key_b64: str
    algorithm: str = "Ed25519"
    use: str = "attestation"

    def __post_init__(self) -> None:
        _bounded_string(self.key_id, "key_id", max_length=256)
        _bounded_string(self.public_key_b64, "public_key_b64", max_length=256)
        if self.algorithm != "Ed25519":
            raise DiscoveryValidationError("only Ed25519 discovery keys are supported")
        if self.use not in {"attestation", "authorization", "decision", "effect", "revocation"}:
            raise DiscoveryValidationError("unsupported discovery key use")
        try:
            raw = base64.b64decode(self.public_key_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise DiscoveryValidationError(
                "public_key_b64 is not a raw Ed25519 public key"
            ) from exc

    @classmethod
    def from_public_key(
        cls,
        key_id: str,
        public_key: Ed25519PublicKey,
        *,
        use: str = "attestation",
    ) -> DiscoveryKey:
        raw = public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return cls(key_id, base64.b64encode(raw).decode("ascii"), use=use)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key_b64": self.public_key_b64,
            "use": self.use,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> DiscoveryKey:
        _require_exact_fields(value, {"key_id", "algorithm", "public_key_b64", "use"})
        return cls(
            key_id=str(value["key_id"]),
            algorithm=str(value.get("algorithm", "Ed25519")),
            public_key_b64=str(value["public_key_b64"]),
            use=str(value.get("use", "attestation")),
        )


@dataclass(frozen=True)
class CoreDiscoveryDocument:
    implementation_name: str
    implementation_version: str = __version__
    core_versions: tuple[str, ...] = (CORE_VERSION,)
    conformance_levels: tuple[str, ...] = ("core",)
    action_profiles: tuple[str, ...] = ()
    bindings: tuple[DiscoveryBinding, ...] = ()
    schema_uris: dict[str, str] = field(
        default_factory=lambda: {"safety_transaction": CORE_SCHEMA_URI}
    )
    endpoints: dict[str, str] = field(default_factory=dict)
    public_keys: tuple[DiscoveryKey, ...] = ()
    schema: str = DISCOVERY_SCHEMA_URI

    def __post_init__(self) -> None:
        _bounded_string(self.implementation_name, "implementation_name", max_length=256)
        _bounded_string(self.implementation_version, "implementation_version", max_length=64)
        if self.schema != DISCOVERY_SCHEMA_URI:
            raise DiscoveryValidationError("unsupported discovery schema")
        if not self.core_versions or CORE_VERSION not in self.core_versions:
            raise DiscoveryValidationError("discovery must advertise Rosetta Core 1.0")
        if not self.conformance_levels:
            raise DiscoveryValidationError("at least one conformance level is required")
        allowed_levels = {"core", "enforced", "high_assurance", "federated"}
        if set(self.conformance_levels) - allowed_levels:
            raise DiscoveryValidationError("unsupported conformance level")
        if len(set(self.core_versions)) != len(self.core_versions):
            raise DiscoveryValidationError("core_versions must be unique")
        if len(set(self.conformance_levels)) != len(self.conformance_levels):
            raise DiscoveryValidationError("conformance_levels must be unique")
        if len(set(self.action_profiles)) != len(self.action_profiles):
            raise DiscoveryValidationError("action_profiles must be unique")
        if len({(item.protocol, item.extension_uri) for item in self.bindings}) != len(
            self.bindings
        ):
            raise DiscoveryValidationError("bindings must be unique")
        if len({item.key_id for item in self.public_keys}) != len(self.public_keys):
            raise DiscoveryValidationError("public key identifiers must be unique")
        for name, uri in self.schema_uris.items():
            _bounded_string(name, "schema name", max_length=128)
            _bounded_string(uri, "schema URI", max_length=512)
        for name, uri in self.endpoints.items():
            _bounded_string(name, "endpoint name", max_length=128)
            _bounded_string(uri, "endpoint URI", max_length=2048)

    @property
    def document_hash(self) -> str:
        from hashlib import sha256

        return sha256(canonical_json(self.to_dict(include_hash=False))).hexdigest()

    def to_dict(self, *, include_hash: bool = True) -> dict[str, Any]:
        value = cast(
            dict[str, Any],
            _json_value(
                {
                    "schema": self.schema,
                    "implementation": {
                        "name": self.implementation_name,
                        "version": self.implementation_version,
                    },
                    "core_versions": list(self.core_versions),
                    "conformance_levels": list(self.conformance_levels),
                    "action_profiles": list(self.action_profiles),
                    "bindings": [item.to_dict() for item in self.bindings],
                    "schema_uris": self.schema_uris,
                    "endpoints": self.endpoints,
                    "public_keys": [item.to_dict() for item in self.public_keys],
                }
            ),
        )
        if include_hash:
            value["document_hash"] = self.document_hash
        return value

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> CoreDiscoveryDocument:
        _require_exact_fields(
            value,
            {
                "schema",
                "implementation",
                "core_versions",
                "conformance_levels",
                "action_profiles",
                "bindings",
                "schema_uris",
                "endpoints",
                "public_keys",
                "document_hash",
            },
        )
        implementation = value.get("implementation")
        if not isinstance(implementation, dict):
            raise DiscoveryValidationError("implementation must be an object")
        _require_exact_fields(implementation, {"name", "version"})
        bindings = _object_array(value.get("bindings", []), "bindings")
        public_keys = _object_array(value.get("public_keys", []), "public_keys")
        document = cls(
            schema=str(value.get("schema", "")),
            implementation_name=str(implementation.get("name", "")),
            implementation_version=str(implementation.get("version", "")),
            core_versions=_string_tuple(value.get("core_versions"), "core_versions"),
            conformance_levels=_string_tuple(value.get("conformance_levels"), "conformance_levels"),
            action_profiles=_string_tuple(
                value.get("action_profiles", []), "action_profiles", allow_empty=True
            ),
            bindings=tuple(DiscoveryBinding.from_dict(item) for item in bindings),
            schema_uris=_string_map(value.get("schema_uris", {}), "schema_uris"),
            endpoints=_string_map(value.get("endpoints", {}), "endpoints"),
            public_keys=tuple(DiscoveryKey.from_dict(item) for item in public_keys),
        )
        expected = value.get("document_hash")
        if expected is not None and expected != document.document_hash:
            raise DiscoveryValidationError("document_hash does not match discovery content")
        return document


def reference_discovery_document(
    *,
    implementation_name: str = "Rosetta Protocol Python Reference Implementation",
    conformance_levels: tuple[str, ...] = (
        "core",
        "enforced",
        "high_assurance",
        "federated",
    ),
    endpoints: dict[str, str] | None = None,
    public_keys: tuple[DiscoveryKey, ...] = (),
) -> CoreDiscoveryDocument:
    """Build the reference implementation discovery document."""

    return CoreDiscoveryDocument(
        implementation_name=implementation_name,
        conformance_levels=conformance_levels,
        action_profiles=tuple(default_registry().to_dict()),
        bindings=(
            DiscoveryBinding("mcp", MCP_CORE_EXTENSION_URI, "1.0"),
            DiscoveryBinding("a2a", A2A_CORE_EXTENSION_URI, "1.0"),
        ),
        endpoints=dict(endpoints or {}),
        public_keys=public_keys,
    )


def _require_exact_fields(value: dict[str, Any], allowed: set[str]) -> None:
    unexpected = set(value) - allowed
    if unexpected:
        raise DiscoveryValidationError(f"unexpected discovery fields: {sorted(unexpected)}")


def _strict_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise DiscoveryValidationError(f"{field_name} must be a boolean")
    return value


def _string_tuple(
    value: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or (not allow_empty and not value)
        or not all(isinstance(item, str) and item for item in value)
    ):
        qualifier = "an array" if allow_empty else "a non-empty array"
        raise DiscoveryValidationError(f"{field_name} must be {qualifier} of strings")
    return tuple(value)


def _bounded_string(value: Any, field_name: str, *, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DiscoveryValidationError(f"{field_name} must be a non-empty string")
    if len(value) > max_length:
        raise DiscoveryValidationError(f"{field_name} exceeds {max_length} characters")
    return value


def _string_map(value: Any, field_name: str) -> dict[str, str]:
    if not isinstance(value, dict) or not all(
        isinstance(key, str) and isinstance(item, str) for key, item in value.items()
    ):
        raise DiscoveryValidationError(f"{field_name} must be an object of string values")
    return dict(value)


def _object_array(value: Any, field_name: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise DiscoveryValidationError(f"{field_name} must be an array of objects")
    return value
