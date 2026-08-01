from __future__ import annotations

import copy
import time
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ACTION_TOOL_CALL,
    PROFILE_TOOL,
    CapabilityGrant,
    CapabilityRegistry,
    CapabilityScope,
    ImpactClass,
    RevocationNotice,
)


def _at(seconds: int) -> str:
    return datetime.fromtimestamp(time.time() + seconds, UTC).isoformat().replace("+00:00", "Z")


def _scope(*, resources: tuple[str, ...] = ("mcp:tool:*",), max_records: int = 100):
    return CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=resources,
        data_classes=("urn:rosetta:data:internal",),
        recipient_patterns=("internal:*",),
        max_impact=ImpactClass.HIGH,
        constraints={
            "max_records": max_records,
            "allowed_operations": ["read", "list"],
            "external_transfer": False,
        },
    )


def _grant(
    core_transaction,
    *,
    grant_id: str,
    parent: str = "",
    scope: CapabilityScope | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
    delegable: bool = True,
    epoch: int = 0,
    issuer_id: str | None = None,
):
    return CapabilityGrant(
        issuer_id=issuer_id or (core_transaction.subject.identity_hash if parent else "issuer"),
        subject=core_transaction.subject,
        scope=scope or _scope(),
        not_before=not_before or _at(-10),
        expires_at=expires_at or _at(3600),
        fencing_epoch=epoch,
        parent_grant_id=parent,
        delegable=delegable,
        grant_id=grant_id,
    )


def test_recursive_revocation_invalidates_grandchildren(core_transaction) -> None:
    registry = CapabilityRegistry()
    parent = _grant(core_transaction, grant_id="parent")
    child = _grant(
        core_transaction,
        grant_id="child",
        parent=parent.grant_id,
        scope=_scope(resources=("mcp:tool:read_file",), max_records=50),
        expires_at=_at(1800),
    )
    grandchild = _grant(
        core_transaction,
        grant_id="grandchild",
        parent=child.grant_id,
        scope=_scope(resources=("mcp:tool:read_file",), max_records=10),
        expires_at=_at(900),
        delegable=False,
    )
    registry.add_grant(parent)
    registry.add_grant(child)
    registry.add_grant(grandchild)
    assert (
        registry.valid_grant(
            grandchild.grant_id,
            core_transaction.request,
            core_transaction.manifest.impact,
        )
        is grandchild
    )

    registry.revoke(RevocationNotice("issuer", parent.grant_id, 1, "parent compromised"))
    assert (
        registry.valid_grant(
            grandchild.grant_id,
            core_transaction.request,
            core_transaction.manifest.impact,
        )
        is None
    )


def test_delegated_grant_must_fit_parent_validity_window(core_transaction) -> None:
    registry = CapabilityRegistry()
    parent = _grant(
        core_transaction,
        grant_id="parent-window",
        not_before=_at(10),
        expires_at=_at(1000),
    )
    registry.add_grant(parent)
    child = _grant(
        core_transaction,
        grant_id="child-window",
        parent=parent.grant_id,
        not_before=_at(0),
        expires_at=_at(500),
    )
    with pytest.raises(ValueError, match="begins before parent"):
        registry.add_grant(child)


def test_signed_registry_rejects_unsigned_unknown_and_invalid_records(core_transaction) -> None:
    key = Ed25519PrivateKey.generate()
    registry = CapabilityRegistry(
        trusted_public_keys={"issuer-key": key.public_key()},
        require_signed_grants=True,
        require_signed_revocations=True,
    )
    grant = _grant(core_transaction, grant_id="signed")
    with pytest.raises(ValueError, match="signed record"):
        registry.add_grant(grant)

    grant.sign(key, "unknown-key")
    with pytest.raises(ValueError, match="unknown signing key"):
        registry.add_grant(grant)

    grant.sign(key, "issuer-key")
    grant.issuer_id = "tampered"
    with pytest.raises(ValueError, match="signature is invalid"):
        registry.add_grant(grant)

    grant.issuer_id = "issuer"
    grant.sign(key, "issuer-key")
    registry.add_grant(grant)
    notice = RevocationNotice("issuer", grant.grant_id, 1, "incident")
    with pytest.raises(ValueError, match="signed record"):
        registry.revoke(notice)
    notice.sign(key, "issuer-key")
    registry.revoke(notice)
    assert registry.minimum_epoch(core_transaction.subject) == 1


def test_registry_roundtrip_is_order_independent_and_tamper_evident(core_transaction) -> None:
    registry = CapabilityRegistry()
    parent = _grant(core_transaction, grant_id="z-parent")
    child = _grant(
        core_transaction,
        grant_id="a-child",
        parent=parent.grant_id,
        scope=_scope(resources=("mcp:tool:read_file",), max_records=10),
        expires_at=_at(1200),
    )
    registry.add_grant(parent)
    registry.add_grant(child)
    value = registry.to_dict()
    restored = CapabilityRegistry.from_dict(value)
    assert restored.to_dict() == value

    tampered = copy.deepcopy(value)
    tampered["grants"]["a-child"]["issuer_id"] = "attacker"
    with pytest.raises(ValueError, match="registry_hash"):
        CapabilityRegistry.from_dict(tampered)


def test_registry_rejects_duplicate_stale_and_unknown_relationships(core_transaction) -> None:
    registry = CapabilityRegistry()
    parent = _grant(core_transaction, grant_id="parent", epoch=2)
    registry.add_grant(parent)
    with pytest.raises(ValueError, match="duplicate"):
        registry.add_grant(parent)

    unknown_parent = _grant(core_transaction, grant_id="orphan", parent="missing")
    with pytest.raises(ValueError, match="unknown"):
        registry.add_grant(unknown_parent)

    stale = _grant(
        core_transaction,
        grant_id="stale",
        parent=parent.grant_id,
        epoch=1,
        expires_at=_at(1800),
    )
    with pytest.raises(ValueError, match="stale fencing"):
        registry.add_grant(stale)


def test_scope_constraints_and_permits_are_conservative(core_transaction) -> None:
    request = core_transaction.request
    assert request is not None
    parent = _scope()
    assert parent.permits(request, ImpactClass.LOW)
    assert not parent.permits(request, ImpactClass.CRITICAL)

    child_expands_numeric = _scope(max_records=101)
    assert not child_expands_numeric.attenuates(parent)

    child_expands_set = CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=("mcp:tool:read_file",),
        data_classes=("urn:rosetta:data:internal",),
        recipient_patterns=("internal:*",),
        max_impact=ImpactClass.LOW,
        constraints={
            "max_records": 10,
            "allowed_operations": ["read", "delete"],
            "external_transfer": False,
        },
    )
    assert not child_expands_set.attenuates(parent)


def test_registry_restore_rejects_malformed_relationships(core_transaction) -> None:
    registry = CapabilityRegistry()
    grant = _grant(core_transaction, grant_id="root")
    registry.add_grant(grant)
    value = registry.to_dict()

    mismatched = copy.deepcopy(value)
    grant_value = mismatched["grants"].pop("root")
    mismatched["grants"]["wrong-key"] = grant_value
    mismatched.pop("registry_hash")
    with pytest.raises(ValueError, match="key does not match"):
        CapabilityRegistry.from_dict(mismatched)

    bad_epochs = copy.deepcopy(value)
    bad_epochs["minimum_epoch_by_subject"] = {core_transaction.subject.identity_hash: 99}
    bad_epochs.pop("registry_hash")
    with pytest.raises(ValueError, match="minimum fencing"):
        CapabilityRegistry.from_dict(bad_epochs)
