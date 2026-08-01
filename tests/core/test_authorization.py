from __future__ import annotations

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
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer


def _later(seconds: int) -> str:
    return datetime.fromtimestamp(time.time() + seconds, UTC).isoformat().replace("+00:00", "Z")


def test_static_authorizer_is_deny_by_default(core_transaction) -> None:
    grant = StaticRuleAuthorizer(()).authorize(core_transaction)
    assert not grant.authorized
    assert grant.binds(core_transaction.request)


def test_static_authorizer_matches_exact_request(core_transaction) -> None:
    rules = (
        StaticAuthorizationRule(
            action_type_patterns=(ACTION_TOOL_CALL,),
            resource_patterns=("mcp:tool:read_*",),
            principal_patterns=("example-*",),
            authorized=True,
            allowed_data_classes=("urn:rosetta:data:internal",),
            rule_id="allow-read",
        ),
    )
    grant = StaticRuleAuthorizer(rules).authorize(core_transaction)
    assert grant.authorized
    assert grant.binds(core_transaction.request)
    assert grant.constraints["authorization_rule_id"] == "allow-read"


def test_signed_static_authorization_verifies(core_transaction, core_private_key) -> None:
    authorizer = StaticRuleAuthorizer(
        (StaticAuthorizationRule(authorized=True, rule_id="signed"),),
        private_key=core_private_key,
        key_id="auth-key",
    )
    grant = authorizer.authorize(core_transaction)
    assert grant.verify(core_private_key.public_key())


def test_capability_delegation_must_attenuate(core_transaction) -> None:
    subject = core_transaction.subject
    parent_scope = CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=("mcp:tool:*",),
        data_classes=("urn:rosetta:data:internal", "urn:rosetta:data:public"),
        max_impact=ImpactClass.HIGH,
        constraints={"max_records": 100},
    )
    child_scope = CapabilityScope(
        profiles=(PROFILE_TOOL,),
        action_types=(ACTION_TOOL_CALL,),
        resource_patterns=("mcp:tool:read_file",),
        data_classes=("urn:rosetta:data:internal",),
        max_impact=ImpactClass.LOW,
        constraints={"max_records": 10},
    )
    assert child_scope.attenuates(parent_scope)
    registry = CapabilityRegistry()
    parent = CapabilityGrant(
        "issuer",
        subject,
        parent_scope,
        _later(-1),
        _later(3600),
        delegable=True,
    )
    registry.add_grant(parent)
    child = CapabilityGrant(
        parent.subject.identity_hash,
        subject,
        child_scope,
        _later(-1),
        _later(1800),
        parent_grant_id=parent.grant_id,
    )
    registry.add_grant(child)
    grant = registry.authorize_request(
        child.grant_id,
        core_transaction.request,
        core_transaction.manifest.impact,
        issuer_id="edge-authorizer",
    )
    assert grant.authorized
    assert grant.parent_grant_id == child.grant_id


def test_capability_registry_rejects_expanding_child(core_transaction) -> None:
    subject = core_transaction.subject
    registry = CapabilityRegistry()
    parent = CapabilityGrant(
        "issuer",
        subject,
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:read_file",),
            max_impact=ImpactClass.LOW,
        ),
        _later(-1),
        _later(3600),
        delegable=True,
    )
    registry.add_grant(parent)
    child = CapabilityGrant(
        parent.subject.identity_hash,
        subject,
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:*",),
            max_impact=ImpactClass.HIGH,
        ),
        _later(-1),
        _later(1800),
        parent_grant_id=parent.grant_id,
    )
    with pytest.raises(ValueError, match="expands parent authority"):
        registry.add_grant(child)


def test_revocation_dominates_prior_capability(core_transaction) -> None:
    subject = core_transaction.subject
    registry = CapabilityRegistry()
    grant = CapabilityGrant(
        "issuer",
        subject,
        CapabilityScope(
            (PROFILE_TOOL,),
            (ACTION_TOOL_CALL,),
            ("mcp:tool:*",),
            max_impact=ImpactClass.HIGH,
        ),
        _later(-1),
        _later(3600),
    )
    registry.add_grant(grant)
    registry.revoke(RevocationNotice("issuer", grant.grant_id, 1, "incident"))
    assert (
        registry.valid_grant(
            grant.grant_id,
            core_transaction.request,
            core_transaction.manifest.impact,
        )
        is None
    )


def test_capability_signatures_detect_tampering(core_transaction) -> None:
    key = Ed25519PrivateKey.generate()
    grant = CapabilityGrant(
        "issuer",
        core_transaction.subject,
        CapabilityScope((PROFILE_TOOL,), (ACTION_TOOL_CALL,), ("mcp:tool:*",)),
        _later(-1),
        _later(3600),
    )
    grant.sign(key, "cap-key")
    assert grant.verify(key.public_key())
    grant.issuer_id = "attacker"
    assert not grant.verify(key.public_key())
