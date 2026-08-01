"""Executable Rosetta Core conformance checks and assurance levels."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .authorization import CapabilityGrant, RevocationNotice
from .identity import IdentityResolutionError, validate_workload_identity
from .model import EffectStatus, PolicyDisposition, SafetyTransaction, _parse_timestamp
from .policy import evaluate_effect_containment
from .profiles import ProfileRegistry, default_registry


class ConformanceLevel(str, Enum):
    CORE = "core"
    ENFORCED = "enforced"
    HIGH_ASSURANCE = "high_assurance"
    FEDERATED = "federated"


class IssueSeverity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class ConformanceIssue:
    code: str
    message: str
    path: str
    severity: IssueSeverity = IssueSeverity.ERROR


@dataclass(frozen=True)
class ConformanceContext:
    public_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    capability_grant: CapabilityGrant | None = None
    parent_capability_grant: CapabilityGrant | None = None
    capability_chain: tuple[CapabilityGrant, ...] = ()
    revocations: tuple[RevocationNotice, ...] = ()
    complete_mediation_asserted: bool = False


@dataclass(frozen=True)
class ConformanceReport:
    level: ConformanceLevel
    conformant: bool
    issues: tuple[ConformanceIssue, ...]
    transaction_id: str
    transaction_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "conformant": self.conformant,
            "transaction_id": self.transaction_id,
            "transaction_hash": self.transaction_hash,
            "issues": [
                {
                    "code": issue.code,
                    "message": issue.message,
                    "path": issue.path,
                    "severity": issue.severity.value,
                }
                for issue in self.issues
            ],
        }


class CoreConformanceValidator:
    def __init__(self, profiles: ProfileRegistry | None = None) -> None:
        self.profiles = profiles or default_registry()

    def validate(
        self,
        transaction: SafetyTransaction,
        level: ConformanceLevel = ConformanceLevel.CORE,
        context: ConformanceContext | None = None,
    ) -> ConformanceReport:
        ctx = context or ConformanceContext()
        issues: list[ConformanceIssue] = []
        issues.extend(self._core(transaction))
        if level in {
            ConformanceLevel.ENFORCED,
            ConformanceLevel.HIGH_ASSURANCE,
            ConformanceLevel.FEDERATED,
        }:
            issues.extend(self._enforced(transaction, ctx))
        if level in {ConformanceLevel.HIGH_ASSURANCE, ConformanceLevel.FEDERATED}:
            issues.extend(self._high_assurance(transaction, ctx))
        if level == ConformanceLevel.FEDERATED:
            issues.extend(self._federated(transaction, ctx))
        return ConformanceReport(
            level=level,
            conformant=not any(issue.severity == IssueSeverity.ERROR for issue in issues),
            issues=tuple(issues),
            transaction_id=transaction.transaction_id,
            transaction_hash=transaction.transaction_hash,
        )

    def _core(self, transaction: SafetyTransaction) -> list[ConformanceIssue]:
        issues: list[ConformanceIssue] = []
        for profile_issue in self.profiles.validate(
            transaction.manifest,
            transaction.request,
            transaction.effect,
        ):
            issues.append(
                ConformanceIssue(
                    profile_issue.code,
                    profile_issue.message,
                    profile_issue.path,
                )
            )
        request = transaction.request
        grant = transaction.authorization
        decision = transaction.decision
        effect = transaction.effect
        if request is not None:
            if request.manifest_id != transaction.manifest.manifest_id:
                issues.append(
                    ConformanceIssue(
                        "REQUEST_MANIFEST_BINDING",
                        "request does not bind to the transaction manifest",
                        "request.manifest_id",
                    )
                )
            if request.subject != transaction.subject:
                issues.append(
                    ConformanceIssue(
                        "REQUEST_SUBJECT_BINDING",
                        "request subject differs from the transaction subject",
                        "request.subject",
                    )
                )
        if grant is not None and (request is None or not grant.binds(request)):
            issues.append(
                ConformanceIssue(
                    "AUTHORIZATION_REQUEST_BINDING",
                    "authorization does not bind to the observed request",
                    "authorization",
                )
            )
        if decision is not None:
            if request is None or decision.request_fingerprint != request.request_fingerprint:
                issues.append(
                    ConformanceIssue(
                        "DECISION_REQUEST_BINDING",
                        "policy decision does not bind to the observed request",
                        "decision.request_fingerprint",
                    )
                )
            if decision.permits_execution and grant is None:
                issues.append(
                    ConformanceIssue(
                        "AUTHORITY_FROM_MODEL_OUTPUT",
                        "an allow decision exists without independent authorization",
                        "decision.disposition",
                    )
                )
        if effect is not None:
            if request is None or decision is None:
                issues.append(
                    ConformanceIssue(
                        "EFFECT_WITHOUT_LIFECYCLE",
                        "effect requires a request and policy decision",
                        "effect",
                    )
                )
            elif (
                effect.request_fingerprint != request.request_fingerprint
                or effect.decision_id != decision.decision_id
            ):
                issues.append(
                    ConformanceIssue(
                        "EFFECT_BINDING",
                        "effect is not bound to both request and decision",
                        "effect",
                    )
                )
        return issues

    def _enforced(
        self,
        transaction: SafetyTransaction,
        context: ConformanceContext,
    ) -> list[ConformanceIssue]:
        issues: list[ConformanceIssue] = []
        request = transaction.request
        decision = transaction.decision
        effect = transaction.effect
        if request is None:
            issues.append(
                ConformanceIssue(
                    "REQUEST_REQUIRED",
                    "enforced conformance requires an observed request",
                    "request",
                )
            )
            return issues
        if not request.enforcement_point_id:
            issues.append(
                ConformanceIssue(
                    "ENFORCEMENT_POINT_REQUIRED",
                    "request must identify its enforcement point",
                    "request.enforcement_point_id",
                )
            )
        if not context.complete_mediation_asserted:
            issues.append(
                ConformanceIssue(
                    "COMPLETE_MEDIATION_NOT_ATTESTED",
                    "the deployment has not asserted complete mediation for this boundary",
                    "conformance_context.complete_mediation_asserted",
                )
            )
        if decision is None:
            issues.append(
                ConformanceIssue(
                    "DECISION_REQUIRED",
                    "enforced conformance requires a policy decision",
                    "decision",
                )
            )
            return issues
        if _parse_timestamp(decision.timestamp, "decision timestamp") < _parse_timestamp(
            request.timestamp, "request timestamp"
        ):
            issues.append(
                ConformanceIssue(
                    "DECISION_PRECEDES_REQUEST",
                    "decision timestamp precedes request observation",
                    "decision.timestamp",
                )
            )
        if effect is not None:
            if _parse_timestamp(effect.timestamp, "effect timestamp") < _parse_timestamp(
                decision.timestamp, "decision timestamp"
            ):
                issues.append(
                    ConformanceIssue(
                        "EFFECT_PRECEDES_DECISION",
                        "effect occurred before policy decision",
                        "effect.timestamp",
                    )
                )
            contained, reasons = evaluate_effect_containment(transaction, effect)
            if not contained:
                issues.append(
                    ConformanceIssue(
                        "EFFECT_OUTSIDE_AUTHORITY",
                        "effect is outside request or authorization: " + ",".join(reasons),
                        "effect",
                    )
                )
        if (
            decision.disposition
            in {
                PolicyDisposition.DENY,
                PolicyDisposition.CHALLENGE,
                PolicyDisposition.THROTTLE,
                PolicyDisposition.QUARANTINE,
            }
            and effect is not None
            and effect.status
            in {
                EffectStatus.SUCCEEDED,
                EffectStatus.PARTIAL,
            }
        ):
            issues.append(
                ConformanceIssue(
                    "NON_ALLOW_DECISION_EXECUTED",
                    "a non-allow decision produced an executed effect",
                    "effect.status",
                )
            )
        return issues

    def _high_assurance(
        self,
        transaction: SafetyTransaction,
        context: ConformanceContext,
    ) -> list[ConformanceIssue]:
        issues: list[ConformanceIssue] = []
        for name, record in (
            ("authorization", transaction.authorization),
            ("decision", transaction.decision),
            ("effect", transaction.effect),
        ):
            if record is None:
                if name != "effect":
                    issues.append(
                        ConformanceIssue(
                            f"SIGNED_{name.upper()}_REQUIRED",
                            f"high-assurance conformance requires {name}",
                            name,
                        )
                    )
                continue
            key_id = getattr(record, "key_id", "")
            signature = getattr(record, "signature", "")
            if not key_id or not signature:
                issues.append(
                    ConformanceIssue(
                        f"{name.upper()}_SIGNATURE_REQUIRED",
                        f"{name} must carry an Ed25519 signature and key identifier",
                        f"{name}.signature",
                    )
                )
                continue
            key = context.public_keys.get(key_id)
            if key is None:
                issues.append(
                    ConformanceIssue(
                        f"{name.upper()}_KEY_UNKNOWN",
                        f"public key {key_id!r} is unavailable",
                        f"{name}.key_id",
                    )
                )
            elif not record.verify(key):
                issues.append(
                    ConformanceIssue(
                        f"{name.upper()}_SIGNATURE_INVALID",
                        f"{name} signature is invalid",
                        f"{name}.signature",
                    )
                )
        return issues

    def _federated(
        self,
        transaction: SafetyTransaction,
        context: ConformanceContext,
    ) -> list[ConformanceIssue]:
        issues: list[ConformanceIssue] = []
        request = transaction.request
        authorization = transaction.authorization
        workload_identity = transaction.subject.workload_identity
        if not workload_identity:
            issues.append(
                ConformanceIssue(
                    "WORKLOAD_IDENTITY_REQUIRED",
                    "federated conformance requires a workload identity binding",
                    "subject.workload_identity",
                )
            )
        else:
            try:
                validate_workload_identity(workload_identity)
            except IdentityResolutionError:
                issues.append(
                    ConformanceIssue(
                        "WORKLOAD_IDENTITY_INVALID",
                        "workload identity is not a valid absolute identity URI",
                        "subject.workload_identity",
                    )
                )

        capability = context.capability_grant
        if capability is None:
            issues.append(
                ConformanceIssue(
                    "CAPABILITY_GRANT_REQUIRED",
                    "federated conformance requires the delegated capability grant",
                    "conformance_context.capability_grant",
                )
            )
            return issues
        if request is None:
            return issues
        if capability.subject != transaction.subject:
            issues.append(
                ConformanceIssue(
                    "CAPABILITY_SUBJECT_MISMATCH",
                    "capability subject differs from transaction subject",
                    "conformance_context.capability_grant.subject",
                )
            )
        if not capability.active(now=request.timestamp):
            issues.append(
                ConformanceIssue(
                    "CAPABILITY_INACTIVE",
                    "capability is not active at the observed request time",
                    "conformance_context.capability_grant",
                )
            )
        if not capability.scope.permits(request, transaction.manifest.impact):
            issues.append(
                ConformanceIssue(
                    "CAPABILITY_SCOPE_MISMATCH",
                    "capability scope does not permit the observed request",
                    "conformance_context.capability_grant.scope",
                )
            )
        if authorization is None or authorization.parent_grant_id != capability.grant_id:
            issues.append(
                ConformanceIssue(
                    "AUTHORIZATION_CAPABILITY_BINDING",
                    "exact action authorization must derive from the validated capability",
                    "authorization.parent_grant_id",
                )
            )
        elif authorization.fencing_epoch < capability.fencing_epoch:
            issues.append(
                ConformanceIssue(
                    "AUTHORIZATION_FENCING_STALE",
                    "exact action authorization has a stale fencing epoch",
                    "authorization.fencing_epoch",
                )
            )

        chain: dict[str, CapabilityGrant] = {}
        provided = list(context.capability_chain)
        if context.parent_capability_grant is not None:
            provided.append(context.parent_capability_grant)
        provided.append(capability)
        for grant in provided:
            existing = chain.get(grant.grant_id)
            if existing is not None and existing.to_dict() != grant.to_dict():
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_ID_COLLISION",
                        "multiple different capability records use the same grant_id",
                        "conformance_context.capability_chain",
                    )
                )
            chain[grant.grant_id] = grant

        checked_signatures: set[str] = set()

        def verify_signed_grant(grant: CapabilityGrant) -> None:
            if grant.grant_id in checked_signatures:
                return
            checked_signatures.add(grant.grant_id)
            if not grant.key_id or not grant.signature:
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_SIGNATURE_REQUIRED",
                        "federated capability grants must be signed",
                        "conformance_context.capability_chain",
                    )
                )
                return
            key = context.public_keys.get(grant.key_id)
            if key is None:
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_KEY_UNKNOWN",
                        f"public key {grant.key_id!r} is unavailable",
                        "conformance_context.public_keys",
                    )
                )
            elif not grant.verify(key):
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_SIGNATURE_INVALID",
                        "capability grant signature is invalid",
                        "conformance_context.capability_chain",
                    )
                )

        current = capability
        seen: set[str] = set()
        ancestors: set[str] = set()
        while True:
            if current.grant_id in seen:
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_CHAIN_CYCLE",
                        "capability chain contains a cycle",
                        "conformance_context.capability_chain",
                    )
                )
                break
            seen.add(current.grant_id)
            ancestors.add(current.grant_id)
            verify_signed_grant(current)
            if not current.active(now=request.timestamp):
                issues.append(
                    ConformanceIssue(
                        "CAPABILITY_ANCESTOR_INACTIVE",
                        "a capability in the delegation chain is inactive",
                        "conformance_context.capability_chain",
                    )
                )
            if not current.parent_grant_id:
                break
            parent = chain.get(current.parent_grant_id)
            if parent is None:
                issues.append(
                    ConformanceIssue(
                        "PARENT_CAPABILITY_REQUIRED",
                        "delegated capability requires its complete parent chain",
                        "conformance_context.capability_chain",
                    )
                )
                break
            if not parent.delegable:
                issues.append(
                    ConformanceIssue(
                        "PARENT_NOT_DELEGABLE",
                        "parent capability does not permit delegation",
                        "conformance_context.capability_chain",
                    )
                )
            if current.issuer_id != parent.subject.identity_hash:
                issues.append(
                    ConformanceIssue(
                        "DELEGATION_ISSUER_MISMATCH",
                        "delegated capability was not issued by the parent subject",
                        "conformance_context.capability_chain",
                    )
                )
            if not current.scope.attenuates(parent.scope):
                issues.append(
                    ConformanceIssue(
                        "DELEGATION_EXPANDS_AUTHORITY",
                        "delegated capability is not an attenuation of its parent",
                        "conformance_context.capability_grant.scope",
                    )
                )
            if _parse_timestamp(current.not_before, "capability not_before") < _parse_timestamp(
                parent.not_before, "parent capability not_before"
            ) or _parse_timestamp(current.expires_at, "capability expires_at") > _parse_timestamp(
                parent.expires_at, "parent capability expires_at"
            ):
                issues.append(
                    ConformanceIssue(
                        "DELEGATION_TIME_EXPANSION",
                        "delegated capability exceeds its parent validity window",
                        "conformance_context.capability_chain",
                    )
                )
            if current.fencing_epoch < parent.fencing_epoch:
                issues.append(
                    ConformanceIssue(
                        "DELEGATION_FENCING_STALE",
                        "delegated capability has a stale fencing epoch",
                        "conformance_context.capability_chain",
                    )
                )
            current = parent

        for notice in context.revocations:
            if not notice.key_id or not notice.signature:
                issues.append(
                    ConformanceIssue(
                        "REVOCATION_SIGNATURE_REQUIRED",
                        "federated revocation notices must be signed",
                        "conformance_context.revocations",
                    )
                )
                continue
            key = context.public_keys.get(notice.key_id)
            if key is None:
                issues.append(
                    ConformanceIssue(
                        "REVOCATION_KEY_UNKNOWN",
                        f"public key {notice.key_id!r} is unavailable",
                        "conformance_context.public_keys",
                    )
                )
                continue
            if not notice.verify(key):
                issues.append(
                    ConformanceIssue(
                        "REVOCATION_SIGNATURE_INVALID",
                        "revocation notice signature is invalid",
                        "conformance_context.revocations",
                    )
                )
                continue
            if notice.target_grant_id in ancestors and _parse_timestamp(
                notice.effective_at, "revocation effective_at"
            ) <= _parse_timestamp(request.timestamp, "request timestamp"):
                target = chain.get(notice.target_grant_id)
                if target is not None and notice.fencing_epoch >= target.fencing_epoch:
                    issues.append(
                        ConformanceIssue(
                            "REVOKED_CAPABILITY_USED",
                            "transaction relies on a revoked capability or ancestor",
                            "conformance_context.revocations",
                        )
                    )
        return issues
