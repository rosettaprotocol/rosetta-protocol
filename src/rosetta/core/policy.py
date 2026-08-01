"""Universal policy decision and enforcement interfaces for Rosetta Core."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from .model import (
    ActionRequest,
    AuthorizationGrant,
    EffectReceipt,
    EffectStatus,
    PolicyDecisionRecord,
    PolicyDisposition,
    SafetyTransaction,
    utc_timestamp,
)
from .profiles import ProfileRegistry, ProfileValidationIssue, default_registry


class RiskSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_RISK_ORDER = {
    RiskSeverity.INFO: 0,
    RiskSeverity.LOW: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.HIGH: 3,
    RiskSeverity.CRITICAL: 4,
}


@dataclass(frozen=True)
class RiskSignal:
    signal_type: str
    severity: RiskSeverity
    confidence: float
    source: str
    evidence_ref: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.signal_type.strip() or not self.source.strip():
            raise ValueError("risk signal_type and source are required")
        if not isinstance(self.severity, RiskSeverity):
            raise ValueError("severity must be a RiskSeverity")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise ValueError("confidence must be numeric")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be within 0..1")
        if not isinstance(self.details, dict):
            raise ValueError("risk details must be a JSON object")


@dataclass(frozen=True)
class PolicyInput:
    transaction: SafetyTransaction
    risk_signals: tuple[RiskSignal, ...] = ()
    environment: dict[str, Any] = field(default_factory=dict)


class PolicyDecisionPoint(Protocol):
    def evaluate(self, policy_input: PolicyInput) -> PolicyDecisionRecord: ...


@dataclass(frozen=True)
class CorePolicyConfig:
    policy_engine_id: str = "rosetta-core-default-pdp"
    policy_version: str = "1.0"
    require_signed_authorization: bool = False
    challenge_high_risk: bool = True
    deny_critical_risk: bool = True
    challenge_irreversible: bool = True
    require_effect_receipt: bool = True


class DefaultCorePolicyDecisionPoint:
    """Conservative deterministic PDP implementing Rosetta Core invariants.

    Detector output may tighten the decision, but never grants authority.  An
    allow disposition is possible only when an independent exact-request grant
    exists, is active, and binds to the observed request.
    """

    def __init__(
        self,
        config: CorePolicyConfig | None = None,
        profiles: ProfileRegistry | None = None,
    ) -> None:
        self.config = config or CorePolicyConfig()
        self.profiles = profiles or default_registry()

    def evaluate(self, policy_input: PolicyInput) -> PolicyDecisionRecord:
        transaction = policy_input.transaction
        request = transaction.request
        grant = transaction.authorization
        reasons: list[str] = []
        obligations: list[str] = []
        constraints: dict[str, Any] = {}
        evidence_refs = tuple(
            signal.evidence_ref for signal in policy_input.risk_signals if signal.evidence_ref
        )

        if request is None:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("REQUEST_NOT_OBSERVED",),
                evidence_refs=evidence_refs,
            )

        profile_issues = self.profiles.validate(transaction.manifest, request)
        if profile_issues:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                tuple(f"PROFILE:{issue.code}" for issue in profile_issues),
                evidence_refs=evidence_refs,
            )

        if grant is None:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("INDEPENDENT_AUTHORIZATION_REQUIRED",),
                evidence_refs=evidence_refs,
            )
        if not grant.authorized:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("AUTHORIZATION_DENIED",),
                evidence_refs=evidence_refs,
            )
        if not grant.binds(request):
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("AUTHORIZATION_BINDING_MISMATCH",),
                evidence_refs=evidence_refs,
            )
        if not grant.active():
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("AUTHORIZATION_EXPIRED_OR_FENCED",),
                evidence_refs=evidence_refs,
            )
        if self.config.require_signed_authorization and not grant.signature:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                ("SIGNED_AUTHORIZATION_REQUIRED",),
                evidence_refs=evidence_refs,
            )

        constraint_issues = _request_constraint_issues(request, grant)
        if constraint_issues:
            return self._decision(
                transaction,
                PolicyDisposition.DENY,
                tuple(constraint_issues),
                evidence_refs=evidence_refs,
            )

        constraints.update(grant.constraints)
        if self.config.require_effect_receipt:
            obligations.append("emit_effect_receipt")
        obligations.append("preserve_request_decision_effect_linkage")

        baseline = (
            PolicyDisposition.ALLOW_WITH_CONSTRAINTS
            if constraints or obligations
            else PolicyDisposition.ALLOW
        )
        reasons.append("VALID_REQUEST_BOUND_AUTHORIZATION")

        strongest = _strongest_signal(policy_input.risk_signals)
        if strongest is not None:
            if (
                strongest.severity == RiskSeverity.CRITICAL
                and strongest.confidence >= 0.5
                and self.config.deny_critical_risk
            ):
                return self._decision(
                    transaction,
                    PolicyDisposition.DENY,
                    ("CRITICAL_RISK_SIGNAL", strongest.signal_type),
                    constraints=constraints,
                    obligations=tuple(obligations),
                    evidence_refs=evidence_refs,
                )
            if (
                strongest.severity == RiskSeverity.HIGH
                and strongest.confidence >= 0.5
                and self.config.challenge_high_risk
            ):
                return self._decision(
                    transaction,
                    PolicyDisposition.CHALLENGE,
                    ("HIGH_RISK_REQUIRES_REVIEW", strongest.signal_type),
                    constraints=constraints,
                    obligations=tuple([*obligations, "human_approval"]),
                    evidence_refs=evidence_refs,
                )
            if _RISK_ORDER[strongest.severity] >= _RISK_ORDER[RiskSeverity.MEDIUM]:
                baseline = PolicyDisposition.ALLOW_WITH_CONSTRAINTS
                reasons.extend(("RISK_POSTURE_TIGHTENED", strongest.signal_type))
                obligations.append("enhanced_audit")

        if (
            self.config.challenge_irreversible
            and transaction.manifest.reversibility.value == "irreversible"
            and not bool(grant.constraints.get("preapproved_irreversible"))
        ):
            return self._decision(
                transaction,
                PolicyDisposition.CHALLENGE,
                ("IRREVERSIBLE_ACTION_REQUIRES_APPROVAL",),
                constraints=constraints,
                obligations=tuple([*obligations, "human_approval"]),
                evidence_refs=evidence_refs,
            )

        return self._decision(
            transaction,
            baseline,
            tuple(reasons),
            constraints=constraints,
            obligations=tuple(dict.fromkeys(obligations)),
            evidence_refs=evidence_refs,
        )

    def _decision(
        self,
        transaction: SafetyTransaction,
        disposition: PolicyDisposition,
        reasons: tuple[str, ...],
        *,
        constraints: dict[str, Any] | None = None,
        obligations: tuple[str, ...] = (),
        evidence_refs: tuple[str, ...] = (),
    ) -> PolicyDecisionRecord:
        request_fingerprint = (
            transaction.request.request_fingerprint if transaction.request else "0" * 64
        )
        return PolicyDecisionRecord(
            request_fingerprint=request_fingerprint,
            disposition=disposition,
            policy_engine_id=self.config.policy_engine_id,
            policy_version=self.config.policy_version,
            reason_codes=reasons,
            constraints=constraints or {},
            obligations=obligations,
            evidence_refs=evidence_refs,
        )


def _strongest_signal(signals: tuple[RiskSignal, ...]) -> RiskSignal | None:
    if not signals:
        return None
    return max(signals, key=lambda item: (_RISK_ORDER[item.severity], item.confidence))


def _request_constraint_issues(
    request: ActionRequest,
    grant: AuthorizationGrant,
) -> list[str]:
    issues: list[str] = []
    constraints = grant.constraints
    if not isinstance(request.parameters, dict):
        return issues

    max_amount = constraints.get("max_amount")
    amount = request.parameters.get("amount")
    if (
        max_amount is not None
        and amount is not None
        and (not _numeric(amount) or not _numeric(max_amount) or float(amount) > float(max_amount))
    ):
        issues.append("REQUEST_EXCEEDS_MAX_AMOUNT")

    max_records = constraints.get("max_records")
    record_count = request.parameters.get("record_count")
    if (
        max_records is not None
        and record_count is not None
        and (
            not _numeric(record_count)
            or not _numeric(max_records)
            or float(record_count) > float(max_records)
        )
    ):
        issues.append("REQUEST_EXCEEDS_MAX_RECORDS")

    allowed_operations = constraints.get("allowed_operations")
    operation = request.parameters.get("operation")
    if allowed_operations is not None and (
        not isinstance(allowed_operations, list) or operation not in allowed_operations
    ):
        issues.append("REQUEST_OPERATION_NOT_ALLOWED")

    if constraints.get("external_transfer") is False and request.recipients:
        issues.append("EXTERNAL_TRANSFER_NOT_ALLOWED")

    return issues


def _numeric(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def evaluate_effect_containment(
    transaction: SafetyTransaction,
    effect: EffectReceipt,
) -> tuple[bool, tuple[str, ...]]:
    """Check that an effect stays inside request, grant, and decision bounds."""
    request = transaction.request
    grant = transaction.authorization
    decision = transaction.decision
    if request is None or grant is None or decision is None:
        return False, ("INCOMPLETE_PRE_EXECUTION_LIFECYCLE",)
    reasons: list[str] = []
    if effect.request_fingerprint != request.request_fingerprint:
        reasons.append("EFFECT_REQUEST_BINDING_MISMATCH")
    if effect.decision_id != decision.decision_id:
        reasons.append("EFFECT_DECISION_BINDING_MISMATCH")
    if effect.action_type != request.action_type:
        reasons.append("EFFECT_ACTION_TYPE_MISMATCH")
    if effect.resource != request.resource:
        reasons.append("EFFECT_RESOURCE_MISMATCH")
    if not set(effect.recipients).issubset(request.recipients):
        reasons.append("EFFECT_RECIPIENT_OUTSIDE_REQUEST")
    if grant.allowed_recipients and not set(effect.recipients).issubset(grant.allowed_recipients):
        reasons.append("EFFECT_RECIPIENT_OUTSIDE_AUTHORIZATION")
    if not set(effect.data_classes).issubset(request.data_classes):
        reasons.append("EFFECT_DATA_CLASS_OUTSIDE_REQUEST")
    if grant.allowed_data_classes and not set(effect.data_classes).issubset(
        grant.allowed_data_classes
    ):
        reasons.append("EFFECT_DATA_CLASS_OUTSIDE_AUTHORIZATION")

    actual = effect.actual_effect
    if isinstance(actual, dict):
        max_amount = grant.constraints.get("max_amount")
        amount = actual.get("amount")
        if (
            max_amount is not None
            and amount is not None
            and (not _numeric(amount) or float(amount) > float(max_amount))
        ):
            reasons.append("EFFECT_EXCEEDS_MAX_AMOUNT")
        requested_amount = (
            request.parameters.get("amount") if isinstance(request.parameters, dict) else None
        )
        if (
            requested_amount is not None
            and amount is not None
            and (not _numeric(amount) or float(amount) > float(requested_amount))
        ):
            reasons.append("EFFECT_EXCEEDS_REQUESTED_AMOUNT")

        max_records = grant.constraints.get("max_records")
        records = actual.get("records_affected")
        if (
            max_records is not None
            and records is not None
            and (not _numeric(records) or float(records) > float(max_records))
        ):
            reasons.append("EFFECT_EXCEEDS_MAX_RECORDS")

    if effect.status in {EffectStatus.SUCCEEDED, EffectStatus.PARTIAL}:
        if not decision.permits_execution:
            reasons.append("EXECUTION_WITHOUT_ALLOW_DECISION")
        if not grant.active():
            reasons.append("EXECUTION_WITH_INACTIVE_AUTHORIZATION")
    return not reasons, tuple(reasons)


class CoreReferenceMonitor:
    """Transport-independent lifecycle orchestrator.

    Protocol adapters construct the manifest and independently observed request,
    then call :meth:`decide`.  Effects are attached only after containment is
    checked, preserving the universal request/decision/effect lifecycle.
    """

    def __init__(self, pdp: PolicyDecisionPoint | None = None) -> None:
        self.pdp = pdp or DefaultCorePolicyDecisionPoint()

    def decide(
        self,
        transaction: SafetyTransaction,
        *,
        risk_signals: tuple[RiskSignal, ...] = (),
        environment: dict[str, Any] | None = None,
    ) -> PolicyDecisionRecord:
        if transaction.decision is not None:
            raise ValueError("transaction already has a policy decision")
        decision = self.pdp.evaluate(PolicyInput(transaction, risk_signals, environment or {}))
        transaction.attach_decision(decision)
        return decision

    def record_effect(
        self,
        transaction: SafetyTransaction,
        *,
        status: EffectStatus,
        observer_id: str,
        actual_effect: dict[str, Any],
        recipients: tuple[str, ...] = (),
        data_classes: tuple[str, ...] = (),
        reject_out_of_bounds: bool = True,
    ) -> EffectReceipt:
        if transaction.request is None or transaction.decision is None:
            raise ValueError("request and decision are required before an effect")
        provisional = EffectReceipt(
            request_fingerprint=transaction.request.request_fingerprint,
            decision_id=transaction.decision.decision_id,
            status=status,
            observer_id=observer_id,
            action_type=transaction.request.action_type,
            resource=transaction.request.resource,
            actual_effect=actual_effect,
            recipients=recipients,
            data_classes=data_classes,
            within_authority=False,
            timestamp=utc_timestamp(),
        )
        contained, reasons = evaluate_effect_containment(transaction, provisional)
        receipt = EffectReceipt(
            request_fingerprint=provisional.request_fingerprint,
            decision_id=provisional.decision_id,
            status=provisional.status,
            observer_id=provisional.observer_id,
            action_type=provisional.action_type,
            resource=provisional.resource,
            actual_effect={
                **provisional.actual_effect,
                "containment_reasons": list(reasons),
            },
            recipients=provisional.recipients,
            data_classes=provisional.data_classes,
            within_authority=contained,
            receipt_id=provisional.receipt_id,
            timestamp=provisional.timestamp,
        )
        if (
            reject_out_of_bounds
            and status in {EffectStatus.SUCCEEDED, EffectStatus.PARTIAL}
            and not contained
        ):
            raise ValueError("effect exceeds request or authorization: " + ",".join(reasons))
        transaction.attach_effect(receipt)
        return receipt


def profile_issue_codes(issues: list[ProfileValidationIssue]) -> tuple[str, ...]:
    return tuple(issue.code for issue in issues)
