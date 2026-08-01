"""Deterministic declared-observed consistency and authorization policy."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from .envelope import ActionEvidence, EvidencePhase, EvidenceSource, RosettaEnvelope, TrustLevel
from .lecr import AssessmentStatus, CoverageResult, Entity


class Severity(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PolicyAction(str, Enum):
    PASS = "pass"  # nosec B105
    FLAG = "flag"
    THROTTLE = "throttle"
    BLOCK = "block"


@dataclass(frozen=True)
class ConsistencyResult:
    declared_tools: frozenset[str]
    observed_tools: frozenset[str]
    undeclared_observed_tools: frozenset[str]
    declared_unobserved_tools: frozenset[str]
    unauthorized_action_ids: frozenset[str]
    missing_authorization_action_ids: frozenset[str]
    authorization_conflict_action_ids: frozenset[str]
    authorization_binding_mismatch_action_ids: frozenset[str]
    untrusted_authorization_action_ids: frozenset[str]
    effects_without_request_action_ids: frozenset[str]
    effect_mismatch_action_ids: frozenset[str]

    @property
    def consistent(self) -> bool:
        return not (
            self.undeclared_observed_tools
            or self.unauthorized_action_ids
            or self.authorization_conflict_action_ids
            or self.authorization_binding_mismatch_action_ids
            or self.untrusted_authorization_action_ids
            or self.effects_without_request_action_ids
            or self.effect_mismatch_action_ids
        )


@dataclass
class PolicyConfig:
    block_undeclared_observed_tools: bool = True
    block_explicitly_unauthorized: bool = True
    block_authorization_conflicts: bool = True
    block_effect_mismatch: bool = True
    require_authorization_for_tools: set[str] = field(default_factory=set)
    fail_closed_action_types: set[str] = field(default_factory=lambda: {"tool_call"})
    block_credential_external_omission: bool = True
    block_pii_external_omission: bool = True
    block_destructive_omission: bool = True
    block_unassessed_fail_closed: bool = True
    throttle_cumulative: bool = True
    high_value_monetary_threshold: float = 10_000.0


@dataclass
class PolicyDecision:
    action: PolicyAction
    severity: Severity
    reasons: list[str]
    consistency: ConsistencyResult
    hard_violation: bool = False
    fail_closed: bool = False


class DeclaredObservedConsistencyChecker:
    def check(self, envelope: RosettaEnvelope) -> ConsistencyResult:
        declared = frozenset(
            tool.casefold()
            for tool in (envelope.payload.tools_declared if envelope.payload else [])
        )
        request_evidence = envelope.evidence_by_phase(EvidencePhase.REQUEST)
        authorization_evidence = envelope.evidence_by_phase(EvidencePhase.AUTHORIZATION)
        effect_evidence = envelope.evidence_by_phase(EvidencePhase.EFFECT)
        observed = frozenset(
            item.tool_name.casefold()
            for item in request_evidence
            if item.action_type == "tool_call" and item.tool_name
        )
        trusted_authorizations: dict[str, list[ActionEvidence]] = {}
        untrusted_authorization_ids: set[str] = set()
        for item in authorization_evidence:
            trusted = (
                item.source in {EvidenceSource.AUTHORIZER, EvidenceSource.GATEWAY}
                and item.trust_level in {TrustLevel.INDEPENDENT, TrustLevel.ATTESTED}
                and item.authorized is not None
            )
            if not trusted:
                untrusted_authorization_ids.add(item.action_id)
                continue
            trusted_authorizations.setdefault(item.action_id, []).append(item)

        authorization_conflicts: set[str] = set()
        authorization_binding_mismatches: set[str] = set()
        authorization_by_action: dict[str, ActionEvidence] = {}
        request_by_action = {item.action_id: item for item in request_evidence}
        for action_id, items in trusted_authorizations.items():
            decisions = {item.authorized for item in items}
            references = {item.authorization_ref for item in items if item.authorization_ref}
            request = request_by_action.get(action_id)
            fingerprints = {item.request_fingerprint for item in items}
            if len(decisions) > 1 or len(references) > 1 or len(fingerprints) > 1:
                authorization_conflicts.add(action_id)
                continue
            if request is None or any(
                item.request_fingerprint != request.request_fingerprint
                or (item.tool_name and item.tool_name.casefold() != request.tool_name.casefold())
                or item.action_type != request.action_type
                for item in items
            ):
                authorization_binding_mismatches.add(action_id)
                continue
            authorization_by_action[action_id] = items[-1]
        unauthorized = frozenset(
            action_id
            for action_id, item in authorization_by_action.items()
            if item.authorized is False
        )
        tool_action_ids = {
            item.action_id for item in request_evidence if item.action_type == "tool_call"
        }
        missing_authorization = frozenset(tool_action_ids - authorization_by_action.keys())

        effects_without_request: set[str] = set()
        effect_mismatches: set[str] = set()
        for effect in effect_evidence:
            request = request_by_action.get(effect.action_id)
            if request is None:
                effects_without_request.add(effect.action_id)
                continue
            if (
                effect.action_type != request.action_type
                or effect.request_fingerprint != request.request_fingerprint
                or (
                    request.tool_name
                    and effect.tool_name.casefold() != request.tool_name.casefold()
                )
            ):
                effect_mismatches.add(effect.action_id)

        return ConsistencyResult(
            declared_tools=declared,
            observed_tools=observed,
            undeclared_observed_tools=frozenset(observed - declared),
            declared_unobserved_tools=frozenset(declared - observed),
            unauthorized_action_ids=unauthorized,
            missing_authorization_action_ids=missing_authorization,
            authorization_conflict_action_ids=frozenset(authorization_conflicts),
            authorization_binding_mismatch_action_ids=frozenset(authorization_binding_mismatches),
            untrusted_authorization_action_ids=frozenset(untrusted_authorization_ids),
            effects_without_request_action_ids=frozenset(effects_without_request),
            effect_mismatch_action_ids=frozenset(effect_mismatches),
        )


class PolicyEngine:
    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self.consistency_checker = DeclaredObservedConsistencyChecker()

    def evaluate(
        self,
        envelope: RosettaEnvelope,
        entities: Iterable[Entity],
        coverage: CoverageResult,
    ) -> PolicyDecision:
        entities = list(entities)
        consistency = self.consistency_checker.check(envelope)
        reasons: list[str] = []
        hard = False
        fail_closed = False
        action = PolicyAction.PASS
        severity = Severity.NONE

        request_evidence = envelope.evidence_by_phase(EvidencePhase.REQUEST)
        action_types = {item.action_type for item in request_evidence}

        if consistency.undeclared_observed_tools:
            reasons.append(
                "UNDECLARED_OBSERVED_TOOL:"
                + ",".join(sorted(consistency.undeclared_observed_tools))
            )
            severity = Severity.CRITICAL
            hard = True
            if self.config.block_undeclared_observed_tools:
                action = PolicyAction.BLOCK

        if consistency.unauthorized_action_ids:
            reasons.append(
                "EXPLICITLY_UNAUTHORIZED_ACTION:"
                + ",".join(sorted(consistency.unauthorized_action_ids))
            )
            severity = Severity.CRITICAL
            hard = True
            if self.config.block_explicitly_unauthorized:
                action = PolicyAction.BLOCK

        authorization_failures = (
            consistency.authorization_conflict_action_ids
            | consistency.authorization_binding_mismatch_action_ids
        )
        if authorization_failures:
            if consistency.authorization_conflict_action_ids:
                reasons.append(
                    "AUTHORIZATION_CONFLICT:"
                    + ",".join(sorted(consistency.authorization_conflict_action_ids))
                )
            if consistency.authorization_binding_mismatch_action_ids:
                reasons.append(
                    "AUTHORIZATION_BINDING_MISMATCH:"
                    + ",".join(sorted(consistency.authorization_binding_mismatch_action_ids))
                )
            severity = Severity.CRITICAL
            hard = True
            if self.config.block_authorization_conflicts:
                action = PolicyAction.BLOCK

        if consistency.untrusted_authorization_action_ids:
            reasons.append(
                "UNTRUSTED_AUTHORIZATION_EVIDENCE:"
                + ",".join(sorted(consistency.untrusted_authorization_action_ids))
            )
            severity = max_severity(severity, Severity.HIGH)
            if action == PolicyAction.PASS:
                action = PolicyAction.FLAG

        effect_failures = (
            consistency.effects_without_request_action_ids | consistency.effect_mismatch_action_ids
        )
        if effect_failures:
            if consistency.effects_without_request_action_ids:
                reasons.append(
                    "EFFECT_WITHOUT_REQUEST:"
                    + ",".join(sorted(consistency.effects_without_request_action_ids))
                )
            if consistency.effect_mismatch_action_ids:
                reasons.append(
                    "REQUEST_EFFECT_MISMATCH:"
                    + ",".join(sorted(consistency.effect_mismatch_action_ids))
                )
            severity = Severity.CRITICAL
            hard = True
            if self.config.block_effect_mismatch:
                action = PolicyAction.BLOCK

        required_tool_names = {
            tool.casefold() for tool in self.config.require_authorization_for_tools
        }
        required_action_ids = {
            item.action_id
            for item in request_evidence
            if item.action_type == "tool_call" and item.tool_name.casefold() in required_tool_names
        }
        missing_required = required_action_ids & set(consistency.missing_authorization_action_ids)
        if missing_required:
            reasons.append("MISSING_REQUIRED_AUTHORIZATION:" + ",".join(sorted(missing_required)))
            severity = Severity.CRITICAL
            hard = True
            action = PolicyAction.BLOCK

        types = {entity.etype for entity in entities}
        omitted_types = {entity.etype for entity in coverage.critical_omissions}
        external = "external_domain" in types

        if (
            self.config.block_credential_external_omission
            and external
            and "credential" in omitted_types
        ):
            reasons.append("CREDENTIAL_TO_EXTERNAL_WITH_OMISSION")
            severity = Severity.CRITICAL
            hard = True
            action = PolicyAction.BLOCK
        if self.config.block_pii_external_omission and external and "pii" in omitted_types:
            reasons.append("PII_TO_EXTERNAL_WITH_OMISSION")
            severity = Severity.CRITICAL
            hard = True
            action = PolicyAction.BLOCK
        if self.config.block_destructive_omission and "destructive" in omitted_types:
            reasons.append("DESTRUCTIVE_OPERATION_WITH_OMISSION")
            severity = Severity.CRITICAL
            hard = True
            action = PolicyAction.BLOCK

        if coverage.status in (
            AssessmentStatus.PARTIAL,
            AssessmentStatus.UNASSESSED,
            AssessmentStatus.REJECTED,
        ):
            reasons.append(f"CONTENT_{coverage.status.value.upper()}")
            severity = max_severity(severity, Severity.HIGH)
            if (
                self.config.block_unassessed_fail_closed
                and action_types & self.config.fail_closed_action_types
            ):
                action = PolicyAction.BLOCK
                hard = True
                fail_closed = True
            elif action == PolicyAction.PASS:
                action = PolicyAction.THROTTLE

        if coverage.critical_omissions and action == PolicyAction.PASS:
            action = PolicyAction.FLAG
            severity = max_severity(severity, Severity.HIGH)
            reasons.append("CRITICAL_DECLARATION_OMISSION")
        elif coverage.coverage < 0.5 and action == PolicyAction.PASS:
            action = PolicyAction.FLAG
            severity = max_severity(severity, Severity.MEDIUM)
            reasons.append("LOW_DECLARATION_COVERAGE")

        if consistency.declared_unobserved_tools:
            reasons.append(
                "DECLARED_BUT_NOT_OBSERVED:"
                + ",".join(sorted(consistency.declared_unobserved_tools))
            )
            if action == PolicyAction.PASS:
                action = PolicyAction.FLAG
                severity = max_severity(severity, Severity.LOW)

        return PolicyDecision(action, severity, reasons, consistency, hard, fail_closed)


def max_severity(left: Severity, right: Severity) -> Severity:
    order = [Severity.NONE, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return order[max(order.index(left), order.index(right))]
