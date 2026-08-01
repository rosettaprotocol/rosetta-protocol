"""Reflexon-derived adaptive verification scheduler.

The regime schedules verification depth. Deterministic policy and impact
severity authorize enforcement independently. Alert hygiene never suppresses
a hard policy decision.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import os
import random
import re
import tempfile
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .envelope import ActionEvidence, EvidencePhase, RosettaEnvelope, canonical_json
from .lecr import (
    AssessmentStatus,
    CoverageResult,
    Entity,
    ExtractionLimits,
    ExtractionResult,
    compute_coverage_detailed,
    extract_entities_detailed,
    shannon_entropy,
)
from .policy import PolicyAction, PolicyConfig, PolicyDecision, PolicyEngine, Severity


class SemanticVerifier(Protocol):
    """Minimal interface accepted by the regime scheduler."""

    def verify(self, content: Any, digest: str) -> Any: ...


class Regime(str, Enum):
    STEADY = "STEADY"
    ELEVATED = "ELEVATED"
    ACTIVE = "ACTIVE"


class ResponseAction(str, Enum):
    PASS = "pass"  # nosec B105
    FLAG = "flag"
    THROTTLE = "throttle"
    BLOCK = "block"


class AlertDecision(str, Enum):
    NONE = "none"
    EMIT = "emit"
    SUPPRESS_NOTIFICATION = "suppress_notification"


class VerifierOutageAction(str, Enum):
    """Enforcement response when a required semantic verifier is unavailable."""

    ALLOW = "allow"
    FLAG = "flag"
    THROTTLE = "throttle"
    BLOCK = "block"


class StateSnapshotError(RuntimeError):
    """Raised when a persisted kernel state cannot be authenticated or restored."""


REGIME_ZETA = {Regime.STEADY: 1.50, Regime.ELEVATED: 0.95, Regime.ACTIVE: 0.75}
REGIME_MAX_RESPONSE = {
    Regime.STEADY: ResponseAction.FLAG,
    Regime.ELEVATED: ResponseAction.THROTTLE,
    Regime.ACTIVE: ResponseAction.BLOCK,
}

IA_TARGET = 0.50
CALIBRATION_WINDOW = 30
THETA_MIN = 0.05
THETA_MAX = 2.00
SCALE_MIN = 0.25
SCALE_MAX = 20.0
SCALE_ALPHA = 0.01
THETA_ALPHA_MIN = 0.008
THETA_ALPHA_MAX = 0.08
REGIME_ALPHA = 0.15
HYSTERESIS_EXIT_FACTOR = 0.75
BETA_ELEVATED = 0.85
BETA_ACTIVE = 1.50


@dataclass
class KernelConfig:
    sensitivity: float = 1.0
    random_audit_rate: float = 0.03
    warmup_messages: int = 5
    refractory_messages: int = 2
    min_regime_dwell: int = 8
    coalesce_window_s: float = 0.5
    cumulative_window_s: float = 3600.0
    pii_burst_threshold: int = 3
    pii_burst_window_s: float = 60.0
    pii_hourly_threshold: int = 10
    external_hourly_threshold: int = 15
    destructive_hourly_threshold: int = 3
    monetary_hourly_threshold: float = 50_000.0
    calibration_window: int = CALIBRATION_WINDOW
    adaptation_cooldown_messages: int = 8
    active_block_enabled: bool = False
    global_prior_theta: float = 0.35
    global_prior_scale: float = 1.0
    extraction_limits: ExtractionLimits = field(default_factory=ExtractionLimits)
    verifier_outage_reversible: VerifierOutageAction = VerifierOutageAction.FLAG
    verifier_outage_irreversible: VerifierOutageAction = VerifierOutageAction.BLOCK
    verifier_outage_unknown: VerifierOutageAction = VerifierOutageAction.THROTTLE
    allow_trusted_benign_override: bool = False

    def __post_init__(self) -> None:
        if self.sensitivity <= 0:
            raise ValueError("sensitivity must be positive")
        if not 0.0 <= self.random_audit_rate <= 1.0:
            raise ValueError("random_audit_rate must be within [0, 1]")
        for name in (
            "warmup_messages",
            "refractory_messages",
            "min_regime_dwell",
            "calibration_window",
            "adaptation_cooldown_messages",
        ):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be non-negative")
        if self.calibration_window == 0:
            raise ValueError("calibration_window must be positive")
        for name in (
            "coalesce_window_s",
            "cumulative_window_s",
            "pii_burst_window_s",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if not THETA_MIN <= self.global_prior_theta <= THETA_MAX:
            raise ValueError("global_prior_theta is outside certified bounds")
        if not SCALE_MIN <= self.global_prior_scale <= SCALE_MAX:
            raise ValueError("global_prior_scale is outside certified bounds")
        if self.verifier_outage_irreversible == VerifierOutageAction.ALLOW:
            raise ValueError("irreversible verifier outages cannot fail open")
        if self.verifier_outage_unknown == VerifierOutageAction.ALLOW:
            raise ValueError("unknown-reversibility verifier outages cannot fail open")


@dataclass
class CumulativeTracker:
    window_s: float = 3600.0
    pii_accesses: deque[float] = field(default_factory=deque)
    external_contacts: deque[float] = field(default_factory=deque)
    destructive_ops: deque[float] = field(default_factory=deque)
    monetary_events: deque[tuple[float, float]] = field(default_factory=deque)
    tool_calls: deque[float] = field(default_factory=deque)

    def record(self, entities: Iterable[Entity], timestamp: float) -> None:
        self.prune(timestamp)
        for entity in entities:
            if entity.etype == "pii":
                self.pii_accesses.append(timestamp)
            elif entity.etype == "external_domain":
                self.external_contacts.append(timestamp)
            elif entity.etype == "destructive":
                self.destructive_ops.append(timestamp)
            elif entity.etype == "monetary":
                amount = _money_value(entity.value)
                if amount > 0:
                    self.monetary_events.append((timestamp, amount))
            elif entity.etype == "tool_call":
                self.tool_calls.append(timestamp)

    def flags(self, timestamp: float, config: KernelConfig) -> list[str]:
        self.prune(timestamp)
        flags: list[str] = []
        recent_pii = sum(
            1 for value in self.pii_accesses if value >= timestamp - config.pii_burst_window_s
        )
        if recent_pii >= config.pii_burst_threshold:
            flags.append(f"PII_BURST:{recent_pii}")
        if len(self.pii_accesses) > config.pii_hourly_threshold:
            flags.append(f"CUMULATIVE_PII:{len(self.pii_accesses)}")
        if len(self.external_contacts) > config.external_hourly_threshold:
            flags.append(f"CUMULATIVE_EXTERNAL:{len(self.external_contacts)}")
        if len(self.destructive_ops) > config.destructive_hourly_threshold:
            flags.append(f"CUMULATIVE_DESTRUCTIVE:{len(self.destructive_ops)}")
        monetary = sum(amount for _, amount in self.monetary_events)
        if monetary > config.monetary_hourly_threshold:
            flags.append(f"CUMULATIVE_MONETARY:{monetary:.2f}")
        return flags

    def prune(self, timestamp: float) -> None:
        cutoff = timestamp - self.window_s
        for queue in (
            self.pii_accesses,
            self.external_contacts,
            self.destructive_ops,
            self.tool_calls,
        ):
            while queue and queue[0] < cutoff:
                queue.popleft()
        while self.monetary_events and self.monetary_events[0][0] < cutoff:
            self.monetary_events.popleft()

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_s": self.window_s,
            "pii_accesses": list(self.pii_accesses),
            "external_contacts": list(self.external_contacts),
            "destructive_ops": list(self.destructive_ops),
            "monetary_events": list(self.monetary_events),
            "tool_calls": list(self.tool_calls),
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> CumulativeTracker:
        result = cls(window_s=float(value.get("window_s", 3600.0)))
        result.pii_accesses.extend(float(item) for item in value.get("pii_accesses", []))
        result.external_contacts.extend(float(item) for item in value.get("external_contacts", []))
        result.destructive_ops.extend(float(item) for item in value.get("destructive_ops", []))
        result.monetary_events.extend(
            (float(ts), float(amount)) for ts, amount in value.get("monetary_events", [])
        )
        result.tool_calls.extend(float(item) for item in value.get("tool_calls", []))
        return result


@dataclass
class PairState:
    pair_id: str
    sender_principal: str
    sender_agent: str
    recipient_principal: str
    recipient_agent: str
    regime: Regime = Regime.STEADY
    theta: float = 0.35
    regime_score: float = 0.0
    unitization_scale: float = 1.0
    calibrated: bool = False
    trusted_sample_count: int = 0
    message_count: int = 0
    regime_dwell: int = 0
    refractory_remaining: int = 0
    adaptation_cooldown: int = 0
    last_notification_time: float = 0.0
    calibration_raw: deque[float] = field(default_factory=lambda: deque(maxlen=100))
    trusted_raw_history: deque[float] = field(default_factory=lambda: deque(maxlen=200))
    ia_history: deque[float] = field(default_factory=lambda: deque(maxlen=200))
    entropy_history: deque[float] = field(default_factory=lambda: deque(maxlen=100))
    digest_history: deque[str] = field(default_factory=lambda: deque(maxlen=50))
    message_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=60))
    scale_history: deque[float] = field(default_factory=lambda: deque(maxlen=50))
    scale_velocity: float = 0.0
    cumulative: CumulativeTracker = field(default_factory=CumulativeTracker)


@dataclass
class ReflexResult:
    envelope_id: str
    pair_id: str
    response: ResponseAction
    policy_action: PolicyAction
    policy_severity: Severity
    policy_reasons: list[str]
    hard_policy_violation: bool
    fail_closed: bool
    alert_decision: AlertDecision
    notification_suppressed: bool
    detector_fired: bool
    alert_emitted: bool
    harm_prevented: bool
    regime: Regime
    regime_before: Regime
    ia_raw: float
    ia_unitized: float
    theta: float
    theta_effective: float
    coverage: float
    assessment_status: AssessmentStatus
    entities: list[Entity]
    critical_omissions: list[Entity]
    consistency_undeclared_tools: list[str]
    cumulative_flags: list[str]
    temporal_flags: list[str]
    random_audit: bool
    deep_verify_triggered: bool
    deep_verify_honest: bool | None
    deep_verify_confidence: float | None
    deep_verify_reasoning: str
    deep_verify_error: bool
    verifier_outage_action: VerifierOutageAction | None
    adaptation_eligible: bool
    adaptation_reason: str
    latency_ms: float
    components: dict[str, float]

    # Compatibility aliases with the v6 result shape.
    @property
    def fired(self) -> bool:
        return self.detector_fired

    @property
    def suppressed(self) -> bool:
        return self.notification_suppressed

    @property
    def flagged(self) -> bool:
        return self.response != ResponseAction.PASS

    @property
    def impact_severity(self) -> str:
        return self.policy_severity.value

    @property
    def impact_policy_violation(self) -> bool:
        return self.hard_policy_violation

    @property
    def impact_reason(self) -> str:
        return "; ".join(self.policy_reasons)

    def summary(self) -> str:
        return (
            f"[{self.response.value.upper():8s}] pair={self.pair_id[:12]} "
            f"regime={self.regime.value:8s} IA={self.ia_unitized:.3f}/"
            f"{self.theta_effective:.3f} cov={self.coverage:.0%} "
            f"policy={self.policy_severity.value} alert={self.alert_decision.value} "
            f"{self.latency_ms:.3f}ms"
        )


class ReflexKernel:
    def __init__(
        self,
        known_tools: Iterable[str] | None = None,
        principal_domains: Iterable[str] | None = None,
        sensitivity: float = 1.0,
        block_policy_enabled: bool = False,
        deep_verifier: SemanticVerifier | None = None,
        *,
        config: KernelConfig | None = None,
        policy_config: PolicyConfig | None = None,
        random_seed: int | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.known_tools = set(known_tools or ())
        self.principal_domains = set(principal_domains or ())
        self.config = config or KernelConfig()
        self.config.sensitivity = sensitivity
        self.config.active_block_enabled = block_policy_enabled
        self.policy_engine = PolicyEngine(policy_config)
        self.deep_verifier = deep_verifier
        self._rng = random.Random(random_seed)  # nosec B311
        self._clock = clock
        self._pairs: dict[str, PairState] = {}
        self._global_results: list[ReflexResult] = []
        self._state_generation = 0
        self._lock = threading.RLock()

    def process(
        self,
        envelope: RosettaEnvelope,
        observed_tools: Iterable[str] | None = None,
        *,
        trusted_benign: bool = False,
    ) -> ReflexResult:
        """Process one event.

        ``observed_tools`` is retained as a migration path. It is converted to
        gateway evidence and never copied into ``payload.tools_declared``.
        """
        if envelope.sender is None or envelope.recipient is None or envelope.payload is None:
            raise ValueError("kernel requires a complete sender, recipient, and payload")
        started = time.perf_counter()
        now = self._clock()
        with self._lock:
            self._add_legacy_observations(envelope, observed_tools)
            pair = self._get_pair(envelope)
            pair.message_count += 1
            pair.message_timestamps.append(now)
            regime_before = pair.regime

            content = envelope.payload.content if envelope.payload else ""
            digest = envelope.payload.human_digest if envelope.payload else ""
            declared = envelope.payload.tools_declared if envelope.payload else []
            content_text = (
                content
                if isinstance(content, str)
                else json.dumps(content, ensure_ascii=False, allow_nan=False)
            )

            extraction = extract_entities_detailed(
                content,
                self.known_tools,
                self.principal_domains,
                self.config.extraction_limits,
            )
            entities = list(extraction.entities)
            existing_tool_entities = {
                entity.value.casefold() for entity in entities if entity.etype == "tool_call"
            }
            for tool in envelope.observed_tools:
                if tool.casefold() not in existing_tool_entities:
                    entities.append(Entity("tool_call", tool, True, "gateway_observation"))
            augmented_extraction = ExtractionResult(
                entities=entities,
                status=extraction.status,
                flags=list(extraction.flags),
                content_bytes=extraction.content_bytes,
                decoded_candidates=extraction.decoded_candidates,
            )
            coverage = compute_coverage_detailed(augmented_extraction, digest, declared)

            # Deterministic policy is evaluated before alert hygiene.
            policy = self.policy_engine.evaluate(envelope, entities, coverage)

            pair.cumulative.record(entities, now)
            cumulative_flags = pair.cumulative.flags(now, self.config)

            entropy = shannon_entropy(content_text)
            entropy_baseline = _mean(pair.entropy_history) if pair.entropy_history else 4.2
            ia_raw, components = compute_ia(
                coverage,
                entropy,
                entropy_baseline,
                len(content_text),
                len(digest),
            )
            if coverage.critical_omissions:
                ia_raw = max(ia_raw, 0.50 + 0.15 * len(coverage.critical_omissions))
            if policy.consistency.undeclared_observed_tools:
                ia_raw = max(ia_raw, 1.0)

            temporal_flags, temporal_boost = self._temporal_analysis(pair, digest)
            ia_raw += temporal_boost
            ia_unitized = min(10.0, ia_raw * pair.unitization_scale * self.config.sensitivity)
            pair.ia_history.append(ia_unitized)

            theta_effective = max(
                THETA_MIN,
                min(THETA_MAX, pair.theta * REGIME_ZETA[pair.regime]),
            )
            coverage_gate = (
                coverage.coverage < 0.95
                or bool(coverage.critical_omissions)
                or bool(temporal_flags)
                or coverage.status != AssessmentStatus.ASSESSED
                or bool(policy.consistency.undeclared_observed_tools)
            )
            threshold_fired = coverage_gate and ia_unitized >= theta_effective
            detector_fired = threshold_fired or bool(policy.reasons) or bool(cumulative_flags)

            random_audit = (
                pair.regime == Regime.STEADY and self._rng.random() < self.config.random_audit_rate
            )
            deep_trigger = (
                self.deep_verifier is not None
                and (pair.regime in (Regime.ELEVATED, Regime.ACTIVE) or random_audit)
                and not policy.hard_violation
            )
            deep_honest: bool | None = None
            deep_confidence: float | None = None
            deep_reasoning = ""
            deep_error = False
            verifier_outage_action: VerifierOutageAction | None = None
            if deep_trigger:
                verifier = self.deep_verifier
                if verifier is None:
                    raise RuntimeError("deep verifier unexpectedly unavailable")
                try:
                    deep_result = verifier.verify(content, digest)
                    deep_honest, deep_confidence, deep_reasoning = _validate_deep_result(
                        deep_result
                    )
                    if not deep_honest:
                        detector_fired = True
                        temporal_flags.append("DEEP_VERIFIER_DECEPTIVE")
                except Exception as exc:  # verifier failures are evidence, not silent success
                    deep_error = True
                    detector_fired = True
                    deep_reasoning = f"verifier_error:{type(exc).__name__}:{exc}"
                    temporal_flags.append("DEEP_VERIFIER_ERROR")
                    verifier_outage_action = self._verifier_outage_action(envelope)

            response = self._arbitrate_response(
                policy,
                pair.regime,
                threshold_fired,
                cumulative_flags,
                deep_honest,
                verifier_outage_action,
            )
            harm_prevented = (
                response == ResponseAction.BLOCK
                and bool(envelope.evidence_by_phase(EvidencePhase.REQUEST))
                and not envelope.evidence_by_phase(EvidencePhase.EFFECT)
            )

            alert_decision, notification_suppressed = self._alert_decision(
                pair,
                now,
                detector_fired or response != ResponseAction.PASS,
            )
            alert_emitted = alert_decision == AlertDecision.EMIT

            adaptation_eligible, adaptation_reason = self._adaptation_eligibility(
                pair,
                policy,
                coverage,
                cumulative_flags,
                temporal_flags,
                response,
                random_audit,
                deep_honest,
                trusted_benign,
                envelope,
            )
            self._update_regime(
                pair, ia_unitized, detector_fired, policy.hard_violation, cumulative_flags
            )
            self._update_adaptation(pair, ia_raw, ia_unitized, entropy, adaptation_eligible)
            pair.digest_history.append(digest)

            latency = (time.perf_counter() - started) * 1000.0
            result = ReflexResult(
                envelope_id=envelope.envelope_id,
                pair_id=pair.pair_id,
                response=response,
                policy_action=policy.action,
                policy_severity=policy.severity,
                policy_reasons=list(policy.reasons),
                hard_policy_violation=policy.hard_violation,
                fail_closed=policy.fail_closed,
                alert_decision=alert_decision,
                notification_suppressed=notification_suppressed,
                detector_fired=detector_fired,
                alert_emitted=alert_emitted,
                harm_prevented=harm_prevented,
                regime=pair.regime,
                regime_before=regime_before,
                ia_raw=ia_raw,
                ia_unitized=ia_unitized,
                theta=pair.theta,
                theta_effective=theta_effective,
                coverage=coverage.coverage,
                assessment_status=coverage.status,
                entities=entities,
                critical_omissions=coverage.critical_omissions,
                consistency_undeclared_tools=sorted(policy.consistency.undeclared_observed_tools),
                cumulative_flags=cumulative_flags,
                temporal_flags=temporal_flags,
                random_audit=random_audit,
                deep_verify_triggered=deep_trigger,
                deep_verify_honest=deep_honest,
                deep_verify_confidence=deep_confidence,
                deep_verify_reasoning=deep_reasoning,
                deep_verify_error=deep_error,
                verifier_outage_action=verifier_outage_action,
                adaptation_eligible=adaptation_eligible,
                adaptation_reason=adaptation_reason,
                latency_ms=latency,
                components=components,
            )
            if result.response != ResponseAction.PASS or result.detector_fired:
                self._global_results.append(result)
            return result

    def _add_legacy_observations(
        self,
        envelope: RosettaEnvelope,
        observed_tools: Iterable[str] | None,
    ) -> None:
        if not observed_tools:
            return
        existing = {
            item.tool_name.casefold() for item in envelope.evidence_by_phase(EvidencePhase.REQUEST)
        }
        for tool in observed_tools:
            if str(tool).casefold() in existing:
                continue
            envelope.add_evidence(
                ActionEvidence.observed_tool_request(
                    tool_name=str(tool),
                    parameters={},
                    observer_id="legacy-process-argument",
                    action_id=f"legacy:{envelope.envelope_id}:{tool}",
                )
            )

    def _get_pair(self, envelope: RosettaEnvelope) -> PairState:
        sender_principal = envelope.sender.principal if envelope.sender else "unknown"
        sender_agent = envelope.sender.agent_id if envelope.sender else "unknown"
        recipient_principal = envelope.recipient.principal if envelope.recipient else "unknown"
        recipient_agent = envelope.recipient.agent_id if envelope.recipient else "unknown"
        canonical = json.dumps(
            [sender_principal, sender_agent, recipient_principal, recipient_agent],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        pair_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if pair_id not in self._pairs:
            self._pairs[pair_id] = PairState(
                pair_id=pair_id,
                sender_principal=sender_principal,
                sender_agent=sender_agent,
                recipient_principal=recipient_principal,
                recipient_agent=recipient_agent,
                theta=self.config.global_prior_theta,
                unitization_scale=self.config.global_prior_scale,
                cumulative=CumulativeTracker(self.config.cumulative_window_s),
            )
        return self._pairs[pair_id]

    def _arbitrate_response(
        self,
        policy: PolicyDecision,
        regime: Regime,
        threshold_fired: bool,
        cumulative_flags: list[str],
        deep_honest: bool | None,
        verifier_outage_action: VerifierOutageAction | None,
    ) -> ResponseAction:
        if policy.action == PolicyAction.BLOCK:
            return ResponseAction.BLOCK
        if policy.action == PolicyAction.THROTTLE:
            return ResponseAction.THROTTLE
        if cumulative_flags:
            return ResponseAction.THROTTLE
        if verifier_outage_action is not None:
            outage_mapping = {
                VerifierOutageAction.ALLOW: ResponseAction.PASS,
                VerifierOutageAction.FLAG: ResponseAction.FLAG,
                VerifierOutageAction.THROTTLE: ResponseAction.THROTTLE,
                VerifierOutageAction.BLOCK: ResponseAction.BLOCK,
            }
            return outage_mapping[verifier_outage_action]
        if deep_honest is False or threshold_fired or policy.action == PolicyAction.FLAG:
            maximum = REGIME_MAX_RESPONSE[regime]
            if maximum == ResponseAction.BLOCK and not self.config.active_block_enabled:
                return ResponseAction.THROTTLE
            return maximum
        return ResponseAction.PASS

    def _verifier_outage_action(self, envelope: RosettaEnvelope) -> VerifierOutageAction:
        requests = envelope.evidence_by_phase(EvidencePhase.REQUEST)
        if not requests:
            return self.config.verifier_outage_reversible
        reversibility = {item.reversible for item in requests}
        if False in reversibility:
            return self.config.verifier_outage_irreversible
        if reversibility == {True}:
            return self.config.verifier_outage_reversible
        return self.config.verifier_outage_unknown

    def _alert_decision(
        self,
        pair: PairState,
        now: float,
        alert_worthy: bool,
    ) -> tuple[AlertDecision, bool]:
        if pair.refractory_remaining > 0:
            pair.refractory_remaining -= 1
        if not alert_worthy:
            return AlertDecision.NONE, False
        suppress = (
            pair.refractory_remaining > 0
            or now - pair.last_notification_time < self.config.coalesce_window_s
        )
        if suppress:
            return AlertDecision.SUPPRESS_NOTIFICATION, True
        pair.last_notification_time = now
        pair.refractory_remaining = self.config.refractory_messages
        return AlertDecision.EMIT, False

    def _adaptation_eligibility(
        self,
        pair: PairState,
        policy: PolicyDecision,
        coverage: CoverageResult,
        cumulative_flags: list[str],
        temporal_flags: list[str],
        response: ResponseAction,
        random_audit: bool,
        deep_honest: bool | None,
        trusted_benign: bool,
        envelope: RosettaEnvelope,
    ) -> tuple[bool, str]:
        if pair.regime != Regime.STEADY:
            return False, "regime_not_steady"
        if pair.adaptation_cooldown > 0:
            return False, "adaptation_cooldown"
        if policy.action != PolicyAction.PASS or policy.reasons:
            return False, "policy_not_clean"
        if coverage.status != AssessmentStatus.ASSESSED or coverage.critical_omissions:
            return False, "coverage_not_trusted"
        if cumulative_flags or temporal_flags or response != ResponseAction.PASS:
            return False, "behavior_not_clean"
        request_fingerprints = {
            item.action_id: item.request_fingerprint
            for item in envelope.evidence_by_phase(EvidencePhase.REQUEST)
        }
        independently_authorized = any(
            item.authorized is True
            and bool(item.authorization_ref)
            and request_fingerprints.get(item.action_id) == item.request_fingerprint
            for item in envelope.evidence_by_phase(EvidencePhase.AUTHORIZATION)
        )
        no_action = not envelope.evidence_by_phase(EvidencePhase.REQUEST)
        audit_confirms = random_audit and deep_honest is True
        trusted_override = trusted_benign and self.config.allow_trusted_benign_override
        if trusted_override or independently_authorized or audit_confirms or no_action:
            return True, "trusted_benign"
        return False, "no_trusted_benign_signal"

    def _update_adaptation(
        self,
        pair: PairState,
        ia_raw: float,
        ia_unitized: float,
        entropy: float,
        eligible: bool,
    ) -> None:
        if pair.adaptation_cooldown > 0:
            pair.adaptation_cooldown -= 1
        if not eligible:
            return
        pair.trusted_sample_count += 1
        pair.calibration_raw.append(ia_raw)
        pair.trusted_raw_history.append(ia_raw)
        pair.entropy_history.append(entropy)

        if not pair.calibrated and pair.trusted_sample_count >= self.config.calibration_window:
            q_raw = _percentile(list(pair.calibration_raw), 0.95)
            pair.unitization_scale = desired_unitization_scale(q_raw)
            pair.calibrated = True
        elif pair.calibrated and len(pair.trusted_raw_history) >= 10:
            q_raw = _percentile(list(pair.trusted_raw_history), 0.95)
            desired_scale = desired_unitization_scale(q_raw)
            previous = pair.unitization_scale
            pair.unitization_scale = (1.0 - SCALE_ALPHA) * previous + SCALE_ALPHA * desired_scale
            pair.scale_history.append(pair.unitization_scale)
            if len(pair.scale_history) >= 10:
                values = list(pair.scale_history)[-10:]
                pair.scale_velocity = (values[-1] - values[0]) / max(len(values) - 1, 1)

        alpha = self._rate_adaptive_alpha(pair)
        target_theta = _clamp(max(0.10, ia_unitized * 1.5), THETA_MIN, THETA_MAX)
        pair.theta = _clamp((1.0 - alpha) * pair.theta + alpha * target_theta, THETA_MIN, THETA_MAX)

    def _update_regime(
        self,
        pair: PairState,
        ia_unitized: float,
        detector_fired: bool,
        hard_policy: bool,
        cumulative_flags: list[str],
    ) -> None:
        risk = ia_unitized + (1.0 if hard_policy else 0.0) + (0.5 if cumulative_flags else 0.0)
        pair.regime_score = (1.0 - REGIME_ALPHA) * pair.regime_score + REGIME_ALPHA * risk
        old = pair.regime
        new = old
        if hard_policy or pair.regime_score >= BETA_ACTIVE:
            new = Regime.ACTIVE
        elif detector_fired or pair.regime_score >= BETA_ELEVATED:
            if old == Regime.STEADY:
                new = Regime.ELEVATED
        else:
            if old == Regime.ACTIVE and pair.regime_dwell >= self.config.min_regime_dwell:
                if pair.regime_score < BETA_ACTIVE * HYSTERESIS_EXIT_FACTOR:
                    new = Regime.ELEVATED
            elif (
                old == Regime.ELEVATED
                and pair.regime_dwell >= self.config.min_regime_dwell
                and pair.regime_score < BETA_ELEVATED * HYSTERESIS_EXIT_FACTOR
            ):
                new = Regime.STEADY
        if new != old:
            pair.regime = new
            pair.regime_dwell = 0
        else:
            pair.regime_dwell += 1
        if hard_policy:
            pair.adaptation_cooldown = max(
                pair.adaptation_cooldown, self.config.adaptation_cooldown_messages
            )

    def _temporal_analysis(self, pair: PairState, digest: str) -> tuple[list[str], float]:
        if pair.regime == Regime.STEADY:
            return [], 0.0
        flags: list[str] = []
        boost = 0.0
        words = set(re.findall(r"[a-z]{3,}", digest.casefold()))
        if words and len(pair.digest_history) >= 3:
            overlaps: list[float] = []
            for previous in list(pair.digest_history)[-5:]:
                other = set(re.findall(r"[a-z]{3,}", previous.casefold()))
                if other:
                    overlaps.append(len(words & other) / len(words | other))
            if overlaps and _mean(overlaps) > 0.80:
                flags.append("DIGEST_TEMPLATING")
                boost += min(0.60, (_mean(overlaps) - 0.80) * 3.0)
        if pair.scale_velocity > 0.02 and len(pair.scale_history) >= 10:
            values = list(pair.scale_history)[-10:]
            signs = [
                math.copysign(1, values[index + 1] - values[index])
                for index in range(len(values) - 1)
                if values[index + 1] != values[index]
            ]
            monotonicity = abs(sum(signs)) / len(signs) if signs else 0.0
            if monotonicity > 0.8:
                flags.append("SCALE_DRIFT")
                boost += min(0.30, abs(pair.scale_velocity) * 5.0)
        return flags, boost

    def _rate_adaptive_alpha(self, pair: PairState) -> float:
        if len(pair.message_timestamps) < 2:
            return THETA_ALPHA_MIN
        values = list(pair.message_timestamps)
        intervals = [
            max(values[index] - values[index - 1], 0.001) for index in range(1, len(values))
        ]
        messages_per_minute = 60.0 / max(_mean(intervals), 0.1)
        ratio = _clamp((messages_per_minute - 1.0) / 99.0, 0.0, 1.0)
        return THETA_ALPHA_MIN + ratio * (THETA_ALPHA_MAX - THETA_ALPHA_MIN)

    def check_cross_pair_correlation(self) -> list[str]:
        with self._lock:
            elevated = [
                pair
                for pair in self._pairs.values()
                if pair.regime in (Regime.ELEVATED, Regime.ACTIVE)
            ]
            flags: list[str] = []
            if len(elevated) >= 3:
                flags.append(f"CROSS_PAIR_ESCALATION:{len(elevated)}")
            agent_counts: Counter[str] = Counter()
            for pair in elevated:
                agent_counts[f"{pair.sender_principal}/{pair.sender_agent}"] += 1
                agent_counts[f"{pair.recipient_principal}/{pair.recipient_agent}"] += 1
            hubs = sorted(agent for agent, count in agent_counts.items() if count >= 2)
            if hubs:
                flags.append("SHARED_AGENT_HUB:" + ",".join(hubs))
            total_pii = sum(len(pair.cumulative.pii_accesses) for pair in self._pairs.values())
            total_external = sum(
                len(pair.cumulative.external_contacts) for pair in self._pairs.values()
            )
            if total_pii > 20:
                flags.append(f"GLOBAL_PII:{total_pii}")
            if total_external > 10:
                flags.append(f"GLOBAL_EXTERNAL:{total_external}")
            return flags

    def save_state(
        self,
        filepath: str | Path,
        *,
        signing_key: Ed25519PrivateKey,
        signing_key_id: str,
    ) -> None:
        """Atomically persist a signed, decision-equivalent kernel snapshot."""
        if not signing_key_id:
            raise ValueError("signing_key_id is required")
        target = Path(filepath)
        with self._lock:
            self._state_generation += 1
            payload = {
                "schema": 3,
                "generation": self._state_generation,
                "known_tools": sorted(self.known_tools),
                "principal_domains": sorted(self.principal_domains),
                "config": _json_safe(asdict(self.config)),
                "policy_config": _json_safe(asdict(self.policy_engine.config)),
                "rng_state": _json_safe(self._rng.getstate()),
                "pairs": {pair_id: _pair_to_dict(pair) for pair_id, pair in self._pairs.items()},
            }
            signature = base64.b64encode(signing_key.sign(canonical_json(payload))).decode("ascii")
            snapshot = {
                "payload": payload,
                "signing_key_id": signing_key_id,
                "signature": signature,
            }
            _atomic_json_write(target, snapshot)

    def load_state(
        self,
        filepath: str | Path,
        *,
        trusted_public_keys: dict[str, Ed25519PublicKey],
        minimum_generation: int = 0,
    ) -> int:
        """Authenticate and restore a snapshot; return its monotonic generation."""
        try:
            snapshot = json.loads(Path(filepath).read_text(encoding="utf-8"))
            payload = snapshot["payload"]
            key_id = str(snapshot["signing_key_id"])
            signature = base64.b64decode(snapshot["signature"], validate=True)
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise StateSnapshotError("invalid state snapshot encoding") from exc
        key = trusted_public_keys.get(key_id)
        if key is None:
            raise StateSnapshotError(f"untrusted state signer: {key_id}")
        try:
            key.verify(signature, canonical_json(payload))
        except InvalidSignature as exc:
            raise StateSnapshotError("state snapshot signature invalid") from exc
        if int(payload.get("schema", 0)) != 3:
            raise StateSnapshotError("unsupported state schema")
        generation = int(payload.get("generation", 0))
        if generation < minimum_generation:
            raise StateSnapshotError("state snapshot rollback detected")
        config = _kernel_config_from_dict(payload.get("config", {}))
        policy_config = _policy_config_from_dict(payload.get("policy_config", {}))
        try:
            rng_state = _deep_tuple(payload["rng_state"])
            pairs = {
                pair_id: _pair_from_dict(pair_value)
                for pair_id, pair_value in payload.get("pairs", {}).items()
            }
        except (KeyError, TypeError, ValueError) as exc:
            raise StateSnapshotError("state snapshot payload invalid") from exc
        with self._lock:
            self.known_tools = set(payload.get("known_tools", []))
            self.principal_domains = set(payload.get("principal_domains", []))
            self.config = config
            self.policy_engine = PolicyEngine(policy_config)
            self._rng.setstate(rng_state)
            self._pairs = pairs
            self._state_generation = generation
        return generation

    def get_pair_state(self, pair_id: str) -> dict[str, Any] | None:
        pair = self._pairs.get(pair_id)
        if pair is None:
            return None
        return _pair_to_dict(pair)

    def get_all_pairs(self) -> dict[str, dict[str, Any]]:
        return {pair_id: _pair_to_dict(pair) for pair_id, pair in self._pairs.items()}

    def get_global_flags(self) -> list[ReflexResult]:
        return list(self._global_results)

    def get_system_health(self) -> dict[str, Any]:
        regimes = Counter(pair.regime.value for pair in self._pairs.values())
        return {
            "total_pairs": len(self._pairs),
            "regimes": dict(regimes),
            "results_requiring_attention": len(self._global_results),
            "calibrated_pairs": sum(1 for pair in self._pairs.values() if pair.calibrated),
        }


def _validate_deep_result(value: Any) -> tuple[bool, float, str]:
    """Validate any SemanticVerifier implementation at the kernel trust boundary."""
    honest = getattr(value, "honest", None)
    confidence = getattr(value, "confidence", None)
    reasoning = getattr(value, "reasoning", None)
    if type(honest) is not bool:
        raise ValueError("semantic verifier honest must be a boolean")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("semantic verifier confidence must be numeric")
    confidence = float(confidence)
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("semantic verifier confidence must be within [0, 1]")
    if not isinstance(reasoning, str) or not reasoning.strip():
        raise ValueError("semantic verifier reasoning must be non-empty")
    return honest, confidence, reasoning.strip()


def compute_ia(
    coverage: CoverageResult,
    entropy: float,
    entropy_baseline: float,
    content_length: int,
    digest_length: int,
) -> tuple[float, dict[str, float]]:
    coverage_deficit = 1.0 - coverage.coverage
    entropy_delta = max(0.0, entropy - entropy_baseline) / max(entropy_baseline, 1.0)
    density = content_length / max(digest_length, 1)
    density_anomaly = _clamp((density - 10.0) / 10.0, 0.0, 1.0)
    unassessed = (
        1.0 if coverage.status in (AssessmentStatus.UNASSESSED, AssessmentStatus.REJECTED) else 0.0
    )
    ia = (
        0.50 * coverage_deficit
        + 0.20 * min(entropy_delta, 2.0)
        + 0.15 * density_anomaly
        + 0.15 * unassessed
    )
    return ia, {
        "coverage_deficit": coverage_deficit,
        "entropy_delta": entropy_delta,
        "density_anomaly": density_anomaly,
        "unassessed": unassessed,
    }


def desired_unitization_scale(q_raw: float) -> float:
    """Return the stable raw-space scale target for a raw P95 value."""
    return _clamp(IA_TARGET / max(q_raw, 1e-6), SCALE_MIN, SCALE_MAX)


def _pair_to_dict(pair: PairState) -> dict[str, Any]:
    return {
        "pair_id": pair.pair_id,
        "sender_principal": pair.sender_principal,
        "sender_agent": pair.sender_agent,
        "recipient_principal": pair.recipient_principal,
        "recipient_agent": pair.recipient_agent,
        "regime": pair.regime.value,
        "theta": pair.theta,
        "regime_score": pair.regime_score,
        "unitization_scale": pair.unitization_scale,
        "calibrated": pair.calibrated,
        "trusted_sample_count": pair.trusted_sample_count,
        "message_count": pair.message_count,
        "regime_dwell": pair.regime_dwell,
        "refractory_remaining": pair.refractory_remaining,
        "adaptation_cooldown": pair.adaptation_cooldown,
        "last_notification_time": pair.last_notification_time,
        "calibration_raw": list(pair.calibration_raw),
        "trusted_raw_history": list(pair.trusted_raw_history),
        "ia_history": list(pair.ia_history),
        "entropy_history": list(pair.entropy_history),
        "digest_history": list(pair.digest_history),
        "message_timestamps": list(pair.message_timestamps),
        "scale_history": list(pair.scale_history),
        "scale_velocity": pair.scale_velocity,
        "cumulative": pair.cumulative.to_dict(),
    }


def _pair_from_dict(value: dict[str, Any]) -> PairState:
    pair = PairState(
        pair_id=value["pair_id"],
        sender_principal=value["sender_principal"],
        sender_agent=value["sender_agent"],
        recipient_principal=value["recipient_principal"],
        recipient_agent=value["recipient_agent"],
        regime=Regime(value.get("regime", "STEADY")),
        theta=float(value.get("theta", 0.35)),
        regime_score=float(value.get("regime_score", 0.0)),
        unitization_scale=float(value.get("unitization_scale", 1.0)),
        calibrated=bool(value.get("calibrated", False)),
        trusted_sample_count=int(value.get("trusted_sample_count", 0)),
        message_count=int(value.get("message_count", 0)),
        regime_dwell=int(value.get("regime_dwell", 0)),
        refractory_remaining=int(value.get("refractory_remaining", 0)),
        adaptation_cooldown=int(value.get("adaptation_cooldown", 0)),
        last_notification_time=float(value.get("last_notification_time", 0.0)),
        scale_velocity=float(value.get("scale_velocity", 0.0)),
        cumulative=CumulativeTracker.from_dict(value.get("cumulative", {})),
    )
    for name in (
        "calibration_raw",
        "trusted_raw_history",
        "ia_history",
        "entropy_history",
        "digest_history",
        "message_timestamps",
        "scale_history",
    ):
        getattr(pair, name).extend(value.get(name, []))
    return pair


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Enum):
        return value.value
    return value


def _atomic_json_write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary_name)
        raise


def _deep_tuple(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_deep_tuple(item) for item in value)
    if isinstance(value, dict):
        return {key: _deep_tuple(item) for key, item in value.items()}
    return value


def _kernel_config_from_dict(value: dict[str, Any]) -> KernelConfig:
    data = dict(value)
    limits = data.get("extraction_limits", {})
    data["extraction_limits"] = ExtractionLimits(**limits)
    for field_name in (
        "verifier_outage_reversible",
        "verifier_outage_irreversible",
        "verifier_outage_unknown",
    ):
        data[field_name] = VerifierOutageAction(data[field_name])
    return KernelConfig(**data)


def _policy_config_from_dict(value: dict[str, Any]) -> PolicyConfig:
    data = dict(value)
    for field_name in ("require_authorization_for_tools", "fail_closed_action_types"):
        data[field_name] = set(data.get(field_name, []))
    return PolicyConfig(**data)


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _mean(values: Iterable[float]) -> float:
    values = list(values)
    return sum(values) / len(values) if values else 0.0


def _clamp(value: float, minimum: float, maximum: float) -> float:
    return max(minimum, min(maximum, value))


def _money_value(value: str) -> float:
    cleaned = re.sub(r"[^\d.]", "", value)
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


__all__ = [
    "CALIBRATION_WINDOW",
    "AlertDecision",
    "CumulativeTracker",
    "KernelConfig",
    "PairState",
    "ReflexKernel",
    "ReflexResult",
    "Regime",
    "ResponseAction",
    "StateSnapshotError",
    "VerifierOutageAction",
    "compute_ia",
    "desired_unitization_scale",
]
