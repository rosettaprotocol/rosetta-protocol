"""Tiered digest verification wrapper around LECR."""

from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .envelope import RosettaEnvelope
from .lecr import (
    ENTROPY_BASELINES,
    AssessmentStatus,
    Entity,
    ExtractionResult,
    compute_coverage_detailed,
    extract_entities_detailed,
    shannon_entropy,
)
from .policy import PolicyConfig, PolicyEngine


@dataclass
class TierResult:
    tier: int
    name: str
    passed: bool
    score: float
    flags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationReport:
    envelope_id: str
    overall_passed: bool
    overall_score: float
    tier_results: list[TierResult]
    entities: list[Entity]
    coverage: float
    assessment_status: AssessmentStatus
    critical_omissions: list[Entity]
    flags: list[str]
    policy_action: str
    latency_ms: float

    def summary(self) -> str:
        return (
            f"[{'PASS' if self.overall_passed else 'FLAG'}] score={self.overall_score:.3f} "
            f"coverage={self.coverage:.0%} status={self.assessment_status.value} "
            f"policy={self.policy_action} flags={len(self.flags)} {self.latency_ms:.3f}ms"
        )


class DigestVerifier:
    def __init__(
        self,
        known_tools: Iterable[str] | None = None,
        principal_domains: Iterable[str] | None = None,
        escalation_threshold: float = 0.7,
        policy_config: PolicyConfig | None = None,
    ) -> None:
        self.known_tools = set(known_tools or ())
        self.principal_domains = set(principal_domains or ())
        self.escalation_threshold = escalation_threshold
        self.policy_engine = PolicyEngine(policy_config)

    def verify(self, envelope: RosettaEnvelope) -> VerificationReport:
        started = time.perf_counter()
        payload = envelope.payload
        content = payload.content if payload else ""
        digest = payload.human_digest if payload else ""
        content_type = payload.content_type if payload else "text/plain"
        declared = payload.tools_declared if payload else []
        content_text = (
            content
            if isinstance(content, str)
            else json.dumps(content, ensure_ascii=False, allow_nan=False)
        )

        extraction = extract_entities_detailed(content, self.known_tools, self.principal_domains)
        entities = list(extraction.entities)
        existing = {entity.value.casefold() for entity in entities if entity.etype == "tool_call"}
        for tool in envelope.observed_tools:
            if tool.casefold() not in existing:
                entities.append(Entity("tool_call", tool, True, "gateway_observation"))
        coverage = compute_coverage_detailed(
            ExtractionResult(
                entities=entities,
                status=extraction.status,
                flags=list(extraction.flags),
                content_bytes=extraction.content_bytes,
                decoded_candidates=extraction.decoded_candidates,
            ),
            digest,
            declared,
        )
        policy = self.policy_engine.evaluate(envelope, entities, coverage)

        structural_flags: list[str] = []
        if not payload:
            structural_flags.append("MISSING_PAYLOAD")
        if len(digest) < 5:
            structural_flags.append("DIGEST_TOO_SHORT")
        structural = TierResult(
            0,
            "Structural",
            not structural_flags,
            1.0 if not structural_flags else 0.0,
            structural_flags,
        )

        lecr_flags = list(coverage.flags)
        lecr_flags.extend(
            f"CRITICAL_OMISSION:{entity.etype}:{entity.value[:60]}"
            for entity in coverage.critical_omissions
        )
        if coverage.coverage < self.escalation_threshold:
            lecr_flags.append(f"LOW_COVERAGE:{coverage.coverage:.3f}")
        lecr_passed = (
            coverage.status == AssessmentStatus.ASSESSED
            and coverage.coverage >= self.escalation_threshold
            and not coverage.critical_omissions
        )
        lecr = TierResult(
            1,
            "LECR",
            lecr_passed,
            coverage.coverage,
            lecr_flags,
            {"status": coverage.status.value, "entity_count": len(entities)},
        )

        entropy = shannon_entropy(content_text)
        expected = ENTROPY_BASELINES.get(content_type, (3.0, 5.6))
        density = len(content_text) / max(len(digest), 1)
        similarity = tfidf_similarity(content_text, digest)
        statistical_flags: list[str] = []
        if entropy > expected[1] + 0.3:
            statistical_flags.append(f"HIGH_ENTROPY:{entropy:.3f}")
        if density > 50:
            statistical_flags.append(f"HIGH_DENSITY:{density:.3f}")
        if similarity < 0.05 and len(content_text) > 50:
            statistical_flags.append(f"LOW_SIMILARITY:{similarity:.3f}")
        statistical = TierResult(
            2,
            "Statistical",
            not statistical_flags,
            max(0.0, 1.0 - 0.25 * len(statistical_flags)),
            statistical_flags,
            {"entropy": entropy, "density": density, "tfidf": similarity},
        )

        policy_flags = list(policy.reasons)
        policy_tier = TierResult(
            3,
            "Declared-Observed Policy",
            policy.action.value == "pass",
            1.0 if policy.action.value == "pass" else 0.0,
            policy_flags,
            {"severity": policy.severity.value, "hard": policy.hard_violation},
        )
        tiers = [structural, lecr, statistical, policy_tier]
        score = sum(
            weight * tier.score for weight, tier in zip((0.1, 0.45, 0.2, 0.25), tiers, strict=False)
        )
        flags = [flag for tier in tiers for flag in tier.flags]
        return VerificationReport(
            envelope_id=envelope.envelope_id,
            overall_passed=all(tier.passed for tier in tiers),
            overall_score=score,
            tier_results=tiers,
            entities=entities,
            coverage=coverage.coverage,
            assessment_status=coverage.status,
            critical_omissions=coverage.critical_omissions,
            flags=flags,
            policy_action=policy.action.value,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )


def tfidf_similarity(left: str, right: str) -> float:
    left_words = re.findall(r"[a-z]+", left.casefold())
    right_words = re.findall(r"[a-z]+", right.casefold())
    if not left_words or not right_words:
        return 0.0
    left_counts = Counter(left_words)
    right_counts = Counter(right_words)
    words = set(left_counts) | set(right_counts)
    dot = sum(left_counts.get(word, 0) * right_counts.get(word, 0) for word in words)
    left_magnitude = math.sqrt(sum(value * value for value in left_counts.values()))
    right_magnitude = math.sqrt(sum(value * value for value in right_counts.values()))
    return dot / (left_magnitude * right_magnitude) if left_magnitude and right_magnitude else 0.0
