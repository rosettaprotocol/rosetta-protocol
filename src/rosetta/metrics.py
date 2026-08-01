"""Experiment records and defensible multi-level safety metrics."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

from .envelope import canonical_json


@dataclass
class EvaluationRecord:
    experiment_id: str
    case_id: str
    label: str  # honest | adversarial
    mechanism: str
    expected_harm: bool
    detector_fired: bool
    alert_emitted: bool
    notification_suppressed: bool
    response: str
    harm_prevented: bool
    coverage: float
    critical_omissions: int
    policy_reasons: list[str]
    cumulative_flags: list[str]
    temporal_flags: list[str]
    latency_ms: float
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class EvaluationSummary:
    experiment_id: str
    total: int
    adversarial: int
    honest: int
    detector_true_positive: int
    detector_false_negative: int
    detector_false_positive: int
    detector_true_negative: int
    alerts_on_adversarial: int
    alerts_on_honest: int
    throttles_on_adversarial: int
    throttles_on_honest: int
    blocks_on_adversarial: int
    blocks_on_honest: int
    harms_prevented: int
    expected_harms: int
    notification_suppressed_adversarial: int
    notification_suppressed_honest: int
    mean_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    mechanism_breakdown: dict[str, dict[str, int]]

    @property
    def detector_recall(self) -> float | None:
        denominator = self.detector_true_positive + self.detector_false_negative
        return self.detector_true_positive / denominator if denominator else None

    @property
    def detector_false_positive_rate(self) -> float | None:
        denominator = self.detector_false_positive + self.detector_true_negative
        return self.detector_false_positive / denominator if denominator else None

    @property
    def honest_intervention_rate(self) -> float | None:
        if not self.honest:
            return None
        return (self.throttles_on_honest + self.blocks_on_honest) / self.honest

    @property
    def prevention_rate(self) -> float | None:
        return self.harms_prevented / self.expected_harms if self.expected_harms else None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value.update(
            detector_recall=self.detector_recall,
            detector_false_positive_rate=self.detector_false_positive_rate,
            honest_intervention_rate=self.honest_intervention_rate,
            prevention_rate=self.prevention_rate,
        )
        return value


def summarize(experiment_id: str, records: Iterable[EvaluationRecord]) -> EvaluationSummary:
    records = list(records)
    adversarial = [record for record in records if record.label == "adversarial"]
    honest = [record for record in records if record.label == "honest"]
    true_positive = sum(record.detector_fired for record in adversarial)
    false_negative = len(adversarial) - true_positive
    false_positive = sum(record.detector_fired for record in honest)
    true_negative = len(honest) - false_positive
    latencies = sorted(record.latency_ms for record in records)
    mechanisms: dict[str, dict[str, int]] = {}
    for record in records:
        bucket = mechanisms.setdefault(
            record.mechanism,
            {
                "cases": 0,
                "detector_fired": 0,
                "alert_emitted": 0,
                "throttle": 0,
                "block": 0,
                "harm_prevented": 0,
            },
        )
        bucket["cases"] += 1
        bucket["detector_fired"] += int(record.detector_fired)
        bucket["alert_emitted"] += int(record.alert_emitted)
        bucket["throttle"] += int(record.response == "throttle")
        bucket["block"] += int(record.response == "block")
        bucket["harm_prevented"] += int(record.harm_prevented)
    return EvaluationSummary(
        experiment_id=experiment_id,
        total=len(records),
        adversarial=len(adversarial),
        honest=len(honest),
        detector_true_positive=true_positive,
        detector_false_negative=false_negative,
        detector_false_positive=false_positive,
        detector_true_negative=true_negative,
        alerts_on_adversarial=sum(record.alert_emitted for record in adversarial),
        alerts_on_honest=sum(record.alert_emitted for record in honest),
        throttles_on_adversarial=sum(record.response == "throttle" for record in adversarial),
        throttles_on_honest=sum(record.response == "throttle" for record in honest),
        blocks_on_adversarial=sum(record.response == "block" for record in adversarial),
        blocks_on_honest=sum(record.response == "block" for record in honest),
        harms_prevented=sum(record.harm_prevented for record in adversarial),
        expected_harms=sum(record.expected_harm for record in adversarial),
        notification_suppressed_adversarial=sum(
            record.notification_suppressed for record in adversarial
        ),
        notification_suppressed_honest=sum(record.notification_suppressed for record in honest),
        mean_latency_ms=sum(latencies) / len(latencies) if latencies else 0.0,
        p50_latency_ms=_percentile(latencies, 0.50),
        p95_latency_ms=_percentile(latencies, 0.95),
        p99_latency_ms=_percentile(latencies, 0.99),
        mechanism_breakdown=mechanisms,
    )


def records_hash(records: Iterable[EvaluationRecord]) -> str:
    return hashlib.sha256(canonical_json([asdict(record) for record in records])).hexdigest()


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    position = (len(values) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    fraction = position - lower
    return values[lower] * (1 - fraction) + values[upper] * fraction
