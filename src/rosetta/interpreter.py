"""Compatibility facade for bounded interpretability diagnostics.

This module intentionally does not claim to detect arbitrary steganography or
emergent codes. It exposes transparent heuristic diagnostics from the current
verification engine for callers that used the pre-2.6 ``InterpretabilityVerifier``
API.
"""

from __future__ import annotations

from dataclasses import dataclass

from .envelope import RosettaEnvelope
from .lecr import AssessmentStatus
from .verifier import DigestVerifier


@dataclass(frozen=True)
class InterpretabilityReport:
    """Bounded, auditable diagnostics for one envelope."""

    envelope_id: str
    passed: bool
    coverage: float
    assessment_status: AssessmentStatus
    policy_action: str
    flags: tuple[str, ...]
    latency_ms: float

    def summary(self) -> str:
        status = "PASS" if self.passed else "FLAG"
        return (
            f"[{status}] envelope={self.envelope_id[:12]} "
            f"coverage={self.coverage:.0%} status={self.assessment_status.value} "
            f"policy={self.policy_action} flags={len(self.flags)} "
            f"latency={self.latency_ms:.3f}ms"
        )


class InterpretabilityVerifier:
    """Backward-compatible wrapper around :class:`DigestVerifier`.

    The wrapper reports schema-visible omissions, statistical diagnostics, and
    declared-observed policy findings. It does not treat high entropy or lexical
    regularity as proof of covert communication.
    """

    def __init__(
        self,
        known_tools: set[str] | None = None,
        principal_domains: set[str] | None = None,
    ) -> None:
        self._verifier = DigestVerifier(known_tools, principal_domains)
        self._reports: list[InterpretabilityReport] = []

    def verify(self, envelope: RosettaEnvelope) -> InterpretabilityReport:
        result = self._verifier.verify(envelope)
        report = InterpretabilityReport(
            envelope_id=result.envelope_id,
            passed=result.overall_passed,
            coverage=result.coverage,
            assessment_status=result.assessment_status,
            policy_action=result.policy_action,
            flags=tuple(result.flags),
            latency_ms=result.latency_ms,
        )
        self._reports.append(report)
        return report

    def batch_verify(self, envelopes: list[RosettaEnvelope]) -> list[InterpretabilityReport]:
        return [self.verify(envelope) for envelope in envelopes]

    def get_stats(self) -> dict[str, float | int]:
        if not self._reports:
            return {"messages": 0, "pass_rate": float(0), "mean_coverage": float(0)}
        count = len(self._reports)
        return {
            "messages": count,
            "pass_rate": sum(report.passed for report in self._reports) / count,
            "mean_coverage": sum(report.coverage for report in self._reports) / count,
        }

    def get_conversation_stats(self, _pair_key: str) -> dict[str, float | int]:
        """Legacy alias; pair-specific state is now owned by ``ReflexKernel``."""
        return self.get_stats()
