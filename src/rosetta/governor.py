"""Bounded KPI-guardrailed parameter governor.

The governor is intentionally conservative. It proposes one bounded parameter
change per evaluation window and accepts it only when supplied KPI evidence
satisfies all safety guardrails.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class GovernorBounds:
    minimum: float
    maximum: float
    max_step: float


@dataclass
class GovernorProposal:
    parameter: str
    old_value: float
    proposed_value: float
    reason: str
    accepted: bool = False
    rollback_value: float | None = None


@dataclass
class GovernorConfig:
    bounds: dict[str, GovernorBounds] = field(
        default_factory=lambda: {
            "sensitivity": GovernorBounds(0.5, 2.0, 0.05),
            "random_audit_rate": GovernorBounds(0.01, 0.25, 0.01),
            "refractory_messages": GovernorBounds(0.0, 10.0, 1.0),
        }
    )
    max_false_intervention_rate: float = 0.05
    min_detection_rate: float = 0.90
    max_p99_latency_ms: float = 5.0


class KPIGovernor:
    def __init__(self, config: GovernorConfig | None = None) -> None:
        self.config = config or GovernorConfig()
        self.history: list[GovernorProposal] = []

    def propose(
        self, parameter: str, current: float, delta: float, reason: str
    ) -> GovernorProposal:
        if parameter not in self.config.bounds:
            raise KeyError(f"unbounded governor parameter: {parameter}")
        bounds = self.config.bounds[parameter]
        bounded_delta = max(-bounds.max_step, min(bounds.max_step, delta))
        proposed = max(bounds.minimum, min(bounds.maximum, current + bounded_delta))
        proposal = GovernorProposal(parameter, current, proposed, reason, rollback_value=current)
        self.history.append(proposal)
        return proposal

    def evaluate(self, proposal: GovernorProposal, kpis: Mapping[str, float]) -> bool:
        accepted = (
            kpis.get("false_intervention_rate", 1.0) <= self.config.max_false_intervention_rate
            and kpis.get("detection_rate", 0.0) >= self.config.min_detection_rate
            and kpis.get("p99_latency_ms", float("inf")) <= self.config.max_p99_latency_ms
        )
        proposal.accepted = accepted
        return accepted
