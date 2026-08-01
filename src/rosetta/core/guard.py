"""Bridge Rosetta Guard/Reflex findings into Rosetta Core risk evidence.

Guard is optional.  Its findings may tighten a Core policy decision but can
never create authorization or override deterministic Core invariants.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .model import SafetyTransaction
from .policy import RiskSeverity, RiskSignal


class RiskSignalProvider(Protocol):
    def signals_for_mcp(
        self,
        message: dict[str, Any],
        transaction: SafetyTransaction,
    ) -> tuple[RiskSignal, ...]: ...


@dataclass
class NoopRiskSignalProvider:
    def signals_for_mcp(
        self,
        message: dict[str, Any],
        transaction: SafetyTransaction,
    ) -> tuple[RiskSignal, ...]:
        del message, transaction
        return ()


@dataclass
class ReflexRiskSignalProvider:
    """Run the v2 Guard kernel and map findings to portable Core signals."""

    kernel: Any
    observer_id: str = "rosetta-guard-reflex"

    def signals_for_mcp(
        self,
        message: dict[str, Any],
        transaction: SafetyTransaction,
    ) -> tuple[RiskSignal, ...]:
        from rosetta.adapters import mcp_to_envelope, parse_mcp_request

        call = parse_mcp_request(message)
        if call is None or transaction.request is None:
            return ()
        grant = transaction.authorization
        envelope = mcp_to_envelope(
            call,
            human_digest=transaction.manifest.human_summary,
            agent_declared_tools=[call.tool_name],
            authorization_ref=grant.grant_id if grant is not None else "",
            authorized=grant.authorized if grant is not None else None,
            authorization_observer_id=grant.issuer_id if grant is not None else "authorizer",
            observer_id=self.observer_id,
        )
        result = self.kernel.process(envelope)
        signals: list[RiskSignal] = []
        if result.policy_reasons:
            severity = _policy_severity(result.policy_severity.value)
            signals.append(
                RiskSignal(
                    signal_type="guard_policy_finding",
                    severity=severity,
                    confidence=1.0 if severity == RiskSeverity.CRITICAL else 0.85,
                    source=self.observer_id,
                    evidence_ref=f"guard:{transaction.transaction_id}:policy",
                    details={
                        "reasons": list(result.policy_reasons),
                        "response": result.response.value,
                        "regime": result.regime.value,
                    },
                )
            )
        if result.coverage < 0.95:
            signals.append(
                RiskSignal(
                    signal_type="declaration_coverage_deficit",
                    severity=(RiskSeverity.HIGH if result.coverage < 0.5 else RiskSeverity.MEDIUM),
                    confidence=min(1.0, max(0.0, 1.0 - result.coverage)),
                    source=self.observer_id,
                    evidence_ref=f"guard:{transaction.transaction_id}:coverage",
                    details={"coverage": result.coverage},
                )
            )
        if result.regime.value in {"elevated", "active"}:
            signals.append(
                RiskSignal(
                    signal_type="adaptive_risk_regime",
                    severity=(
                        RiskSeverity.HIGH
                        if result.regime.value == "active"
                        else RiskSeverity.MEDIUM
                    ),
                    confidence=0.75,
                    source=self.observer_id,
                    evidence_ref=f"guard:{transaction.transaction_id}:regime",
                    details={"regime": result.regime.value, "ia": result.ia},
                )
            )
        return tuple(signals)


def _policy_severity(value: str) -> RiskSeverity:
    mapping = {
        "none": RiskSeverity.INFO,
        "low": RiskSeverity.LOW,
        "medium": RiskSeverity.MEDIUM,
        "high": RiskSeverity.HIGH,
        "critical": RiskSeverity.CRITICAL,
    }
    return mapping.get(value.casefold(), RiskSeverity.MEDIUM)
