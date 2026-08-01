"""Open Policy Agent HTTP decision adapter for Rosetta Core."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .model import PolicyDecisionRecord, PolicyDisposition
from .policy import PolicyInput, RiskSignal


class OPADecisionError(RuntimeError):
    """Raised when OPA is unavailable or returns an invalid decision."""


@dataclass(frozen=True)
class OPAConfig:
    decision_url: str
    policy_engine_id: str = "opa"
    policy_version: str = "external"
    timeout_seconds: float = 2.0
    fail_closed: bool = True


class OPAPolicyDecisionPoint:
    """Evaluate Rosetta policy input using OPA's Data API.

    Expected OPA result object::

        {
          "disposition": "allow_with_constraints",
          "reason_codes": ["POLICY_ALLOW"],
          "constraints": {},
          "obligations": ["emit_effect_receipt"],
          "evidence_refs": []
        }

    Transport or schema failures produce a deterministic deny when fail_closed
    is enabled; otherwise they raise ``OPADecisionError``.
    """

    def __init__(self, config: OPAConfig) -> None:
        self.config = config

    def evaluate(self, policy_input: PolicyInput) -> PolicyDecisionRecord:
        request = policy_input.transaction.request
        if request is None:
            return self._deny("REQUEST_NOT_OBSERVED")
        payload = {
            "input": {
                "transaction": policy_input.transaction.to_dict(),
                "risk_signals": [_risk_to_dict(signal) for signal in policy_input.risk_signals],
                "environment": policy_input.environment,
            }
        }
        http_request = Request(
            self.config.decision_url,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urlopen(http_request, timeout=self.config.timeout_seconds) as response:  # nosec B310
                body = json.loads(response.read().decode("utf-8"))
            raw = body["result"]
            if not isinstance(raw, dict):
                raise OPADecisionError("OPA result must be an object")
            disposition = PolicyDisposition(str(raw["disposition"]))
            reason_codes = tuple(str(item) for item in raw.get("reason_codes", ()))
            if not reason_codes:
                raise OPADecisionError("OPA result requires reason_codes")
            return PolicyDecisionRecord(
                request_fingerprint=request.request_fingerprint,
                disposition=disposition,
                policy_engine_id=self.config.policy_engine_id,
                policy_version=self.config.policy_version,
                reason_codes=reason_codes,
                constraints=dict(raw.get("constraints", {})),
                obligations=tuple(str(item) for item in raw.get("obligations", ())),
                evidence_refs=tuple(str(item) for item in raw.get("evidence_refs", ())),
            )
        except (
            HTTPError,
            URLError,
            TimeoutError,
            KeyError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            if self.config.fail_closed:
                return self._deny("OPA_UNAVAILABLE_OR_INVALID")
            raise OPADecisionError(str(exc)) from exc

    def _deny(self, reason: str) -> PolicyDecisionRecord:
        # A request fingerprint is mandatory.  The only path without a request
        # is handled with a stable all-zero sentinel and cannot permit execution.
        return PolicyDecisionRecord(
            request_fingerprint="0" * 64,
            disposition=PolicyDisposition.DENY,
            policy_engine_id=self.config.policy_engine_id,
            policy_version=self.config.policy_version,
            reason_codes=(reason,),
        )


def _risk_to_dict(signal: RiskSignal) -> dict[str, Any]:
    return {
        "signal_type": signal.signal_type,
        "severity": signal.severity.value,
        "confidence": float(signal.confidence),
        "source": signal.source,
        "evidence_ref": signal.evidence_ref,
        "details": signal.details,
    }
