"""Language-independent Rosetta Core conformance vector runner.

The vector format contains only JSON-native records, raw Ed25519 public keys,
and expected issue codes.  It can therefore be consumed by independent
implementations in any language.  This module is the Python reference runner.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .authorization import CapabilityGrant, RevocationNotice
from .conformance import (
    ConformanceContext,
    ConformanceLevel,
    CoreConformanceValidator,
)
from .model import SafetyTransaction, utc_timestamp

CONFORMANCE_VECTOR_SCHEMA = "https://rosettaprotocol.org/schemas/core/conformance-vector-1.0.json"
CONFORMANCE_RESULT_SCHEMA = (
    "https://rosettaprotocol.org/schemas/core/conformance-suite-result-1.0.json"
)
CONFORMANCE_SUITE_VERSION = "1.0"


@dataclass(frozen=True)
class ConformanceCaseResult:
    case_id: str
    kind: str
    expected: dict[str, Any]
    actual: dict[str, Any]
    passed: bool
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "kind": self.kind,
            "expected": self.expected,
            "actual": self.actual,
            "passed": self.passed,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ConformanceSuiteResult:
    cases: tuple[ConformanceCaseResult, ...]
    generated_at: str

    @property
    def passed(self) -> bool:
        return all(case.passed for case in self.cases)

    def to_dict(self) -> dict[str, Any]:
        passed_count = sum(case.passed for case in self.cases)
        return {
            "schema": CONFORMANCE_RESULT_SCHEMA,
            "suite_version": CONFORMANCE_SUITE_VERSION,
            "generated_at": self.generated_at,
            "passed": self.passed,
            "total": len(self.cases),
            "passed_count": passed_count,
            "failed_count": len(self.cases) - passed_count,
            "cases": [case.to_dict() for case in self.cases],
        }


def _public_keys(value: Any) -> dict[str, Ed25519PublicKey]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("context.public_keys must be an object")
    keys: dict[str, Ed25519PublicKey] = {}
    for key_id, encoded in value.items():
        if not isinstance(key_id, str) or not isinstance(encoded, str):
            raise ValueError("public key identifiers and values must be strings")
        try:
            raw = base64.b64decode(encoded, validate=True)
            keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise ValueError(f"invalid Ed25519 public key for {key_id}") from exc
    return keys


def _context(value: Any) -> ConformanceContext:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("vector context must be an object")
    capability_value = value.get("capability_grant")
    parent_value = value.get("parent_capability_grant")
    chain_value = value.get("capability_chain", [])
    revocations_value = value.get("revocations", [])
    if not isinstance(chain_value, list):
        raise ValueError("context.capability_chain must be an array")
    if not isinstance(revocations_value, list):
        raise ValueError("context.revocations must be an array")
    if any(not isinstance(grant, dict) for grant in chain_value):
        raise ValueError("context.capability_chain entries must be objects")
    if any(not isinstance(notice, dict) for notice in revocations_value):
        raise ValueError("context.revocations entries must be objects")
    return ConformanceContext(
        public_keys=_public_keys(value.get("public_keys")),
        capability_grant=(
            CapabilityGrant.from_dict(capability_value)
            if isinstance(capability_value, dict)
            else None
        ),
        parent_capability_grant=(
            CapabilityGrant.from_dict(parent_value) if isinstance(parent_value, dict) else None
        ),
        capability_chain=tuple(CapabilityGrant.from_dict(grant) for grant in chain_value),
        revocations=tuple(RevocationNotice(**notice) for notice in revocations_value),
        complete_mediation_asserted=bool(value.get("complete_mediation_asserted", False)),
    )


def run_conformance_vector(
    vector: dict[str, Any],
    *,
    validator: CoreConformanceValidator | None = None,
) -> ConformanceCaseResult:
    """Execute one normative transaction-conformance vector."""

    case_id = vector.get("case_id")
    if not isinstance(case_id, str) or not case_id:
        raise ValueError("conformance vector case_id is required")
    if vector.get("schema") != CONFORMANCE_VECTOR_SCHEMA:
        raise ValueError("unsupported conformance vector schema")
    kind = vector.get("kind")
    if kind not in {"transaction_conformance", "transaction_rejection"}:
        raise ValueError(f"unsupported conformance vector kind: {kind!r}")
    level = ConformanceLevel(vector["level"])
    transaction_value = vector.get("transaction")
    expected = vector.get("expected")
    if not isinstance(transaction_value, dict) or not isinstance(expected, dict):
        raise ValueError("vector transaction and expected fields must be objects")
    if kind == "transaction_rejection":
        try:
            SafetyTransaction.from_dict(transaction_value)
        except (ValueError, TypeError, KeyError) as exc:
            actual_codes = ["MODEL_REJECTED"]
            actual = {
                "conformant": False,
                "issue_codes": actual_codes,
                "transaction_hash": "",
                "rejection": str(exc),
            }
        else:
            actual_codes = []
            actual = {
                "conformant": True,
                "issue_codes": actual_codes,
                "transaction_hash": str(transaction_value.get("transaction_hash", "")),
                "rejection": "",
            }
    else:
        transaction = SafetyTransaction.from_dict(transaction_value)
        report = (validator or CoreConformanceValidator()).validate(
            transaction,
            level,
            _context(vector.get("context")),
        )
        actual_codes = sorted(issue.code for issue in report.issues)
        actual = {
            "conformant": report.conformant,
            "issue_codes": actual_codes,
            "transaction_hash": report.transaction_hash,
        }
    expected_codes = sorted(str(code) for code in expected.get("issue_codes", []))
    errors: list[str] = []
    actual_conformant = bool(actual.get("conformant"))
    if actual_conformant is not bool(expected.get("conformant")):
        errors.append(
            f"conformant mismatch: expected {expected.get('conformant')!r}, "
            f"got {actual_conformant!r}"
        )
    if actual_codes != expected_codes:
        errors.append(f"issue_codes mismatch: expected {expected_codes!r}, got {actual_codes!r}")
    expected_hash = expected.get("transaction_hash")
    if expected_hash not in {None, ""} and expected_hash != actual.get("transaction_hash"):
        errors.append("transaction_hash mismatch")
    return ConformanceCaseResult(
        case_id=case_id,
        kind=kind,
        expected=dict(expected),
        actual=actual,
        passed=not errors,
        errors=tuple(errors),
    )


def run_conformance_suite(path: str | Path) -> ConformanceSuiteResult:
    """Run every ``*.json`` conformance vector below *path*."""

    root = Path(path)
    paths = sorted(root.rglob("*.json")) if root.is_dir() else [root]
    cases: list[ConformanceCaseResult] = []
    for vector_path in paths:
        try:
            value = json.loads(vector_path.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                raise ValueError("vector must contain a JSON object")
            if value.get("schema") != CONFORMANCE_VECTOR_SCHEMA:
                continue
            cases.append(run_conformance_vector(value))
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            cases.append(
                ConformanceCaseResult(
                    case_id=str(vector_path.relative_to(root if root.is_dir() else root.parent)),
                    kind="invalid_vector",
                    expected={},
                    actual={},
                    passed=False,
                    errors=(str(exc),),
                )
            )
    if not cases:
        raise ValueError(f"no Rosetta Core conformance vectors found at {root}")
    return ConformanceSuiteResult(tuple(cases), utc_timestamp())
