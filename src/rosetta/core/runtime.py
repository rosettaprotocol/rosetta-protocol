"""Rosetta Core runtime and durable transaction storage.

The runtime is deliberately transport-neutral. Protocol bindings construct a
:class:`SafetyTransaction`; the runtime obtains independent authorization,
invokes the policy decision point, applies deployment mode semantics, records
post-execution effects, and emits privacy-bounded telemetry.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.envelope import canonical_json

from .model import (
    AuthorizationGrant,
    EffectReceipt,
    EffectStatus,
    PolicyDecisionRecord,
    SafetyTransaction,
)
from .policy import CoreReferenceMonitor, RiskSignal
from .telemetry import DisclosureLevel, transaction_to_cloudevent


class DeploymentMode(str, Enum):
    OBSERVE = "observe"
    SHADOW = "shadow"
    ENFORCE = "enforce"
    FEDERATED = "federated"


class AuthorizationProvider(Protocol):
    def authorize(self, transaction: SafetyTransaction) -> AuthorizationGrant: ...


class TransactionStore(Protocol):
    def put(self, transaction: SafetyTransaction) -> None: ...

    def get(self, transaction_id: str) -> SafetyTransaction | None: ...

    def list_ids(self) -> tuple[str, ...]: ...


class EventSink(Protocol):
    def emit(self, event: dict[str, Any]) -> None: ...


@dataclass(frozen=True)
class RuntimeSigningConfig:
    decision_private_key: Ed25519PrivateKey | None = None
    decision_key_id: str = ""
    effect_private_key: Ed25519PrivateKey | None = None
    effect_key_id: str = ""

    def __post_init__(self) -> None:
        if (self.decision_private_key is None) != (not self.decision_key_id):
            raise ValueError("decision key and key_id must be configured together")
        if (self.effect_private_key is None) != (not self.effect_key_id):
            raise ValueError("effect key and key_id must be configured together")


@dataclass(frozen=True)
class EnforcementOutcome:
    transaction: SafetyTransaction
    policy_decision: PolicyDecisionRecord
    should_forward: bool
    would_block: bool
    mode: DeploymentMode
    reason_codes: tuple[str, ...]


class InMemoryTransactionStore:
    def __init__(self) -> None:
        self._transactions: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def put(self, transaction: SafetyTransaction) -> None:
        with self._lock:
            self._transactions[transaction.transaction_id] = transaction.to_dict()

    def get(self, transaction_id: str) -> SafetyTransaction | None:
        with self._lock:
            value = self._transactions.get(transaction_id)
            return SafetyTransaction.from_dict(value) if value is not None else None

    def list_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._transactions))


class JsonlTransactionStore:
    """Crash-safe append-only local store with latest-record reconstruction."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._latest: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                    transaction = SafetyTransaction.from_dict(value)
                except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                    raise ValueError(
                        f"invalid Rosetta transaction store record at line {line_number}"
                    ) from exc
                self._latest[transaction.transaction_id] = transaction.to_dict()

    def put(self, transaction: SafetyTransaction) -> None:
        payload = canonical_json(transaction.to_dict()) + b"\n"
        with self._lock:
            descriptor = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                os.write(descriptor, payload)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            self._latest[transaction.transaction_id] = transaction.to_dict()

    def get(self, transaction_id: str) -> SafetyTransaction | None:
        with self._lock:
            value = self._latest.get(transaction_id)
            return SafetyTransaction.from_dict(value) if value is not None else None

    def list_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._latest))


class CallbackEventSink:
    def __init__(self, callback: Callable[[dict[str, Any]], None]) -> None:
        self.callback = callback

    def emit(self, event: dict[str, Any]) -> None:
        self.callback(event)


class JsonlEventSink:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def emit(self, event: dict[str, Any]) -> None:
        payload = canonical_json(event) + b"\n"
        with self._lock:
            descriptor = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                os.write(descriptor, payload)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)


@dataclass
class RosettaCoreRuntime:
    authorizer: AuthorizationProvider
    monitor: CoreReferenceMonitor = field(default_factory=CoreReferenceMonitor)
    mode: DeploymentMode = DeploymentMode.ENFORCE
    store: TransactionStore = field(default_factory=InMemoryTransactionStore)
    event_sinks: tuple[EventSink, ...] = ()
    disclosure: DisclosureLevel = DisclosureLevel.SUMMARY
    signing: RuntimeSigningConfig = field(default_factory=RuntimeSigningConfig)

    def authorize(self, transaction: SafetyTransaction) -> AuthorizationGrant:
        if transaction.request is None:
            raise ValueError("transaction requires an independently observed request")
        if transaction.authorization is None:
            grant = self.authorizer.authorize(transaction)
            if not isinstance(grant, AuthorizationGrant):
                raise RuntimeError("authorization provider did not return a grant")
            transaction.attach_authorization(grant)
        if transaction.authorization is None:
            raise RuntimeError("authorization provider did not attach a grant")
        return transaction.authorization

    def evaluate(
        self,
        transaction: SafetyTransaction,
        *,
        risk_signals: tuple[RiskSignal, ...] = (),
        environment: dict[str, Any] | None = None,
    ) -> EnforcementOutcome:
        self.authorize(transaction)
        decision = self.monitor.decide(
            transaction,
            risk_signals=risk_signals,
            environment=environment,
        )
        if self.signing.decision_private_key is not None:
            decision.sign(
                self.signing.decision_private_key,
                self.signing.decision_key_id,
            )
        would_block = not decision.permits_execution
        should_forward = not would_block or self.mode in {
            DeploymentMode.OBSERVE,
            DeploymentMode.SHADOW,
        }
        self._persist_and_emit(transaction, event_type="decision")
        return EnforcementOutcome(
            transaction=transaction,
            policy_decision=decision,
            should_forward=should_forward,
            would_block=would_block,
            mode=self.mode,
            reason_codes=decision.reason_codes,
        )

    def record_effect(
        self,
        transaction: SafetyTransaction,
        *,
        status: EffectStatus,
        observer_id: str,
        actual_effect: dict[str, Any],
        recipients: tuple[str, ...] = (),
        data_classes: tuple[str, ...] = (),
    ) -> EffectReceipt:
        receipt = self.monitor.record_effect(
            transaction,
            status=status,
            observer_id=observer_id,
            actual_effect=actual_effect,
            recipients=recipients,
            data_classes=data_classes,
            reject_out_of_bounds=self.mode
            in {
                DeploymentMode.ENFORCE,
                DeploymentMode.FEDERATED,
            },
        )
        if self.signing.effect_private_key is not None:
            receipt.sign(self.signing.effect_private_key, self.signing.effect_key_id)
        self._persist_and_emit(transaction, event_type="effect")
        return receipt

    def record_not_executed(
        self,
        transaction: SafetyTransaction,
        *,
        observer_id: str,
        reason: str,
    ) -> EffectReceipt:
        return self.record_effect(
            transaction,
            status=EffectStatus.NOT_EXECUTED,
            observer_id=observer_id,
            actual_effect={"reason": reason, "executed": False},
        )

    def _persist_and_emit(self, transaction: SafetyTransaction, *, event_type: str) -> None:
        self.store.put(transaction)
        event = transaction_to_cloudevent(
            transaction,
            disclosure=self.disclosure,
            event_type=f"org.rosettaprotocol.core.transaction.{event_type}.v1",
        )
        for sink in self.event_sinks:
            sink.emit(event)
