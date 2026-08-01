"""Authenticated local halt and federated capability-revocation controls.

Rosetta can guarantee enforcement only at local reference-monitor boundaries.
Remote agents receive signed quarantine notices and lose local capability
leases; their principal must independently honor remote termination.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .envelope import canonical_json


class HaltScope(str, Enum):
    AGENT = "agent"
    SUBTREE = "subtree"
    SYSTEM = "system"


class AgentState(str, Enum):
    RUNNING = "running"
    HALT_RECEIVED = "halt_received"
    HALTED = "halted"
    FORCE_TERMINATED = "force_terminated"
    QUARANTINED = "quarantined"


@dataclass
class CapabilityLease:
    lease_id: str
    agent_id: str
    capabilities: tuple[str, ...]
    expires_at: float
    fencing_epoch: int
    revoked: bool = False

    def valid(self, now: float, required_epoch: int) -> bool:
        return not self.revoked and self.expires_at > now and self.fencing_epoch >= required_epoch


@dataclass
class HaltCommand:
    scope: HaltScope
    target_agent_id: str
    issued_by: str
    reason: str
    timeout_ms: int = 5000
    fencing_epoch: int = 1
    command_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    nonce: str = field(default_factory=lambda: str(uuid.uuid4()))
    issued_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 60.0)
    signature: str = ""

    def __post_init__(self) -> None:
        if not self.command_id or not self.nonce or not self.issued_by or not self.reason.strip():
            raise ValueError("command_id, nonce, issued_by, and reason are required")
        if self.scope != HaltScope.SYSTEM and not self.target_agent_id:
            raise ValueError("target_agent_id is required for agent/subtree halt")
        if self.timeout_ms <= 0 or self.timeout_ms > 120_000:
            raise ValueError("timeout_ms must be within 1..120000")
        if self.fencing_epoch < 1:
            raise ValueError("fencing_epoch must be positive")
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")

    def signing_content(self) -> bytes:
        value = asdict(self)
        value["scope"] = self.scope.value
        value["signature"] = ""
        return canonical_json(value)

    def sign(self, private_key: Ed25519PrivateKey) -> None:
        self.signature = base64.b64encode(private_key.sign(self.signing_content())).decode("ascii")

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        try:
            public_key.verify(
                base64.b64decode(self.signature, validate=True), self.signing_content()
            )
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["scope"] = self.scope.value
        value["rosetta_control"] = "HALT"
        return value


@dataclass
class HaltAck:
    command_id: str
    agent_id: str
    final_state: str
    in_flight_tasks: int = 0
    acked_at: float = field(default_factory=time.time)
    state: AgentState = AgentState.HALTED


@dataclass
class AgentNode:
    agent_id: str
    principal: str = "local"
    locally_controlled: bool = True
    state: AgentState = AgentState.RUNNING
    delegates: set[str] = field(default_factory=set)
    on_halt: Callable[[HaltCommand], HaltAck | None] | None = None
    force_terminate: Callable[[], None] | None = None
    quarantine_notice: Callable[[HaltCommand], None] | None = None
    minimum_fencing_epoch: int = 0


class KillSwitchController:
    def __init__(
        self,
        *,
        trusted_operators: dict[str, Ed25519PublicKey] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._agents: dict[str, AgentNode] = {}
        self._trusted_operators = dict(trusted_operators or {})
        self._halt_history: list[dict[str, Any]] = []
        self._seen_nonces: set[str] = set()
        self._leases: dict[str, CapabilityLease] = {}
        self._clock = clock
        self._state_generation = 0
        self._lock = threading.RLock()

    def authorize_operator(
        self, operator_id: str, public_key: Ed25519PublicKey | None = None
    ) -> None:
        if not operator_id:
            raise ValueError("operator_id is required")
        if public_key is None:
            raise ValueError("operator authorization requires an Ed25519 public key")
        self._trusted_operators[operator_id] = public_key

    def register_agent(
        self,
        agent_id: str,
        on_halt: Callable[[HaltCommand], HaltAck | None] | None = None,
        *,
        principal: str = "local",
        locally_controlled: bool = True,
        force_terminate: Callable[[], None] | None = None,
        quarantine_notice: Callable[[HaltCommand], None] | None = None,
    ) -> None:
        if not agent_id or not principal:
            raise ValueError("agent_id and principal are required")
        if agent_id in self._agents:
            raise ValueError(f"agent already registered: {agent_id}")
        self._agents[agent_id] = AgentNode(
            agent_id=agent_id,
            principal=principal,
            locally_controlled=locally_controlled,
            on_halt=on_halt,
            force_terminate=force_terminate,
            quarantine_notice=quarantine_notice,
        )

    def register_delegation(self, parent_id: str, child_id: str) -> None:
        if parent_id not in self._agents or child_id not in self._agents:
            raise KeyError("both parent and child must be registered")
        self._agents[parent_id].delegates.add(child_id)

    def issue_lease(
        self,
        agent_id: str,
        capabilities: Iterable[str],
        ttl_s: float,
        *,
        fencing_epoch: int | None = None,
    ) -> CapabilityLease:
        if agent_id not in self._agents:
            raise KeyError(agent_id)
        if ttl_s <= 0:
            raise ValueError("lease ttl_s must be positive")
        capability_set = tuple(sorted({str(item) for item in capabilities if str(item)}))
        if not capability_set:
            raise ValueError("at least one capability is required")
        epoch = (
            fencing_epoch
            if fencing_epoch is not None
            else self._agents[agent_id].minimum_fencing_epoch
        )
        if epoch < self._agents[agent_id].minimum_fencing_epoch:
            raise ValueError("lease fencing epoch is stale")
        lease = CapabilityLease(
            lease_id=str(uuid.uuid4()),
            agent_id=agent_id,
            capabilities=capability_set,
            expires_at=self._clock() + ttl_s,
            fencing_epoch=epoch,
        )
        self._leases[lease.lease_id] = lease
        return lease

    def validate_lease(self, lease_id: str, capability: str) -> bool:
        lease = self._leases.get(lease_id)
        if lease is None:
            return False
        node = self._agents.get(lease.agent_id)
        return (
            node is not None
            and capability in lease.capabilities
            and lease.valid(self._clock(), node.minimum_fencing_epoch)
            and node.state == AgentState.RUNNING
        )

    def issue_halt(self, command: HaltCommand) -> dict[str, Any]:
        with self._lock:
            error = self._validate_command(command)
            if error:
                return {"success": False, "error": error, "command_id": command.command_id}
            targets = self._resolve_targets(command)
            if not targets:
                return {"success": False, "error": "no targets", "command_id": command.command_id}
            stale_targets = [
                agent_id
                for agent_id in targets
                if command.fencing_epoch < self._agents[agent_id].minimum_fencing_epoch
            ]
            if stale_targets:
                return {
                    "success": False,
                    "error": "stale fencing epoch",
                    "command_id": command.command_id,
                    "stale_targets": sorted(stale_targets),
                }
            self._seen_nonces.add(command.nonce)
            results = [self._halt_agent(agent_id, command) for agent_id in targets]
            report = {
                "success": True,
                "command_id": command.command_id,
                "scope": command.scope.value,
                "issued_by": command.issued_by,
                "targets": len(targets),
                "halted": sum(result["state"] == AgentState.HALTED.value for result in results),
                "force_terminated": sum(
                    result["state"] == AgentState.FORCE_TERMINATED.value for result in results
                ),
                "quarantined": sum(
                    result["state"] == AgentState.QUARANTINED.value for result in results
                ),
                "results": results,
            }
            self._halt_history.append(report)
            return report

    def _validate_command(self, command: HaltCommand) -> str | None:
        key = self._trusted_operators.get(command.issued_by)
        if key is None:
            return "unauthorized operator"
        now = self._clock()
        if not command.verify(key):
            return "invalid signature"
        if command.nonce in self._seen_nonces:
            return "replayed nonce"
        if command.expires_at < now or command.issued_at > now + 30.0:
            return "expired or future-dated command"
        if command.timeout_ms <= 0 or command.timeout_ms > 120_000:
            return "invalid timeout"
        return None

    def _resolve_targets(self, command: HaltCommand) -> list[str]:
        if command.scope == HaltScope.SYSTEM:
            return sorted(self._agents)
        if command.scope == HaltScope.AGENT:
            return [command.target_agent_id] if command.target_agent_id in self._agents else []
        targets: list[str] = []
        stack = [command.target_agent_id]
        visited: set[str] = set()
        while stack:
            agent_id = stack.pop()
            if agent_id in visited or agent_id not in self._agents:
                continue
            visited.add(agent_id)
            targets.append(agent_id)
            stack.extend(self._agents[agent_id].delegates)
        return targets

    def _halt_agent(self, agent_id: str, command: HaltCommand) -> dict[str, Any]:
        node = self._agents[agent_id]
        node.minimum_fencing_epoch = max(node.minimum_fencing_epoch, command.fencing_epoch)
        self._revoke_agent_leases(agent_id)
        node.state = AgentState.HALT_RECEIVED
        acknowledged = False
        error = ""
        if node.locally_controlled:
            if node.on_halt is not None:
                try:
                    ack = node.on_halt(command)
                    acknowledged = ack is not None
                except Exception as exc:  # callback boundary
                    error = f"halt_callback_error:{type(exc).__name__}"
            if acknowledged:
                node.state = AgentState.HALTED
            else:
                try:
                    if node.force_terminate is not None:
                        node.force_terminate()
                    node.state = AgentState.FORCE_TERMINATED
                except Exception as exc:
                    error = f"force_termination_error:{type(exc).__name__}"
                    node.state = AgentState.QUARANTINED
        else:
            node.state = AgentState.QUARANTINED
            if node.quarantine_notice is not None:
                try:
                    node.quarantine_notice(command)
                except Exception as exc:
                    error = f"quarantine_notice_error:{type(exc).__name__}"
        return {
            "agent_id": agent_id,
            "principal": node.principal,
            "locally_controlled": node.locally_controlled,
            "state": node.state.value,
            "ack_received": acknowledged,
            "fencing_epoch": node.minimum_fencing_epoch,
            "error": error,
            "timestamp": self._clock(),
        }

    def _revoke_agent_leases(self, agent_id: str) -> None:
        for lease in self._leases.values():
            if lease.agent_id == agent_id:
                lease.revoked = True

    def save_state(
        self,
        filepath: str | Path,
        *,
        signing_key: Ed25519PrivateKey,
        signing_key_id: str,
    ) -> int:
        """Persist replay, fencing, lease, topology, and history state atomically."""
        if not signing_key_id:
            raise ValueError("signing_key_id is required")
        with self._lock:
            self._state_generation += 1
            payload = {
                "schema": 1,
                "generation": self._state_generation,
                "agents": {
                    agent_id: {
                        "principal": node.principal,
                        "locally_controlled": node.locally_controlled,
                        "state": node.state.value,
                        "delegates": sorted(node.delegates),
                        "minimum_fencing_epoch": node.minimum_fencing_epoch,
                    }
                    for agent_id, node in self._agents.items()
                },
                "seen_nonces": sorted(self._seen_nonces),
                "leases": {lease_id: asdict(lease) for lease_id, lease in self._leases.items()},
                "halt_history": copy.deepcopy(self._halt_history),
            }
            signature = base64.b64encode(signing_key.sign(canonical_json(payload))).decode("ascii")
            _atomic_json_write(
                Path(filepath),
                {
                    "payload": payload,
                    "signing_key_id": signing_key_id,
                    "signature": signature,
                },
            )
            return self._state_generation

    def load_state(
        self,
        filepath: str | Path,
        *,
        trusted_public_keys: dict[str, Ed25519PublicKey],
        minimum_generation: int = 0,
    ) -> int:
        """Authenticate and restore durable anti-replay and fencing state."""
        try:
            snapshot = json.loads(Path(filepath).read_text(encoding="utf-8"))
            payload = snapshot["payload"]
            key_id = str(snapshot["signing_key_id"])
            signature = base64.b64decode(snapshot["signature"], validate=True)
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("invalid kill-switch state snapshot") from exc
        key = trusted_public_keys.get(key_id)
        if key is None:
            raise ValueError(f"untrusted kill-switch state signer: {key_id}")
        try:
            key.verify(signature, canonical_json(payload))
        except InvalidSignature as exc:
            raise ValueError("kill-switch state signature invalid") from exc
        if int(payload.get("schema", 0)) != 1:
            raise ValueError("unsupported kill-switch state schema")
        generation = int(payload.get("generation", 0))
        if generation < minimum_generation:
            raise ValueError("kill-switch state rollback detected")
        try:
            agents_value = payload.get("agents", {})
            restored_agents: dict[str, AgentNode] = {}
            for agent_id, value in agents_value.items():
                existing = self._agents.get(agent_id)
                restored_agents[agent_id] = AgentNode(
                    agent_id=agent_id,
                    principal=str(value["principal"]),
                    locally_controlled=bool(value["locally_controlled"]),
                    state=AgentState(value["state"]),
                    delegates=set(str(item) for item in value.get("delegates", [])),
                    on_halt=existing.on_halt if existing else None,
                    force_terminate=existing.force_terminate if existing else None,
                    quarantine_notice=existing.quarantine_notice if existing else None,
                    minimum_fencing_epoch=int(value.get("minimum_fencing_epoch", 0)),
                )
            restored_leases = {
                lease_id: CapabilityLease(
                    lease_id=str(value["lease_id"]),
                    agent_id=str(value["agent_id"]),
                    capabilities=tuple(str(item) for item in value.get("capabilities", [])),
                    expires_at=float(value["expires_at"]),
                    fencing_epoch=int(value["fencing_epoch"]),
                    revoked=bool(value.get("revoked", False)),
                )
                for lease_id, value in payload.get("leases", {}).items()
            }
            seen_nonces = {str(item) for item in payload.get("seen_nonces", [])}
            history = list(payload.get("halt_history", []))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid kill-switch state payload") from exc
        with self._lock:
            self._agents = restored_agents
            self._leases = restored_leases
            self._seen_nonces = seen_nonces
            self._halt_history = history
            self._state_generation = generation
        return generation

    def get_topology(self) -> dict[str, Any]:
        return {
            agent_id: {
                "state": node.state.value,
                "principal": node.principal,
                "locally_controlled": node.locally_controlled,
                "delegates": sorted(node.delegates),
                "minimum_fencing_epoch": node.minimum_fencing_epoch,
            }
            for agent_id, node in self._agents.items()
        }

    def get_halt_history(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._halt_history)

    def is_agent_halted(self, agent_id: str) -> bool:
        node = self._agents.get(agent_id)
        return node is not None and node.state in {
            AgentState.HALTED,
            AgentState.FORCE_TERMINATED,
            AgentState.QUARANTINED,
        }


def _atomic_json_write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True)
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
