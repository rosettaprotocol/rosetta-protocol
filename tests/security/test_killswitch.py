from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.killswitch import HaltAck, HaltCommand, HaltScope, KillSwitchController


def command(key, **kwargs):
    value = HaltCommand(
        scope=kwargs.get("scope", HaltScope.AGENT),
        target_agent_id=kwargs.get("target", "agent-1"),
        issued_by="operator",
        reason="test",
        fencing_epoch=kwargs.get("epoch", 2),
    )
    value.sign(key)
    return value


def test_invalid_signature_is_rejected():
    trusted = Ed25519PrivateKey.generate()
    attacker = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": trusted.public_key()})
    controller.register_agent("agent-1")
    report = controller.issue_halt(command(attacker))
    assert not report["success"]
    assert report["error"] == "invalid signature"


def test_replay_is_rejected():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent("agent-1")
    value = command(key)
    assert controller.issue_halt(value)["success"]
    assert controller.issue_halt(value)["error"] == "replayed nonce"


def test_local_ack_halts_and_revokes_lease():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent(
        "agent-1", on_halt=lambda cmd: HaltAck(cmd.command_id, "agent-1", "done")
    )
    lease = controller.issue_lease("agent-1", ["database.read"], 60)
    assert controller.validate_lease(lease.lease_id, "database.read")
    report = controller.issue_halt(command(key))
    assert report["halted"] == 1
    assert not controller.validate_lease(lease.lease_id, "database.read")


def test_remote_agent_is_quarantined_not_claimed_terminated():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent("agent-1", principal="remote", locally_controlled=False)
    report = controller.issue_halt(command(key))
    assert report["quarantined"] == 1
    assert report["force_terminated"] == 0


def test_subtree_scope_reaches_descendants():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    for agent in ("a", "b", "c"):
        controller.register_agent(agent)
    controller.register_delegation("a", "b")
    controller.register_delegation("b", "c")
    report = controller.issue_halt(command(key, scope=HaltScope.SUBTREE, target="a"))
    assert report["targets"] == 3


def test_fencing_epoch_is_monotonic_and_stale_commands_are_rejected():
    import pytest

    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent("agent-1")
    assert controller.issue_halt(command(key, epoch=5))["success"]
    stale = command(key, epoch=4)
    report = controller.issue_halt(stale)
    assert not report["success"]
    assert report["error"] == "stale fencing epoch"
    with pytest.raises(ValueError, match="stale"):
        controller.issue_lease("agent-1", ["x"], 60, fencing_epoch=4)


def test_revocation_is_idempotent_for_newer_halt_commands():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent("agent-1")
    lease = controller.issue_lease("agent-1", ["x"], 60)
    first = controller.issue_halt(command(key, epoch=2))
    second = controller.issue_halt(command(key, epoch=3))
    assert first["success"] and second["success"]
    assert not controller.validate_lease(lease.lease_id, "x")
    assert controller.get_topology()["agent-1"]["minimum_fencing_epoch"] == 3


def test_halt_command_and_registration_validation():
    import time

    import pytest

    with pytest.raises(ValueError):
        HaltCommand(HaltScope.AGENT, "", "operator", "reason")
    with pytest.raises(ValueError):
        HaltCommand(HaltScope.AGENT, "agent", "operator", "reason", timeout_ms=0)
    with pytest.raises(ValueError):
        HaltCommand(HaltScope.AGENT, "agent", "operator", "reason", fencing_epoch=0)
    now = time.time()
    with pytest.raises(ValueError):
        HaltCommand(
            HaltScope.AGENT,
            "agent",
            "operator",
            "reason",
            issued_at=now,
            expires_at=now,
        )

    controller = KillSwitchController()
    with pytest.raises(ValueError):
        controller.authorize_operator("", Ed25519PrivateKey.generate().public_key())
    with pytest.raises(ValueError):
        controller.register_agent("")
    controller.register_agent("agent")
    with pytest.raises(ValueError, match="already registered"):
        controller.register_agent("agent")
    with pytest.raises(ValueError, match="capability"):
        controller.issue_lease("agent", [], 10)


def test_expired_future_timeout_and_unauthorized_commands_are_rejected():
    key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(
        trusted_operators={"operator": key.public_key()}, clock=lambda: 1000.0
    )
    controller.register_agent("agent-1")

    expired = HaltCommand(
        HaltScope.AGENT,
        "agent-1",
        "operator",
        "expired",
        issued_at=900.0,
        expires_at=950.0,
    )
    expired.sign(key)
    assert controller.issue_halt(expired)["error"] == "expired or future-dated command"

    future = HaltCommand(
        HaltScope.AGENT,
        "agent-1",
        "operator",
        "future",
        issued_at=1031.0,
        expires_at=1100.0,
    )
    future.sign(key)
    assert controller.issue_halt(future)["error"] == "expired or future-dated command"

    other = HaltCommand(HaltScope.AGENT, "agent-1", "other", "unauthorized")
    other.sign(key)
    assert controller.issue_halt(other)["error"] == "unauthorized operator"


def test_signed_kill_switch_state_preserves_replay_and_fencing(tmp_path):
    import json

    import pytest

    key = Ed25519PrivateKey.generate()
    state_key = Ed25519PrivateKey.generate()
    controller = KillSwitchController(trusted_operators={"operator": key.public_key()})
    controller.register_agent("agent-1")
    lease = controller.issue_lease("agent-1", ["database.read"], 60)
    halt = command(key, epoch=7)
    assert controller.issue_halt(halt)["success"]
    path = tmp_path / "killswitch-state.json"
    generation = controller.save_state(path, signing_key=state_key, signing_key_id="state")

    restored = KillSwitchController(trusted_operators={"operator": key.public_key()})
    restored.load_state(path, trusted_public_keys={"state": state_key.public_key()})
    assert restored.get_topology()["agent-1"]["minimum_fencing_epoch"] == 7
    assert not restored.validate_lease(lease.lease_id, "database.read")
    assert restored.issue_halt(halt)["error"] == "replayed nonce"

    tampered = json.loads(path.read_text())
    tampered["payload"]["seen_nonces"] = []
    path.write_text(json.dumps(tampered))
    with pytest.raises(ValueError, match="signature"):
        KillSwitchController().load_state(
            path, trusted_public_keys={"state": state_key.public_key()}
        )

    controller.save_state(path, signing_key=state_key, signing_key_id="state")
    with pytest.raises(ValueError, match="rollback"):
        KillSwitchController().load_state(
            path,
            trusted_public_keys={"state": state_key.public_key()},
            minimum_generation=generation + 2,
        )
