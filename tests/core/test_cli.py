from __future__ import annotations

import json
import sys

import pytest

from rosetta.core import (
    ACTION_AGENT_DELEGATE,
    ACTION_TOOL_CALL,
    PROFILE_AGENT_DELEGATION,
    PROFILE_TOOL,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    inject_a2a_intent,
    inject_mcp_intent,
)
from rosetta.core.cli import main


def _run(monkeypatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["rosetta-core", *args])
    with pytest.raises(SystemExit) as exc:
        main()
    return int(exc.value.code or 0)


def test_cli_validate_transaction_and_emit_event(monkeypatch, tmp_path, core_transaction) -> None:
    transaction_path = tmp_path / "transaction.json"
    transaction_path.write_text(json.dumps(core_transaction.to_dict()), encoding="utf-8")
    report_path = tmp_path / "report.json"
    assert (
        _run(
            monkeypatch,
            ["validate-transaction", str(transaction_path), "--output", str(report_path)],
        )
        == 0
    )
    assert json.loads(report_path.read_text())["conformant"] is True
    event_path = tmp_path / "event.json"
    assert (
        _run(
            monkeypatch,
            [
                "emit-cloudevent",
                str(transaction_path),
                "--disclosure",
                "full",
                "--output",
                str(event_path),
            ],
        )
        == 0
    )
    assert json.loads(event_path.read_text())["specversion"] == "1.0"


def test_cli_validate_mcp(monkeypatch, tmp_path) -> None:
    manifest = ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "read",
        "Read an approved report",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"status": "succeeded"},
    )
    message = inject_mcp_intent(
        {
            "jsonrpc": "2.0",
            "id": "request-cli",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        },
        manifest,
        TaskContext("task-cli", "trace-cli", "read"),
    )
    source = tmp_path / "mcp.json"
    output = tmp_path / "mcp-transaction.json"
    source.write_text(json.dumps(message), encoding="utf-8")
    assert (
        _run(
            monkeypatch,
            [
                "validate-mcp",
                str(source),
                "--principal-id",
                "principal",
                "--agent-id",
                "agent",
                "--output",
                str(output),
            ],
        )
        == 0
    )
    assert json.loads(output.read_text())["request"]["resource"] == "mcp:tool:read_file"


def test_cli_validate_a2a(monkeypatch, tmp_path) -> None:
    recipient = IdentityRef("remote", "remote-agent", "e2", "r2")
    manifest = ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate",
        "Delegate task",
        Reversibility.REVERSIBLE,
        ImpactClass.MEDIUM,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=("a2a:agent:remote-agent",),
        expected_effect={"delegation_status": "accepted"},
    )
    message = inject_a2a_intent(
        {
            "messageId": "message-cli",
            "role": "ROLE_USER",
            "parts": [{"text": "research"}],
        },
        manifest,
        TaskContext("task-cli", "trace-cli", "delegate"),
    )
    request = {
        "jsonrpc": "2.0",
        "id": "rpc-cli",
        "method": "SendMessage",
        "params": {"message": message},
    }
    source = tmp_path / "a2a.json"
    output = tmp_path / "a2a-transaction.json"
    source.write_text(json.dumps(request), encoding="utf-8")
    assert (
        _run(
            monkeypatch,
            [
                "validate-a2a",
                str(source),
                "--recipient-agent-id",
                "remote-agent",
                "--recipient-principal-id",
                "remote",
                "--recipient-execution-id",
                "e2",
                "--recipient-runtime-id",
                "r2",
                "--output",
                str(output),
            ],
        )
        == 0
    )
    assert json.loads(output.read_text())["request"]["resource"] == "a2a:agent:remote-agent"


def test_cli_reports_invalid_json(monkeypatch, tmp_path, capsys) -> None:
    path = tmp_path / "invalid.json"
    path.write_text("[]", encoding="utf-8")
    code = _run(monkeypatch, ["validate-transaction", str(path)])
    assert code == 2
    assert "must contain a JSON object" in capsys.readouterr().err
