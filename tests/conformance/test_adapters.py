from __future__ import annotations

import subprocess
import sys

from rosetta.adapters import (
    ROSETTA_A2A_EXTENSION_URI,
    a2a_to_envelope,
    mcp_to_envelope,
    parse_a2a_object,
    parse_mcp_request,
    parse_mcp_response,
    stable_sequence,
)


def test_mcp_tools_call_parses_and_separates_evidence():
    raw = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "delete_file", "arguments": {"path": "/tmp/x"}},
    }
    call = parse_mcp_request(raw)
    envelope = mcp_to_envelope(call, human_digest="delete file", agent_declared_tools=[])
    assert envelope.payload.tools_declared == []
    assert envelope.observed_tools == ["delete_file"]


def test_mcp_structured_result_parses():
    result = parse_mcp_response(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {"structuredContent": {"ok": True}, "content": [], "isError": False},
        }
    )
    assert result.structured_content == {"ok": True}


def test_a2a_v1_member_based_parts_parse():
    message = {
        "messageId": "m-1",
        "contextId": "ctx-1",
        "role": "ROLE_USER",
        "parts": [{"text": "perform task"}, {"data": {"x": 1}}],
        "extensions": [ROSETTA_A2A_EXTENSION_URI],
        "metadata": {
            ROSETTA_A2A_EXTENSION_URI: {
                "humanDigest": "perform task",
                "toolsDeclared": ["worker"],
            }
        },
    }
    parsed = parse_a2a_object(message)
    assert len(parsed) == 1
    envelope = a2a_to_envelope(parsed[0])
    assert envelope.payload.content["parts"][0] == {"text": "perform task"}
    assert envelope.payload.tools_declared == ["worker"]


def test_a2a_task_history_parses():
    task = {
        "id": "task-1",
        "contextId": "ctx",
        "history": [
            {"messageId": "u1", "role": "ROLE_USER", "parts": [{"text": "hello"}]},
            {"messageId": "a1", "role": "ROLE_AGENT", "parts": [{"text": "hi"}]},
        ],
    }
    assert [item.message_id for item in parse_a2a_object(task)] == ["u1", "a1"]


def test_stable_sequence_is_cross_process_deterministic(tmp_path):
    code = "from rosetta.adapters import stable_sequence; print(stable_sequence('task-123'))"
    values = [
        subprocess.check_output([sys.executable, "-c", code], text=True).strip() for _ in range(4)
    ]
    assert len(set(values)) == 1
    assert int(values[0]) == stable_sequence("task-123")


def test_mcp_rejects_invalid_shapes_and_ignores_other_methods():
    import pytest

    assert parse_mcp_request({"jsonrpc": "2.0", "method": "ping"}) is None
    with pytest.raises(ValueError):
        parse_mcp_request({"jsonrpc": "2.0", "method": "tools/call", "params": []})
    with pytest.raises(ValueError):
        parse_mcp_request({"jsonrpc": "2.0", "method": "tools/call", "params": {}})
    with pytest.raises(ValueError):
        parse_mcp_request(
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "x", "arguments": []}}
        )
    assert parse_mcp_response({"jsonrpc": "2.0", "id": 1, "result": {"other": True}}) is None


def test_mcp_effect_evidence_and_protocol_metadata():
    raw = {
        "jsonrpc": "2.0",
        "id": "r1",
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": "/tmp/a"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2025-11-25"},
        },
    }
    call = parse_mcp_request(raw)
    assert call.protocol_version == "2025-11-25"
    result = parse_mcp_response(
        {"jsonrpc": "2.0", "id": "r1", "result": {"content": [{"type": "text"}], "isError": True}}
    )
    envelope = mcp_to_envelope(
        call,
        result,
        human_digest="read file and observe error",
        agent_declared_tools=["read_file"],
    )
    assert envelope.observed_effects[0].success is False


def test_a2a_status_legacy_and_validation():
    import pytest

    task = {
        "id": "t",
        "status": {
            "message": {"messageId": "status-1", "role": "agent", "parts": [{"text": "done"}]}
        },
        "input": {"role": "user", "parts": [{"text": "start"}]},
        "output": {"role": "agent", "parts": [{"text": "legacy"}]},
    }
    assert len(parse_a2a_object(task)) == 3
    with pytest.raises(ValueError):
        parse_a2a_object({"role": "system", "parts": []})
    with pytest.raises(ValueError):
        parse_a2a_object({"role": "user", "parts": "bad"})


def test_mcp_jsonrpc_identifier_and_result_boolean_are_strict():
    import pytest

    base = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}},
    }
    for bad_id in (None, True, [], {}):
        with pytest.raises(ValueError):
            parse_mcp_request({**base, "id": bad_id})
    with pytest.raises(ValueError):
        parse_mcp_response(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [], "isError": "false"},
            }
        )
    with pytest.raises(ValueError):
        parse_mcp_response(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": "not-a-list", "isError": False},
            }
        )


def test_mcp_protocol_error_preserves_request_identifier():
    parsed = parse_mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "request-9",
            "error": {"code": -32603, "message": "tool crashed"},
        }
    )
    assert parsed.request_id == "request-9"
    assert parsed.is_error is True
    assert parsed.structured_content["jsonrpc_error"]["code"] == -32603


def test_a2a_v1_requires_message_id_and_valid_parts():
    import pytest

    with pytest.raises(ValueError, match="messageId"):
        parse_a2a_object({"role": "user", "parts": [{"text": "hello"}]})
    with pytest.raises(ValueError, match="exactly one"):
        parse_a2a_object(
            {
                "messageId": "m",
                "role": "user",
                "parts": [{"text": "hello", "data": {"x": 1}}],
            }
        )
    with pytest.raises(ValueError, match="JSON value"):
        parse_a2a_object(
            {"messageId": "m", "role": "user", "parts": [{"data": float("nan")}]},
        )


def test_a2a_data_part_accepts_any_json_value():
    for value in ({"x": 1}, [1, "two"], "scalar", 4, True, None):
        parsed = parse_a2a_object(
            {"messageId": "m", "role": "user", "parts": [{"data": value}]},
        )
        assert parsed[0].parts[0]["data"] == value


def test_a2a_extension_activation_is_explicit():
    import pytest

    message = {
        "messageId": "m",
        "role": "user",
        "parts": [{"text": "hello"}],
        "metadata": {ROSETTA_A2A_EXTENSION_URI: {"humanDigest": "hello", "toolsDeclared": []}},
    }
    with pytest.raises(ValueError, match=r"Message\.extensions"):
        parse_a2a_object(message)
    message["extensions"] = [ROSETTA_A2A_EXTENSION_URI]
    parsed = parse_a2a_object(message)[0]
    assert parsed.extensions == (ROSETTA_A2A_EXTENSION_URI,)
    envelope = a2a_to_envelope(parsed)
    assert envelope.payload.content["extensions"] == [ROSETTA_A2A_EXTENSION_URI]


def test_a2a_extensions_must_be_nonempty_string_array():
    import pytest

    base = {"messageId": "m", "role": "user", "parts": [{"text": "hello"}]}
    for invalid in ("uri", [""], [1], None):
        with pytest.raises(ValueError, match="extensions"):
            parse_a2a_object({**base, "extensions": invalid})


def test_a2a_official_v1_role_enums_wrappers_and_references():
    request = {
        "message": {
            "messageId": "msg-official",
            "contextId": "ctx-official",
            "taskId": "task-parent",
            "role": "ROLE_USER",
            "parts": [{"text": "continue the delegated analysis", "mediaType": "text/plain"}],
            "referenceTaskIds": ["task-source", "task-source"],
        },
        "configuration": {"returnImmediately": False},
    }
    parsed = parse_a2a_object(request)
    assert len(parsed) == 1
    assert parsed[0].role == "user"
    assert parsed[0].reference_task_ids == ("task-source",)
    envelope = a2a_to_envelope(parsed[0])
    assert envelope.payload.content["referenceTaskIds"] == ["task-source"]

    response = {
        "message": {
            "messageId": "msg-response",
            "contextId": "ctx-official",
            "role": 2,
            "parts": [{"text": "done"}],
        }
    }
    assert parse_a2a_object(response)[0].role == "agent"


def test_a2a_rejects_invalid_official_role_reference_and_part_metadata():
    import pytest

    base = {"messageId": "m", "parts": [{"text": "hello"}]}
    for role in ("ROLE_UNSPECIFIED", 0, 3, True):
        with pytest.raises(ValueError, match="role"):
            parse_a2a_object({**base, "role": role})
    with pytest.raises(ValueError, match="referenceTaskIds"):
        parse_a2a_object({**base, "role": "ROLE_USER", "referenceTaskIds": [1]})
    with pytest.raises(ValueError, match="mediaType"):
        parse_a2a_object(
            {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "x", "mediaType": 3}]}
        )
