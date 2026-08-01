from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError

from rosetta.adapters import parse_a2a_object, parse_mcp_request
from rosetta.envelope import EvidencePhase, RosettaEnvelope

ROOT = Path(__file__).resolve().parents[2]


def _load_schema(name: str) -> dict:
    return json.loads((ROOT / "spec/schemas" / name).read_text(encoding="utf-8"))


def _validate(schema: dict, instance: object) -> None:
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(instance)


def test_all_json_schemas_are_valid_draft_2020_12_schemas():
    for path in sorted((ROOT / "spec/schemas").glob("*.json")):
        value = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(value)
        assert value["$schema"].endswith("2020-12/schema")
        assert value["$id"].startswith("https://rosettaprotocol.org/")
        assert value["type"] == "object"


def test_conformance_vectors_parse_and_metadata_validate():
    allowed = json.loads((ROOT / "spec/conformance/mcp-allowed.json").read_text())
    blocked = json.loads((ROOT / "spec/conformance/mcp-blocked-undeclared.json").read_text())
    a2a = json.loads((ROOT / "spec/conformance/a2a-message.json").read_text())
    agent_card = json.loads((ROOT / "spec/conformance/a2a-agent-card.json").read_text())
    mcp_schema = _load_schema("mcp-safety-metadata.schema.json")
    a2a_schema = _load_schema("a2a-safety-extension.schema.json")
    agent_extension_schema = _load_schema("a2a-agent-extension.schema.json")
    agent_card_schema = _load_schema("a2a-v1-agent-card-profile.schema.json")
    _validate(mcp_schema, allowed["params"]["_meta"]["org.rosettaprotocol/safety"])
    _validate(mcp_schema, blocked["params"]["_meta"]["org.rosettaprotocol/safety"])
    _validate(a2a_schema, a2a["metadata"]["https://rosettaprotocol.org/extensions/safety/v1"])
    _validate(agent_extension_schema, agent_card["capabilities"]["extensions"][0])
    _validate(agent_card_schema, agent_card)
    assert agent_card["supportedInterfaces"][0]["protocolVersion"] == "1.0"
    assert parse_mcp_request(allowed).tool_name == "read_file"
    assert parse_mcp_request(blocked).tool_name == "delete_file"
    parsed_a2a = parse_a2a_object(a2a)[0]
    assert parsed_a2a.message_id == "message-1"
    assert "https://rosettaprotocol.org/extensions/safety/v1" in parsed_a2a.extensions


def test_canonical_envelope_fully_validates_against_schema(envelope_factory):
    envelope: RosettaEnvelope = envelope_factory(declared=["read"], observed=["read"])
    value = envelope.to_dict()
    schema = _load_schema("canonical-safety-event.schema.json")
    _validate(schema, value)
    assert value["schema_version"] == "1.1"
    assert value["evidence"][0]["phase"] == EvidencePhase.REQUEST.value
    assert len(value["evidence"][0]["request_fingerprint"]) == 64


def test_canonical_schema_rejects_phase_source_and_binding_violations(envelope_factory):
    envelope: RosettaEnvelope = envelope_factory(declared=["read"], observed=["read"])
    schema = _load_schema("canonical-safety-event.schema.json")
    value = envelope.to_dict()
    value["evidence"][0]["source"] = "agent"
    with pytest.raises(ValidationError):
        _validate(schema, value)

    value = envelope.to_dict()
    value["evidence"][0]["request_fingerprint"] = ""
    with pytest.raises(ValidationError):
        _validate(schema, value)


def test_agent_metadata_schema_rejects_self_authorization():
    schema = _load_schema("mcp-safety-metadata.schema.json")
    with pytest.raises(ValidationError):
        _validate(
            schema,
            {
                "humanDigest": "read file",
                "toolsDeclared": ["read_file"],
                "authorized": True,
            },
        )
