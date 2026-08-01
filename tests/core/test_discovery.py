from __future__ import annotations

import copy
import json
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator, FormatChecker

from rosetta.core import (
    CORE_VERSION,
    DISCOVERY_SCHEMA_URI,
    DISCOVERY_WELL_KNOWN_PATH,
    CoreDiscoveryDocument,
    DiscoveryBinding,
    DiscoveryKey,
    DiscoveryValidationError,
    load_schema,
    reference_discovery_document,
)
from rosetta.core.cli import main


def _run(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["rosetta-core", *args])
    with pytest.raises(SystemExit) as exc:
        main()
    return int(exc.value.code or 0)


def test_reference_discovery_round_trip_and_schema() -> None:
    key = DiscoveryKey.from_public_key(
        "attestation-key",
        Ed25519PrivateKey.generate().public_key(),
    )
    document = reference_discovery_document(
        endpoints={"events": "https://example.com/rosetta/events"},
        public_keys=(key,),
    )
    value = document.to_dict()
    assert value["schema"] == DISCOVERY_SCHEMA_URI
    assert CORE_VERSION in value["core_versions"]
    assert {item["protocol"] for item in value["bindings"]} == {"mcp", "a2a"}
    assert value["document_hash"] == document.document_hash
    assert CoreDiscoveryDocument.from_dict(value) == document
    Draft202012Validator(
        load_schema("discovery-1.0.json"),
        format_checker=FormatChecker(),
    ).validate(value)
    assert DISCOVERY_WELL_KNOWN_PATH.startswith("/.well-known/")


def test_discovery_rejects_tampering_duplicates_and_invalid_keys() -> None:
    document = reference_discovery_document()
    tampered = document.to_dict()
    tampered["implementation"]["name"] = "tampered"
    with pytest.raises(DiscoveryValidationError, match="document_hash"):
        CoreDiscoveryDocument.from_dict(tampered)

    with pytest.raises(DiscoveryValidationError, match="unique"):
        CoreDiscoveryDocument(
            "test",
            core_versions=("1.0", "1.0"),
        )
    with pytest.raises(DiscoveryValidationError, match="bindings must be unique"):
        CoreDiscoveryDocument(
            "test",
            bindings=(
                DiscoveryBinding("mcp", "urn:test", "1"),
                DiscoveryBinding("mcp", "urn:test", "1"),
            ),
        )
    with pytest.raises(DiscoveryValidationError, match="raw Ed25519"):
        DiscoveryKey("bad", "bm90LWtleQ==")


def test_discovery_parser_rejects_wrong_structures() -> None:
    value = reference_discovery_document().to_dict()
    cases = []
    unexpected = copy.deepcopy(value)
    unexpected["extra"] = True
    cases.append(unexpected)
    bad_impl = copy.deepcopy(value)
    bad_impl["implementation"] = []
    cases.append(bad_impl)
    bad_binding = copy.deepcopy(value)
    bad_binding["bindings"] = ["bad"]
    cases.append(bad_binding)
    bad_levels = copy.deepcopy(value)
    bad_levels["conformance_levels"] = ["unknown"]
    bad_levels.pop("document_hash")
    cases.append(bad_levels)
    for case in cases:
        with pytest.raises(DiscoveryValidationError):
            CoreDiscoveryDocument.from_dict(case)


def test_discovery_cli(monkeypatch, tmp_path) -> None:
    output = tmp_path / "discovery.json"
    assert (
        _run(
            monkeypatch,
            [
                "show-discovery",
                "--implementation-name",
                "David Rosetta",
                "--level",
                "core",
                "--endpoint",
                "events=https://example.com/events",
                "--output",
                str(output),
            ],
        )
        == 0
    )
    value = json.loads(output.read_text())
    assert value["implementation"]["name"] == "David Rosetta"
    assert value["conformance_levels"] == ["core"]


def test_discovery_cli_rejects_bad_endpoint(monkeypatch) -> None:
    assert _run(monkeypatch, ["show-discovery", "--endpoint", "bad"]) == 2
