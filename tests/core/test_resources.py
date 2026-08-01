from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from rosetta.core import (
    CoreResourceError,
    conformance_vector_names,
    conformance_vector_path,
    core_spec_root,
    load_conformance_vector,
    load_schema,
    schema_names,
    schema_path,
)
from rosetta.core.cli import main


def _run(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["rosetta-core", *args])
    with pytest.raises(SystemExit) as exc:
        main()
    return int(exc.value.code or 0)


def test_normative_resource_api_exposes_schemas_and_vectors() -> None:
    assert core_spec_root().is_dir()
    assert "safety-transaction-1.0.json" in schema_names()
    assert "core-valid-complete.json" in conformance_vector_names()
    assert schema_path("safety-transaction-1.0.json").is_file()
    assert conformance_vector_path("core-valid-complete.json").is_file()
    assert load_schema("safety-transaction-1.0.json")["$schema"].endswith("2020-12/schema")
    assert load_conformance_vector("core-valid-complete.json")["case_id"] == "core-valid-complete"


def test_normative_resource_api_rejects_traversal_and_unknown_names() -> None:
    for name in ("", "../secret.json", "missing.json"):
        with pytest.raises(CoreResourceError):
            schema_path(name)
        with pytest.raises(CoreResourceError):
            conformance_vector_path(name)


def test_core_cli_lists_and_shows_bundled_schemas(monkeypatch, tmp_path: Path) -> None:
    listing = tmp_path / "schemas.json"
    assert _run(monkeypatch, ["list-schemas", "--output", str(listing)]) == 0
    assert "safety-transaction-1.0.json" in json.loads(listing.read_text())["schemas"]

    schema = tmp_path / "schema.json"
    assert (
        _run(
            monkeypatch,
            ["show-schema", "safety-transaction-1.0.json", "--output", str(schema)],
        )
        == 0
    )
    assert json.loads(schema.read_text())["title"]


def test_core_cli_runs_bundled_conformance(monkeypatch, tmp_path: Path) -> None:
    output = tmp_path / "suite.json"
    assert _run(monkeypatch, ["run-bundled-conformance", "--output", str(output)]) == 0
    result = json.loads(output.read_text())
    assert result["passed"] is True
    assert result["total"] >= 8
