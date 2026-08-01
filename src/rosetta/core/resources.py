"""Access Rosetta Core normative schemas and conformance vectors.

The wheel embeds the language-independent ``spec/core`` corpus. Editable
source installs fall back to the repository copy. Consumers should use this
module rather than assume a filesystem layout.
"""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any


class CoreResourceError(ValueError):
    """Raised when a requested normative resource is absent or malformed."""


def _packaged_root() -> Path:
    return Path(str(files("rosetta.core").joinpath("spec")))


def _repository_root() -> Path:
    return Path(__file__).resolve().parents[3] / "spec" / "core"


def core_spec_root() -> Path:
    """Return the available normative Core corpus root.

    Packaged resources take precedence. The repository fallback makes the same
    API work for editable installs and direct source execution.
    """

    packaged = _packaged_root()
    if packaged.is_dir():
        return packaged
    repository = _repository_root()
    if repository.is_dir():
        return repository
    raise CoreResourceError("Rosetta Core normative resource corpus is unavailable")


def schema_names() -> tuple[str, ...]:
    """Return bundled JSON Schema filenames in deterministic order."""

    return tuple(path.name for path in sorted((core_spec_root() / "schemas").glob("*.json")))


def conformance_vector_names() -> tuple[str, ...]:
    """Return bundled conformance-vector filenames in deterministic order."""

    root = core_spec_root() / "conformance" / "vectors"
    return tuple(path.name for path in sorted(root.glob("*.json")))


def schema_path(name: str) -> Path:
    """Resolve one bundled schema by filename, preventing path traversal."""

    return _safe_resource(core_spec_root() / "schemas", name, "schema")


def conformance_vector_path(name: str) -> Path:
    """Resolve one bundled conformance vector by filename."""

    return _safe_resource(
        core_spec_root() / "conformance" / "vectors",
        name,
        "conformance vector",
    )


def load_schema(name: str) -> dict[str, Any]:
    """Load one bundled schema as a JSON object."""

    return _load_object(schema_path(name), "schema")


def load_conformance_vector(name: str) -> dict[str, Any]:
    """Load one bundled conformance vector as a JSON object."""

    return _load_object(conformance_vector_path(name), "conformance vector")


def _safe_resource(root: Path, name: str, kind: str) -> Path:
    if not isinstance(name, str) or not name or Path(name).name != name:
        raise CoreResourceError(f"invalid {kind} name")
    path = root / name
    if not path.is_file():
        raise CoreResourceError(f"unknown Rosetta Core {kind}: {name}")
    return path


def _load_object(path: Path, kind: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CoreResourceError(f"unable to load Rosetta Core {kind}: {path.name}") from exc
    if not isinstance(value, dict):
        raise CoreResourceError(f"Rosetta Core {kind} must contain a JSON object")
    return value
