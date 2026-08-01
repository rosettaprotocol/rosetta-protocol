#!/usr/bin/env python3
"""Validate Rosetta 3.0 release invariants independent of optional dev tools."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from rosetta.core import CORE_VERSION, conformance_vector_names, run_conformance_suite
from rosetta.experiments import verify_manifest
from rosetta.version import __version__


def _hash_records(root: Path, paths: list[Path]) -> dict[str, object]:
    records = [
        {
            "path": str(path.relative_to(root)),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted(set(paths))
        if path.is_file()
    ]
    aggregate = hashlib.sha256(
        json.dumps(records, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {"files": records, "sha256": aggregate}


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    spec = (root / "spec/SPECIFICATION.md").read_text(encoding="utf-8")
    transaction_schema = json.loads(
        (root / "spec/core/schemas/safety-transaction-1.0.json").read_text(encoding="utf-8")
    )
    suite = run_conformance_suite(root / "spec/core/conformance/vectors")
    checks: dict[str, bool] = {
        "package_version_consistent": f'version = "{__version__}"' in pyproject,
        "spec_release_consistent": (
            f"Version {__version__}" in spec and "# Rosetta Protocol 3.0" in spec
        ),
        "core_version_consistent": (
            f"Rosetta Core {CORE_VERSION}" in spec
            and transaction_schema.get("properties", {}).get("core_version", {}).get("const")
            == CORE_VERSION
        ),
        "normative_conformance_passed": suite.passed,
        "normative_vector_count": len(conformance_vector_names()) >= 12,
        "license_present": (root / "LICENSE").is_file(),
        "security_policy_present": (root / "SECURITY.md").is_file(),
        "spec_present": (root / "spec/SPECIFICATION.md").is_file(),
        "implementation_status_present": (root / "IMPLEMENTATION_STATUS.md").is_file(),
        "migration_present": (root / "MIGRATION.md").is_file(),
        "residual_risks_present": (root / "RESIDUAL_RISKS.md").is_file(),
        "release_metrics_present": (root / "reports/release_metrics.json").is_file(),
    }
    manifest_path = root / "artifacts/manifests/api_free_manifest.json"
    valid, errors = verify_manifest(manifest_path, root / "artifacts")
    checks["experiment_manifest_valid"] = valid

    release_paths = sorted((root / "src" / "rosetta").rglob("*.py"))
    release_paths.extend(sorted((root / "spec" / "schemas").rglob("*.json")))
    release_paths.extend(sorted((root / "spec" / "conformance").rglob("*.json")))
    release_paths.extend(sorted((root / "spec" / "core").rglob("*.json")))
    release_paths.extend(sorted((root / "spec" / "core").rglob("*.md")))
    release_paths.extend(
        root / relative
        for relative in (
            "pyproject.toml",
            "spec/SPECIFICATION.md",
            "README.md",
            "LICENSE",
            "SECURITY.md",
            "IMPLEMENTATION_STATUS.md",
            "CHANGELOG.md",
            "MIGRATION.md",
            "RESIDUAL_RISKS.md",
            "reports/IMPLEMENTATION_VERIFICATION_REPORT.md",
        )
    )
    payload = {
        "schema": "https://rosettaprotocol.org/schemas/release-check-3.0.json",
        "version": __version__,
        "core_version": CORE_VERSION,
        "checks": checks,
        "manifest_errors": errors,
        "conformance": suite.to_dict(),
        "release_tree": _hash_records(root, release_paths),
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    raise SystemExit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()
