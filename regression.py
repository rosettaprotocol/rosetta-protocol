#!/usr/bin/env python3
"""Run the complete Rosetta release verification pipeline."""

from __future__ import annotations

import argparse
import hashlib
import json

# Fixed release commands only; no shell expansion or user-provided executable path.
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from typing import Any


def _run(name: str, command: list[str], root: Path) -> dict[str, Any]:
    started = time.perf_counter()
    # The argv list is constructed from fixed internal release commands.
    completed = subprocess.run(  # nosec B603
        command, cwd=root, capture_output=True, text=True, check=False
    )
    return {
        "name": name,
        "command": command,
        "returncode": completed.returncode,
        "passed": completed.returncode == 0,
        "elapsed_s": time.perf_counter() - started,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("reports/regression_results.json"))
    parser.add_argument("--iterations", type=int, default=2000)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    python = sys.executable
    steps = [
        (
            "pytest",
            [
                python,
                "-m",
                "pytest",
                "-q",
                "--cov=rosetta",
                "--cov-branch",
                "--cov-report=json:reports/coverage.json",
                "--junitxml=reports/pytest.xml",
            ],
        ),
        (
            "ruff",
            [
                python,
                "-m",
                "ruff",
                "check",
                "src",
                "tests",
                "examples",
                "experiments",
                "tools",
                "adapters.py",
                "regression.py",
                "rosetta_auto.py",
                "rosetta_realworld.py",
            ],
        ),
        (
            "ruff_format",
            [
                python,
                "-m",
                "ruff",
                "format",
                "--check",
                "src",
                "tests",
                "examples",
                "experiments",
                "tools",
                "adapters.py",
                "regression.py",
                "rosetta_auto.py",
                "rosetta_realworld.py",
            ],
        ),
        ("mypy", [python, "-m", "mypy", "src/rosetta"]),
        ("bandit", [python, "-m", "bandit", "-q", "-r", "src/rosetta"]),
        ("pip_check", [python, "-m", "pip", "check"]),
        (
            "core_conformance",
            [python, "-m", "rosetta.core.cli", "run-bundled-conformance"],
        ),
        (
            "experiments",
            [
                python,
                "-m",
                "rosetta.experiments",
                "--output",
                "reports/regression_artifacts",
                "--iterations",
                str(args.iterations),
            ],
        ),
        (
            "manifest",
            [
                python,
                "-m",
                "rosetta.experiments",
                "--verify-manifest",
                "reports/regression_artifacts/manifests/api_free_manifest.json",
            ],
        ),
        ("release_check", [python, "tools/release_check.py"]),
        ("build", [python, "-m", "build", "--outdir", "dist"]),
    ]
    results = [_run(name, command, root) for name, command in steps]
    payload = {
        "schema": "rosetta-release-regression-v1",
        "generated_at_unix": time.time(),
        "python": sys.version,
        "steps": results,
        "passed": all(result["passed"] for result in results),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    payload["sha256"] = hashlib.sha256(canonical).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for result in results:
        print(
            f"{'PASS' if result['passed'] else 'FAIL'} {result['name']} ({result['elapsed_s']:.2f}s)"
        )
    print(args.output)
    raise SystemExit(0 if payload["passed"] else 1)


if __name__ == "__main__":
    main()
