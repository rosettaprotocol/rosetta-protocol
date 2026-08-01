#!/usr/bin/env python3
"""Run all deterministic API-free Rosetta experiments."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rosetta.experiments import run_all, verify_manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="artifacts")
    parser.add_argument("--iterations", type=int, default=2000)
    args = parser.parse_args()
    manifest = run_all(args.output, iterations=args.iterations)
    manifest_path = Path(args.output) / "manifests" / "api_free_manifest.json"
    valid, errors = verify_manifest(manifest_path, args.output)
    print(json.dumps({"manifest": manifest, "verified": valid, "errors": errors}, indent=2))
    raise SystemExit(0 if valid else 1)


if __name__ == "__main__":
    main()
