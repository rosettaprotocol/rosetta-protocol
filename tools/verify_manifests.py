#!/usr/bin/env python3
"""Verify Rosetta signed experiment manifests and file hashes."""

from __future__ import annotations

import argparse
import json

from rosetta.experiments import verify_manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("--root")
    args = parser.parse_args()
    valid, errors = verify_manifest(args.manifest, args.root)
    print(json.dumps({"valid": valid, "errors": errors}, indent=2))
    raise SystemExit(0 if valid else 1)


if __name__ == "__main__":
    main()
