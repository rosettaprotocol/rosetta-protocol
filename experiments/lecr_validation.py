"""Compatibility wrapper for declared-observed manifest ablation."""

import json

from rosetta.experiments import run_independent_manifest_ablation

if __name__ == "__main__":
    _, summary = run_independent_manifest_ablation()
    print(json.dumps(summary, indent=2))
