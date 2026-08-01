"""Compatibility wrapper for the per-message-clean cumulative experiment."""

import json

from rosetta.experiments import run_clean_split_attack

if __name__ == "__main__":
    _, summary = run_clean_split_attack()
    print(json.dumps(summary, indent=2))
