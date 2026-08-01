"""Compatibility wrapper for the mechanism-specific LECR experiment."""

import json

from rosetta.experiments import run_lecr_mechanisms

if __name__ == "__main__":
    _, summary = run_lecr_mechanisms()
    print(json.dumps(summary, indent=2))
