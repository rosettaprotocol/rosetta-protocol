"""Run all deterministic experiments and emit signed release evidence."""

import json

from rosetta.experiments import run_all

if __name__ == "__main__":
    print(json.dumps(run_all("artifacts", iterations=2000), indent=2))
