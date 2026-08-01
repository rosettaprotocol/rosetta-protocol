"""API-free safety-metric validation.

The historical name is retained for compatibility. This wrapper reports
honest-traffic intervention costs and does not claim adaptive LLM evaluation.
"""

import json

from rosetta.experiments import run_honest_traffic_cost

if __name__ == "__main__":
    _, summary = run_honest_traffic_cost()
    print(json.dumps(summary, indent=2))
