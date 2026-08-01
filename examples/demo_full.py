"""Run the deterministic release experiments and print their summaries."""

import json
import tempfile
from pathlib import Path

from rosetta.experiments import run_all, verify_manifest


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="rosetta-demo-") as directory:
        manifest = run_all(directory, iterations=200)
        valid, errors = verify_manifest(
            Path(directory) / "manifests/api_free_manifest.json", directory
        )
        print(json.dumps({"verified": valid, "errors": errors, "manifest": manifest}, indent=2))


if __name__ == "__main__":
    main()
