# Reproducibility

## Local verification

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
pytest -q --cov=rosetta --cov-branch
python -m rosetta.core.cli run-bundled-conformance
python regression.py --iterations 5000 --output reports/local/regression.json
```

## Signed API-free evidence

```bash
RUN_DIR="artifacts/runs/$(date -u +%Y%m%dT%H%M%SZ)"
python -m rosetta.experiments --output "$RUN_DIR" --iterations 5000
python -m rosetta.experiments --verify-manifest   "$RUN_DIR/manifests/api_free_manifest.json"
```

## Release integrity

The `release/` directory contains the Ed25519 public verification key, signed release manifest,
SHA-256 list, and verifier used for the immutable 3.0.0 release.

## Independent WSL reproduction

An independent Debian 13 / WSL2 run using Python 3.13.5 reproduced all 326 tests, 12 conformance
vectors, and 11 regression stages, with all 87 recorded source hashes matching the released source.
See `evidence/WSL_REPRODUCTION_SUMMARY.md`.
