# Independent WSL Reproduction Summary

Rosetta Protocol 3.0 was reproduced in a separate environment on 14 July 2026.

## Environment

- Debian GNU/Linux 13 (trixie)
- WSL2, Linux kernel 5.10.16.3
- Python 3.13.5
- Rosetta Protocol 3.0.0 installed in editable mode

## Results

- Regression pipeline: **11/11 stages passed**
- Normative conformance: **12/12 vectors passed**
- Branch-aware overall coverage metric: **85.548%**
- Pytest result: **326 passed, 0 failed, 0 skipped**
- Source provenance: **87/87 recorded source hashes matched the immutable editable release**
- Experiment manifest: Ed25519 signature valid and all recorded result hashes matched
- Third-party dependency audit: no known vulnerabilities reported; the unpublished local Rosetta
  package itself was appropriately skipped by the PyPI advisory lookup

The full independent evidence archive is distributed as a release asset rather than committed to
the source repository. This reproduction is engineering and provenance evidence, not independent
scientific certification of universal agent safety.
