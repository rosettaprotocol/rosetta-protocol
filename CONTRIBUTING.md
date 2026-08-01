# Contributing to Rosetta Protocol

Rosetta welcomes implementation fixes, interoperability feedback, security analysis, new
conformance vectors, protocol bindings, domain profiles, and research reproductions.

## Before opening a pull request

1. Open an issue for architectural or normative changes.
2. Do not disclose security vulnerabilities publicly; follow `SECURITY.md`.
3. Keep Rosetta Core transport neutral and policy-language agnostic.
4. Preserve the invariant that model output cannot create authority.
5. Add tests for every behavioral change and conformance vectors for normative changes.
6. Run the complete local verification suite.

```bash
python -m pip install -e '.[dev]'
pytest -q --cov=rosetta --cov-branch
ruff check src tests examples experiments tools adapters.py regression.py rosetta_auto.py rosetta_realworld.py
ruff format --check src tests examples experiments tools adapters.py regression.py rosetta_auto.py rosetta_realworld.py
mypy src/rosetta
bandit -q -r src/rosetta
python -m rosetta.core.cli run-bundled-conformance
```

## Normative changes

Changes to Rosetta Core schemas, invariants, lifecycle semantics, or protocol bindings require a
Rosetta Standards Proposal (RSP). Begin with an issue titled `RSP: <short title>` and include:

- problem statement;
- proposed normative language;
- security and privacy consequences;
- backward-compatibility analysis;
- conformance-vector changes;
- implementation and migration plan.

## Licensing

By submitting a contribution, you agree that it may be distributed under the repository's Apache
License 2.0 terms and associated patent provisions. Do not contribute material you do not have
permission to license.

## Pull-request expectations

- one coherent change per pull request;
- descriptive commit messages;
- no credentials, private data, or unpublished confidential material;
- documentation and changelog updates where appropriate;
- all continuous-integration checks passing.
