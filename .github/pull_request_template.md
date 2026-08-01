## Summary

## Type of change

- [ ] Implementation fix
- [ ] Documentation
- [ ] Test or research evidence
- [ ] Normative Core / schema / conformance change (RSP required)
- [ ] Security hardening

## Safety and compatibility

- [ ] Model output still cannot create authority
- [ ] Delegation does not expand authority
- [ ] Revocation and fencing remain dominant
- [ ] Effect containment is preserved
- [ ] Backward compatibility or migration impact is documented

## Verification

- [ ] Tests added or updated
- [ ] Conformance vectors added or updated when normative
- [ ] `pytest -q --cov=rosetta --cov-branch`
- [ ] Ruff, mypy, Bandit, and bundled conformance pass
- [ ] No credentials, private data, or private signing keys are included
