# Changelog

## 3.0.0 - July 2026

### Universal Core architecture

- Split Rosetta into Core, Guard, Reflex, and Detect layers.
- Added the protocol-neutral Agent Safety Transaction lifecycle.
- Added structured intent, independent request observation, exact authorization, policy decisions, effect receipts, and canonical hashes.
- Added observe, shadow, enforce, and federated deployment modes.

### Identity, authority, and federation

- Added strict SPIFFE workload identity validation.
- Added attenuating capability scopes and complete delegation-chain verification.
- Added signed capability grants, signed revocations, fencing epochs, ancestor-dominant revocation, and exact authorization lineage.
- Added OAuth RFC 9396 Rich Authorization Request mapping.
- Added deterministic and OPA policy interfaces.

### MCP and A2A

- Added namespaced MCP intent/receipt metadata that preserves MCP semantics.
- Added URI-identified A2A extension data and Agent Card declaration helpers.
- Added pre-forward MCP and A2A reference gateways with lifecycle receipts and fail-safe error handling.

### Evidence and interoperability

- Added CloudEvents and OpenTelemetry mappings.
- Added signed in-toto-style attestations.
- Added well-known discovery document.
- Added packaged schemas, resource API, CLI, and 12 language-independent conformance vectors.

### Reflexon integration

- Added Guard/Reflex risk-signal provider interface.
- Preserved the rule that adaptive or probabilistic evidence may tighten but never expand authority.

### Verification

- Added Core universal-behavior and complete-lifecycle latency experiments.
- Expanded tests, branch-aware coverage, static analysis, signed manifests, packaging, and clean-install release gates.

## 2.6.0 - July 2026

- Completed remediation of the 2.5/v6 prototype.
- Implemented independent observed action evidence, non-suppressible critical enforcement, signed state, corrected calibration, hardened gateways, production Ed25519 records, bounded parsing, strict model-verifier output, and reproducible tests and experiments.
