# Rosetta Protocol 3.0 Implementation Status

## Implemented and tested

- Rosetta Core 1.0 lifecycle records and canonical transaction hashing
- exact request-bound independent authorization
- deterministic policy decision interface and built-in PDP
- OPA policy adapter
- observe, shadow, enforce, and federated modes
- effect containment and non-execution receipts
- attenuating capability chains, revocation, and fencing
- SPIFFE identity validation and resolver interface
- OAuth Rich Authorization Request mapping
- CloudEvents and OpenTelemetry mappings
- signed in-toto-style attestations
- discovery document and schema
- MCP additive metadata binding and pre-forward reference gateway
- A2A extension binding, Agent Card declaration, and pre-forward reference gateway
- built-in action profiles and extensible registry
- Guard/Reflex risk-signal bridge with monotonic authority rule
- packaged normative JSON Schemas
- 12 language-independent conformance vectors
- public schema/vector resource API and CLI
- signed API-free Core and Guard/Reflex experiments
- wheel and source-distribution packaging

## Reference implementation, not complete production service

- JSONL transaction and event stores
- synchronous Python HTTP gateways
- local key files and in-process verification
- built-in profile set
- OPA HTTP integration
- discovery endpoint document generation

## Planned or deployment-specific

- distributed replay protection and nonce service
- managed/HSM-backed keys and rotation automation
- all MCP transports and all A2A bindings
- Go, TypeScript, Java, and Rust implementations
- formal TLA+/Alloy model and proof work
- privacy-preserving cross-principal proofs
- domain certification profiles
- independent external security audit
- large multi-principal red-team testbed
- standards-body adoption and neutral governance transition
