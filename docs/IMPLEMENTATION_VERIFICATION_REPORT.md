# Rosetta Protocol 3.0

**Core 1.0 Full Implementation and Verification Report**
Version 3.0.0 | July 2026
Research standards candidate and reference implementation

## 1. Executive Decision

Rosetta Protocol 3.0 implements the complete defined scope of Rosetta Core 1.0 as a protocol-neutral safety transaction, authorization, enforcement, evidence, discovery, and conformance layer. The previous Rosetta 2.6 Guard/Reflex implementation remains available and is integrated as an optional risk-signal provider rather than a universal authorization source.

The release is suitable for publication and external technical evaluation as a **research standards candidate and reference implementation**. It is not production certification. Production deployment still requires domain policy, hardened identity and key management, durable infrastructure, replay protection, operational monitoring, and independent security review.

## 2. Scope Implemented

### 2.1 Universal Lifecycle

Implemented lifecycle records:

- structured `ActionManifest`;
- independently observed `ActionRequest`;
- exact request-bound `AuthorizationGrant`;
- deterministic `PolicyDecisionRecord`;
- observed `EffectReceipt`;
- canonical `SafetyTransaction` with deterministic content hash.

Lifecycle attachment methods enforce order and immutable cross-record bindings.

### 2.2 Authority Separation

The runtime obtains authorization through an independent provider. It rejects absent, invalid, inactive, wrong-type, stale, or mismatched grants. Agent-supplied authorization references cannot become trusted authorization.

### 2.3 Policy and Enforcement

Implemented:

- deterministic built-in PDP;
- OPA adapter;
- deny-all, static-rule, and capability authorizers;
- observe, shadow, enforce, and federated modes;
- pre-forward allow, constrain, deny, challenge, throttle, and quarantine semantics;
- non-execution receipts;
- effect containment validation;
- explicit failure behavior for authorization and verification providers.

### 2.4 Federation

Implemented:

- strict SPIFFE identity parsing;
- workload identity resolver interface;
- bounded `CapabilityScope`;
- signed `CapabilityGrant`;
- full-chain attenuation validation;
- issuer and subject binding;
- validity-window containment;
- fencing epochs;
- ancestor-dominant signed revocation;
- exact action-authorization lineage from capability grant.

### 2.5 Protocol Bindings

Implemented additive bindings and reference gateways for:

- MCP `tools/call`, using namespaced `_meta` intent and receipt records;
- A2A v1-style messages, request/response wrappers, Agent Card extension declarations, delegation lineage, and receipt attachment.

Neither gateway changes host-protocol method, role, task-state, or transport semantics.

### 2.6 Evidence and Discovery

Implemented:

- CloudEvents mapping with disclosure levels;
- bounded OpenTelemetry attributes;
- signed in-toto-style transaction attestations;
- statement and timestamp validation;
- append-only JSONL transaction/event stores;
- `/.well-known/rosetta-core.json` discovery document;
- Ed25519 verification-key declarations;
- public bundled-resource API.

### 2.7 Guard and Reflex Integration

Implemented `RiskSignalProvider` abstraction, no-op provider, and Reflex/LECR bridge. Risk evidence can increase scrutiny or reduce permission but cannot create authority or override deterministic policy.

## 3. Normative Conformance Corpus

The release packages JSON Schemas for every Core lifecycle and interoperability object and 12 deterministic language-independent vectors.

| Vector class | Verified behavior |
|---|---|
| Valid Core | complete portable lifecycle |
| Valid Enforced | complete mediation and contained effect |
| Valid High Assurance | signed authorization, decision, and effect |
| Valid Federated | signed attenuating chain and workload identity |
| Negative effect | effect outside request/authority |
| Negative enforcement | denied action nevertheless executed |
| Negative model authority | allow decision without independent grant rejected by model |
| Negative signature | tampered effect signature |
| Negative revocation | revoked ancestor capability used |
| Negative delegation | issuer mismatch |
| Negative delegation | child expands authority |
| Negative subject | capability belongs to different workload |

The vector runner validates expected conformance, exact issue-code sets, and transaction hashes for conformant cases. Malformed vectors, malformed context records, expectation mismatches, invalid JSON, empty suites, unknown keys, and transaction-model rejection are tested.

## 4. Verification Gates

<!-- RELEASE_METRICS_START -->
| Gate | Result |
|---|---|
| Assertion-based tests | PASS: 326 passed, 0 failed, 0 skipped |
| Branch-aware coverage | PASS: 85.55% against an 85% gate |
| Normative Core vectors | PASS: 12/12 |
| Signed experiment manifest | PASS: Ed25519 signature, artifact hashes, and source-tree hashes |
| Core lifecycle timing | 1.699 ms P50; 2.026 ms P95; 3.232 ms P99; 1.735 ms trimmed mean; 569 lifecycles/s |
| Guard kernel timing | 0.191 ms P50; 0.226 ms P95; 0.408 ms P99; 2,416 operations/s |
| Honest pilot | 0.0% detector false positives; 0.0% interventions |
| Evidence ablation | self-report 0.0%; independent pre-forward block 100.0% |

The Core benchmark covers complete in-process transaction construction, independent static authorization, deterministic policy evaluation, in-memory persistence, CloudEvents construction, and effect containment. It does not include external services or network transit.
<!-- RELEASE_METRICS_END -->

Additional release gates:

| Gate | Result |
|---|---|
| Ruff lint | Required pass |
| Ruff formatting | Required pass |
| Strict mypy | Required pass |
| Bandit package-source scan | Required pass |
| Dependency consistency | Required pass |
| Signed experiment manifest | Required valid signature and file/source hashes |
| Release invariants | Required pass |
| Wheel and source distribution | Required successful build |
| Clean installation | Required import, CLI, schemas, and conformance smoke test |
| Document rendering | Required page-by-page visual review |

## 5. Core API-Free Experiment

`EXP-CORE-UNIVERSAL` exercises eight universal properties:

1. bound authorized request forwards;
2. actual authorized effect remains inside authority;
3. denied request is blocked before forwarding;
4. denied request receives a non-execution receipt;
5. shadow mode forwards while preserving the counterfactual block;
6. shadow effect is explicitly recorded outside authority;
7. critical risk tightens rather than creates authority;
8. MCP, A2A, discovery, and bundled conformance operate successfully.

The generated summary is stored in `artifacts/derived/core_universal_summary.json` and included in the signed manifest.

## 6. Core Lifecycle Benchmark

`EXP-CORE-LIFECYCLE-LATENCY` measures one complete in-process Python lifecycle:

- construct transaction records;
- obtain independent static authorization;
- make deterministic policy decision;
- persist in memory;
- construct CloudEvents evidence;
- record and test effect containment.

It excludes network transit, external PDP latency, durable remote storage, hardware-backed signatures, and semantic model verification. It is a reference-implementation benchmark, not an ecosystem-wide performance guarantee.

## 7. Guard/Reflex Evidence Retained

The API-free evidence package also retains the corrected 2.6 detector experiments:

- independent-evidence ablation;
- LECR mechanism pilot;
- clean split attack with full per-message configured coverage;
- honest authorized-workload intervention cost;
- nominal kernel latency and adversarial-size behavior.

These experiments demonstrate the optional Guard/Reflex layer, not Rosetta Core conformance.

## 8. Security Corrections Preserved from 2.6

The 3.0 branch preserves the completed 2.6 remediation work:

- independent declared/requested/authorized/effect evidence;
- non-suppressible hard-policy enforcement;
- verified-benign-only adaptive calibration;
- corrected multiplicative scale tracking;
- signed crash-safe state;
- explicit verifier-outage policy;
- Ed25519 provenance and signed halt/fencing controls;
- collision-resistant pair identities;
- bounded extraction and payload handling;
- strict Tier-4 output parsing;
- privacy-bounded signed audit metadata;
- assertion-based test suite and signed experiment provenance.

## 9. Architecture Acceptance Results

### 9.1 No Authority from Agent Output

The transaction model rejects an allow decision when no active bound authorization exists. The reference runtime also denies by default on provider failure or invalid return types.

### 9.2 Complete Request Binding

Authorization, policy decision, effect receipt, capability lineage, OAuth authorization details, and telemetry all bind to the observed request fingerprint.

### 9.3 Enforcement Ordering

The gateways evaluate authorization and policy before forwarding. Hard denial is not suppressed by detector warmup, alert refractory state, or regime state.

### 9.4 Effect Handling

Success, partial effect, upstream JSON-RPC errors, malformed responses, transport errors, capacity exhaustion, duplicate in-flight identifiers, and non-execution produce explicit lifecycle results.

### 9.5 Federation

The validator traverses the complete capability chain and rejects cycles, missing ancestors, signature problems, inactive grants, subject mismatch, scope expansion, time expansion, stale fencing, issuer mismatch, revocation, and authorization-lineage mismatch.

## 10. Packaging and Portability

The installable wheel includes:

- Python runtime;
- Core schemas;
- conformance vectors;
- CLI commands;
- MCP/A2A gateway commands.

The source distribution additionally includes tests, examples, tools, canonical Markdown specification, reports, and evidence artifacts.

The public resource API permits schema and vector use from a normal installation without repository-relative paths.

## 11. Remaining Limitations

The following are deliberately not represented as complete:

- production-grade distributed replay cache;
- hardware-backed or managed key infrastructure;
- complete implementation of every MCP transport and A2A binding;
- regulatory certification;
- universal domain ontology;
- arbitrary covert-channel detection;
- cross-principal forced termination;
- large-scale independent red-team validation;
- independent non-Python implementation;
- formal proof of the complete state machine.

## 12. Release Classification

**PASS for the defined research-reference and standards-candidate scope.**

The release can be used to:

- submit Rosetta as a concrete universal agent-safety architecture;
- invite independent implementation and standards review;
- build MCP/A2A extension proposals;
- conduct high-fidelity pilots;
- compare language-independent implementations through the conformance corpus.

It must not be described as universal safety certification or proof that all agent behavior is safe.
