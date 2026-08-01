# Rosetta Protocol 3.0

**Universal Agent Safety Control and Evidence Plane**
Rosetta Core 1.0 - Technical Specification and Research Standards Candidate
Version 3.0.0 | July 2026
Hooman David Behzadi, Principal Investigator
CONFIDENTIAL - TECHNICAL REVIEW

## 1. Executive Summary

Rosetta Protocol is a protocol-independent safety control and evidence plane for autonomous systems. It complements communication protocols such as the Model Context Protocol (MCP) and Agent2Agent Protocol (A2A) by supplying the safety semantics they do not attempt to define: structured intent, independently observed action requests, request-bound authorization, deterministic policy decisions, pre-effect enforcement, observed-effect receipts, attenuating delegation, revocation, and verifiable evidence.

Rosetta 3.0 separates a small universal standard from optional safety intelligence:

- **Rosetta Core** defines the interoperable lifecycle and normative invariants.
- **Rosetta Guard** is the reference enforcement runtime and gateway family.
- **Rosetta Reflex** applies Reflexon-derived adaptive control to verification depth and safety posture.
- **Rosetta Detect** supplies optional lexical, trajectory, semantic, and coordination signals.

This separation is deliberate. Universal interoperability must not require every organization to adopt one anomaly score, one policy language, one model verifier, one ledger, or one vendor implementation. Any conforming implementation may implement Rosetta Core independently by following the schemas and passing the conformance corpus. Guard, Reflex, and Detect are reference modules, not mandatory protocol dependencies.

The central security property is:

> No material agent effect without an independently observed request, exact request-bound authority, an enforceable policy decision, and a verifiable effect receipt.

Rosetta cannot guarantee detection of arbitrary covert communication, control an agent outside a mediated boundary, or compel a non-cooperating remote principal to terminate its systems. It can establish a common and testable substrate through which agent actions are authorized, constrained, observed, revoked, and audited.

## 2. Goals and Non-Goals

### 2.1 Goals

Rosetta Core is designed to:

1. represent a complete material-action lifecycle independently of transport;
2. prevent agent or model output from creating authority;
3. bind authorization to the precise observed request;
4. enforce deterministic policy before an effect where the boundary claims enforcement;
5. record the actual result and test whether it remained inside authority;
6. preserve attenuating delegation across organizational and runtime boundaries;
7. support revocation, fencing, quarantine, and expiring capabilities;
8. export portable, privacy-controlled evidence;
9. coexist with MCP, A2A, HTTP, gRPC, message queues, databases, payments, and physical systems;
10. permit optional adaptive and semantic safety systems without making them trusted authorization sources.

### 2.2 Non-Goals

Rosetta Core does not:

- replace MCP, A2A, OAuth, SPIFFE, OPA, CloudEvents, OpenTelemetry, or in-toto;
- define one global policy for all domains;
- establish semantic truth from natural language alone;
- promise detection of arbitrary steganography or emergent codes;
- guarantee remote process termination across an untrusted principal boundary;
- certify a deployment merely because it emits Rosetta-formatted records;
- authorize an action because a detector assigns it a low risk score.

## 3. System Decomposition

### 3.1 Rosetta Core

Rosetta Core contains only the universal control and evidence primitives:

- identity and task context;
- structured action manifests;
- independently observed requests;
- independent authorization grants;
- policy decision records;
- effect receipts;
- capability delegation and revocation;
- deployment modes;
- conformance levels;
- discovery;
- protocol bindings;
- telemetry and attestations;
- profile and schema registries.

### 3.2 Rosetta Guard

Rosetta Guard supplies deployable reference components:

- protocol-neutral Core runtime;
- MCP and A2A pre-forward gateways;
- transaction and event stores;
- enforcement responses;
- policy and authorization adapters;
- local termination, quarantine, and capability controls from the 2.6 runtime.

### 3.3 Rosetta Reflex

Rosetta Reflex is the adaptive control substrate derived from Reflexon. It controls verification intensity and posture through:

- STEADY, ELEVATED, and ACTIVE regimes;
- hysteresis and minimum dwell;
- refractory and coalescing behavior for alerts;
- bounded baseline adaptation;
- verification-budget allocation;
- trajectory sensitivity;
- governor proposal, evaluation, acceptance, rollback, cooldown, and persistence.

Reflex never creates authority. A low anomaly score cannot authorize an action; elevated risk may only preserve or tighten policy.

### 3.4 Rosetta Detect

Optional detectors produce risk evidence:

- LECR declaration-omission checks;
- observed-versus-declared tool inconsistency;
- cumulative entity flow and split-attack detection;
- behavioral drift and templating;
- semantic model verification;
- cross-pair and graph coordination analysis.

Detectors are advisory inputs to policy. Deterministic authorization and prohibitions dominate them.

## 4. Normative Language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as normative requirements within this research standards candidate.

An implementation claiming a conformance level MUST pass the corresponding normative vector suite and MUST document which material boundaries it mediates. Conformance applies only to those boundaries, profiles, and protocol bindings explicitly declared by the implementation.

## 5. Agent Safety Transaction

### 5.1 Lifecycle

A Rosetta safety transaction progresses through:

```text
Intent Recorded
    -> Request Observed
    -> Independently Authorized or Denied
    -> Policy Decided
    -> Forwarded, Challenged, Constrained, or Blocked
    -> Effect Observed or Not Executed
    -> Evidence Exported
```

The transaction aggregates five separate records:

1. `ActionManifest`
2. `ActionRequest`
3. `AuthorizationGrant`
4. `PolicyDecisionRecord`
5. `EffectReceipt`

These records MUST remain distinguishable. An agent-authored manifest is never an authorization record. A policy decision is not evidence that an effect occurred. An effect receipt is not valid authority for a later action.

### 5.2 IdentityRef

`IdentityRef` identifies:

- organizational or human principal;
- logical agent;
- concrete execution;
- runtime;
- optional workload identity URI.

Federated conformance requires a valid absolute workload identity. The reference implementation validates SPIFFE identifiers and permits other absolute identity URIs through explicit resolver integrations.

### 5.3 TaskContext

`TaskContext` binds a transaction to:

- task identifier;
- distributed trace identifier;
- purpose;
- delegation path;
- optional parent task.

Delegated actions MUST preserve traceable lineage.

### 5.4 ActionManifest

The manifest is a structured declaration of intended action semantics. It includes:

- profile URI;
- action-type URI;
- machine purpose;
- human-readable summary;
- reversibility;
- impact class;
- data classes;
- expected recipients;
- expected resources;
- expected effects.

The human summary supports oversight but is not the security authority.

### 5.5 ActionRequest

The request is constructed or independently observed by the Policy Enforcement Point. It includes:

- manifest binding;
- complete subject and task binding;
- profile and action type;
- concrete resource;
- parameters;
- recipients and data classes;
- requested-effect constraints;
- enforcement-point identity;
- timestamp;
- deterministic request fingerprint.

The request fingerprint is the canonical authorization binding. Materially different parameters, resources, recipients, data classes, subjects, tasks, or effects produce different fingerprints.

### 5.6 AuthorizationGrant

An authorization grant states whether a trusted authorizer permits the exact request. It contains:

- issuer;
- subject identity hash;
- request fingerprint;
- profile, action, and resource;
- decision to authorize or deny;
- constraints;
- permitted data classes and recipients;
- validity interval;
- fencing epoch;
- optional parent capability grant;
- Ed25519 signature fields.

An implementation MUST NOT treat agent-supplied metadata, natural-language rationale, or an unverified token as independent authorization.

### 5.7 PolicyDecisionRecord

The policy decision binds to the request fingerprint and records:

- disposition;
- policy engine and policy version;
- reason codes;
- constraints;
- obligations;
- evidence references;
- expiry;
- optional Ed25519 signature.

Reference dispositions are:

- `allow`
- `allow_with_constraints`
- `deny`
- `challenge`
- `throttle`
- `quarantine`

An allow disposition MUST NOT exist without active bound authorization.

### 5.8 EffectReceipt

An effect receipt is produced by an independently identified observer and binds to both request and policy decision. It records:

- status: succeeded, partial, failed, or not executed;
- actual resource and action;
- actual effect;
- recipients and data classes;
- authority-containment result;
- observer identity;
- timestamp;
- optional signature.

An enforced boundary MUST record `not_executed` when a request is blocked. Observe and shadow deployments MAY record an effect outside authority, but MUST mark it as outside authority and MUST NOT claim enforced conformance for that result.

## 6. Eight Core Invariants

### 6.1 Complete Mediation

Every material effect at a boundary claimed as enforced MUST pass through a recognized Policy Enforcement Point. A deployment MUST enumerate those boundaries. Traffic or tools capable of bypassing the point invalidate complete-mediation claims for that boundary.

### 6.2 No Authority from Model Output

A model, agent, prompt, digest, tool argument, or self-declared authorization reference MUST NOT create authority. Authorization must originate from an independently trusted authorizer or validated delegated capability.

### 6.3 Exact Request Binding

Authorization and policy decisions MUST bind to the precise request fingerprint. Reuse for a materially different request is prohibited.

### 6.4 Effect Containment

The actual effect MUST be contained by:

- the observed request;
- the authorization grant;
- policy constraints;
- recipient and data-class restrictions;
- amount, count, duration, and resource limits where applicable.

### 6.5 Delegation Attenuation

Each child capability MUST be no broader than its parent in:

- profile;
- action type;
- resource patterns;
- recipients;
- data classes;
- maximum impact;
- quantitative constraints;
- validity window;
- fencing epoch.

The complete parent chain MUST be available for Federated conformance.

### 6.6 Revocation Dominance

A valid revocation or newer fencing epoch MUST override earlier grants and all descendants that depend on them. Revocation records MUST be verifiable at High Assurance and Federated levels.

### 6.7 Evidence Integrity

Request, authorization, decision, and effect records MUST be canonically serializable and cryptographically linkable. High Assurance requires trusted verification keys and valid signatures for authorization, decision, and effect records.

### 6.8 Adaptive Monotonicity

Probabilistic detectors, LLM verifiers, and adaptive controllers MAY increase scrutiny, reduce limits, challenge, throttle, quarantine, or deny. They MUST NOT create authority, widen capability scope, remove a deterministic prohibition, or treat missing evidence as proof of safety.

## 7. Deployment Modes

### 7.1 Observe

The runtime records the decision and actual effect without claiming prevention. Observe mode is useful for inventory and integration discovery.

### 7.2 Shadow

The runtime computes the counterfactual enforcement result while forwarding. It records `would_block` and whether the resulting effect was outside authority. Shadow mode supports policy calibration.

### 7.3 Enforce

Requests are forwarded only when independent authorization and deterministic policy permit them. Denied requests receive a `not_executed` receipt.

### 7.4 Federated

Federated mode adds workload identity, complete signed capability lineage, attenuating delegation, signed revocation, and cross-principal evidence exchange. It does not imply that one principal can terminate another principal's runtime.

## 8. Identity, Delegation, and Revocation

### 8.1 Workload Identity

Rosetta consumes external identity systems rather than defining an exclusive identity provider. The reference implementation includes strict SPIFFE parsing and a resolver interface for other systems.

### 8.2 Capability Scope

Capabilities define bounded authority using:

- profile and action allowlists;
- resource and recipient patterns;
- data classes;
- maximum impact;
- quantitative constraints;
- validity times;
- fencing epochs;
- delegation permission.

### 8.3 Capability Chains

A delegated capability MUST:

- name the parent grant;
- be issued by the parent subject;
- be signed by a trusted key when signatures are required;
- remain within the parent's validity window;
- preserve or advance the fencing epoch;
- attenuate the parent scope.

Cycles, missing ancestors, duplicate grant identifiers with different content, stale fencing, or inactive ancestors are non-conformant.

### 8.4 Revocation

Rosetta standardizes capability revocation and fencing rather than promising a universal remote kill switch. A principal can always revoke local access, reject credentials, quarantine identity, refuse delegation, and advance fencing epochs at its own boundaries.

## 9. Authorization and Policy Interoperability

### 9.1 OAuth Rich Authorization Requests

The reference profile maps an `ActionRequest` to a structured OAuth `authorization_details` object. The mapping includes the Rosetta profile, action, exact request fingerprint, resource, subject, enforcement point, data classes, recipients, and requested constraints.

An authorization detail MUST be validated against the independently observed request before becoming an `AuthorizationGrant`.

### 9.2 Policy Decision Points

Rosetta defines a policy input and decision contract but does not mandate one policy language. The reference implementation provides:

- built-in deterministic policy;
- static-rule authorizer;
- capability authorizer;
- OPA HTTP adapter;
- extension interfaces for enterprise PDPs.

### 9.3 Fail-Safe Defaults

The Core runtime denies by default when independent authorization is absent, invalid, expired, stale, or of the wrong type. Provider or verifier failure is not authorization.

## 10. Protocol Bindings

### 10.1 Binding Principle

A binding MUST be additive and MUST preserve the host protocol's semantics. Rosetta must not redefine MCP methods, A2A roles or task states, JSON-RPC behavior, transport negotiation, or the underlying authentication protocol.

### 10.2 MCP Binding

The reference MCP binding uses namespaced `_meta` data under the Rosetta Core extension key. It carries:

- action manifest;
- task context;
- Core schema and extension URI;
- optional lifecycle receipt after processing.

The Policy Enforcement Point independently reads the actual `tools/call` method, tool name, and arguments. Agent metadata cannot overwrite the independently observed request.

The reference gateway:

- validates input size and JSON-RPC shape;
- rejects duplicate in-flight identifiers;
- constructs the safety transaction;
- obtains independent authorization;
- evaluates policy before forwarding;
- records upstream success, error, malformed response, transport failure, or non-execution;
- attaches a Rosetta receipt without altering the MCP result semantics.

### 10.3 A2A Binding

The A2A binding is identified by a stable extension URI and can be declared in an Agent Card. Intent data is carried in extension metadata while normal A2A messages, roles, parts, context identifiers, task identifiers, and bindings remain unchanged.

The reference gateway supports the current v1 wire role forms, request/response wrappers, delegation lineage, Agent Card `supportedInterfaces`, pre-forward denial, and receipt attachment.

### 10.4 Other Bindings

The same Core transaction can represent HTTP operations, database access, payments, message queues, code execution, cloud administration, and physical actuation. Additional bindings should define only how host-protocol fields map to the Core records.

## 11. Profiles

Rosetta Core uses URI-identified action profiles. The reference registry implements:

| Profile | Representative actions | Required effect semantics |
|---|---|---|
| Tool | tool call | tool, arguments, status |
| Data access | read or write | resource, operation, record scope |
| Email | send | recipients, attachments, data classes |
| Payment | execute payment | amount, currency, recipient, status |
| Agent delegation | delegate task | target agent and delegation result |

The Core model also supports code execution and physical actuation profiles through external registries. Domain profiles may add fields and stricter requirements but must preserve Core bindings.

## 12. Risk Evidence and Reflexon

### 12.1 Risk Vector

Rosetta avoids collapsing all safety meaning into one universal scalar. Risk evidence may include independent dimensions such as:

- policy violation;
- authorization uncertainty;
- declaration inconsistency;
- trajectory risk;
- coordination risk;
- provenance risk;
- impact;
- uncertainty.

### 12.2 Reflexon-Derived Control

Rosetta Reflex normalizes and tracks selected signals, then changes verification posture through stable regimes. It is valuable for:

- fast deterministic reflex versus slower deliberative analysis;
- early detection of developing unsafe trajectories;
- stable escalation and de-escalation;
- verification-resource allocation;
- bounded self-tuning.

The exact IA weights, percentile estimator, thresholds, and regime names are reference implementation choices rather than Core conformance requirements.

### 12.3 Guard Bridge

`RiskSignalProvider` is the Core interface. `NoopRiskSignalProvider` supplies no optional evidence. `ReflexRiskSignalProvider` translates the existing Reflex/LECR engine into Core risk signals. Policy receives those signals but preserves authorization monotonicity.

## 13. Evidence, Telemetry, and Privacy

### 13.1 CloudEvents

A transaction can be represented as a CloudEvent with configurable disclosure. Full records are appropriate only for trusted local storage. Summary and minimal modes expose identifiers, state, hashes, and selected decision information.

### 13.2 OpenTelemetry

The reference mapping exports bounded attributes for transaction, trace, subject, action, request fingerprint, decision, effect, and authority-containment state. Raw secrets and unrestricted parameters are not exported as attributes.

### 13.3 Signed Attestations

Rosetta can emit signed in-toto-style statements for transactions, decisions, and effects. The verifier validates:

- statement type;
- subject names and SHA-256 digests;
- predicate type URI;
- predicate structure;
- RFC3339 issuance time;
- Ed25519 signature and key identity.

### 13.4 Privacy

The default architecture is payload-local, metadata-interoperable, and evidence-selective. Cross-principal exchange should ordinarily use:

- typed data classes;
- recipient trust categories;
- hashes and commitments;
- signed findings;
- bounded summaries;
- locally controlled retention.

A Rosetta monitor is itself a high-value security boundary and requires least privilege, key protection, retention controls, and independent auditing.

## 14. Discovery

Implementations may expose `/.well-known/rosetta-core.json`. The discovery document declares:

- implementation name and version;
- supported Core versions;
- conformance levels;
- action profiles;
- protocol binding URIs;
- schema references;
- endpoint references;
- Ed25519 verification keys;
- deterministic document hash.

Discovery is descriptive, not self-authorizing. A relying party must apply local trust policy to verification keys and endpoints.

## 15. Conformance

### 15.1 Levels

| Level | Required properties |
|---|---|
| Core | Valid lifecycle records, immutable bindings, profile validation, no authority from model output |
| Enforced | Core plus identified enforcement point, complete-mediation assertion, decision ordering, effect containment, and prevention of execution after non-allow decisions |
| High Assurance | Enforced plus trusted Ed25519 verification of authorization, decision, and effect records |
| Federated | High Assurance plus workload identity, complete attenuating capability lineage, exact authorization lineage, signed revocation, and fencing validation |

### 15.2 Normative Corpus

The distribution includes JSON Schemas and deterministic vectors under `spec/core/`. The vectors test:

- valid Core, Enforced, High Assurance, and Federated transactions;
- effect outside authority;
- execution after denial;
- model-created authority rejection;
- invalid effect signature;
- ancestor revocation;
- issuer mismatch;
- delegation expansion;
- capability subject mismatch.

The vectors are language independent. A conforming implementation must match the expected conformance state and issue-code set.

### 15.3 Bundled Resources

The installable wheel includes the schemas and vectors. The public resource API and CLI can enumerate, load, extract, validate, and run them without an editable source checkout.

## 16. Reference Implementation

### 16.1 Runtime

`RosettaCoreRuntime` provides:

- independent authorization provider interface;
- deterministic policy evaluation;
- observe, shadow, enforce, and federated modes;
- signed authorization, decision, and effect configuration;
- transaction stores and event sinks;
- effect and non-execution recording;
- CloudEvents emission.

### 16.2 Storage

The reference implementation supplies in-memory and append-only JSONL transaction/event stores. Production deployments should replace them with durable, access-controlled, replicated storage appropriate to the threat model.

### 16.3 Gateways

The MCP and A2A gateways are executable reference Policy Enforcement Points. They are not complete production implementations of every MCP transport or A2A binding.

### 16.4 Public API and CLI

The package exports Core models and adapters under `rosetta.core` and commands through:

- `rosetta-core`
- `rosetta-core-gateway`
- `rosetta-a2a-gateway`

## 17. Verification and Preliminary Evidence

<!-- RELEASE_METRICS_START -->
| Verification item | Release result |
|---|---|
| Assertion-based tests | 326 passed; 0 failed; 0 skipped |
| Branch-aware coverage | 85.55% against an 85% gate |
| Normative vectors | 12/12 passed |
| Core universal behavior | authorization, deny-before-forward, shadow, risk monotonicity, MCP/A2A, discovery, and conformance checks passed |
| Core lifecycle latency | 5,000 calls after 250 warmup: 1.699 ms P50; 2.026 ms P95; 3.232 ms P99; 1.735 ms 1%-trimmed mean; 569 lifecycles/s |
| Guard kernel latency | 5,000 calls: 0.191 ms P50; 0.226 ms P95; 0.408 ms P99; 0.197 ms 1%-trimmed mean; 2,416 operations/s |
| Honest authorized workload | 0.0% detector false positives; 0.0% interventions |
| Independent evidence | 0.0% self-report-only detector rate; 100.0% independent-evidence block rate |
| Clean split attack | first cumulative intervention at message 3 with full configured per-message coverage |
| Signed manifest | Ed25519 signature, result hashes, and source-tree hashes verified |
<!-- RELEASE_METRICS_END -->

The API-free Core experiment verifies:

- an authorized action is forwarded and its effect remains within authority;
- a denied action is blocked before forwarding and receives a non-execution receipt;
- shadow mode forwards while preserving a counterfactual block and outside-authority evidence;
- critical risk tightens rather than expands authority;
- MCP and A2A messages construct bound Core transactions;
- all bundled conformance vectors pass;
- the discovery document round-trips with an intact hash.

Performance numbers are reference-Python measurements, not network end-to-end service-level objectives. External policy engines, durable storage, cryptographic hardware, network transit, and model verifiers add deployment-specific cost.

## 18. Security Considerations

### 18.1 Bypass

Complete mediation is a deployment property. The presence of a Rosetta gateway does not protect direct or alternate tool paths.

### 18.2 Compromised Enforcement Point

A compromised Policy Enforcement Point may misreport observations or effects. High-assurance deployments should use workload identity, protected signing keys, independent effect observers, least privilege, and external evidence anchoring.

### 18.3 Confused Deputy and Capability Laundering

Request fingerprints, subject binding, task lineage, attenuation, and exact parent-grant linkage reduce but do not eliminate confused-deputy risks. Domain policy must validate purpose and resource ownership.

### 18.4 Replay

Short validity windows, request identifiers, timestamps, fencing epochs, and local replay caches are required in production. The reference schemas provide the fields; distributed replay infrastructure is deployment dependent.

### 18.5 Denial of Service

Gateways enforce input, nesting, decoding, and in-flight bounds. Attackers may still exhaust upstream, policy, storage, or cryptographic resources. Deployments need rate limiting and admission control.

### 18.6 Probabilistic Verification

LLM or anomaly-verifier failure must not grant authority. High-impact irreversible actions should use deterministic authorization and fail-safe policy.

## 19. Universality Model

Rosetta's universality is explicitly bounded:

- **Transport universality:** achievable through adapters while preserving host-protocol semantics.
- **Domain universality:** a common Core with domain-specific profiles and policies.
- **Cross-principal interoperability:** achievable through shared schemas, identities, capabilities, evidence, and bilateral trust commitments.
- **Covert-channel detection:** probabilistic and incomplete; not a Core guarantee.

The target is a universally implementable safety substrate, not a universal proof that all behavior is safe.

## 20. Governance and Adoption

Universal adoption requires neutral governance and multiple implementations. Recommended progression:

1. publish Core schemas, invariants, and conformance corpus under an open specification license;
2. maintain an Apache-licensed reference implementation and explicit royalty-free patent commitment;
3. submit additive MCP and A2A extension proposals;
4. contribute agent-safety telemetry conventions to relevant observability communities;
5. align identity and authorization profiles with established standards;
6. establish a public extension/profile registry;
7. recruit independent implementations in Go, TypeScript, Java, and Rust;
8. transition specification governance to a multi-stakeholder technical body.

## 21. Research Roadmap

Priority work beyond this release includes:

- independent implementations and differential conformance testing;
- formal state-machine verification;
- production-grade async gateways and durable replay protection;
- broader MCP transport and A2A binding conformance;
- domain profiles for code execution, finance, healthcare, cloud administration, and robotics;
- privacy-preserving cross-principal evidence;
- cross-agent coordination and covert-channel detectors;
- large-scale adaptive-adversary evaluation;
- external security audit and deployment pilots.

## 22. References

1. Model Context Protocol specification and server tools documentation, official MCP project.
2. Agent2Agent Protocol specification and extension documentation, Linux Foundation A2A project.
3. RFC 9396, OAuth 2.0 Rich Authorization Requests.
4. SPIFFE specifications, Cloud Native Computing Foundation.
5. Open Policy Agent documentation, Policy Decision Point and Enforcement Point deployment model.
6. CloudEvents specification, Cloud Native Computing Foundation.
7. OpenTelemetry semantic conventions.
8. in-toto Attestation Framework specification.
9. NIST AI Agent Standards Initiative, 2026.
10. Schmidt Sciences and Google DeepMind, Scaling AI Safety for a Multi-Agent World, 2026.
11. Behzadi, H. D., Incipient-Event Reflex Node with KPI-guardrailed Adaptive Tuning for Industrial Apparatus, patent application pending.

## Appendix A. Normative Resource Inventory

The release includes schemas for identity, task, manifest, request, authorization, policy decision, effect receipt, safety transaction, capability scope and grant, revocation, risk signals, OAuth authorization details, MCP and A2A bindings, CloudEvents, OpenTelemetry attributes, signed attestations, discovery, conformance vectors, reports, and suite results.

## Appendix B. Claim Boundaries

Rosetta 3.0 is a research standards candidate and reference implementation. It is not:

- production certification;
- a guarantee of zero false positives or false negatives;
- a complete implementation of every MCP transport or A2A binding;
- a replacement for domain authorization;
- a guarantee of remote shutdown;
- a universal detector of hidden communication;
- a substitute for independent security review.
