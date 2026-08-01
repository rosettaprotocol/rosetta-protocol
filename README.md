# Rosetta Protocol 3.0

[![CI](https://github.com/rosettaprotocol/rosetta-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/rosettaprotocol/rosetta-protocol/actions/workflows/ci.yml)
[![Security](https://github.com/rosettaprotocol/rosetta-protocol/actions/workflows/security.yml/badge.svg)](https://github.com/rosettaprotocol/rosetta-protocol/actions/workflows/security.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Core](https://img.shields.io/badge/Rosetta%20Core-1.0-blueviolet.svg)](spec/SPECIFICATION.md)


**Rosetta Protocol is an open, protocol-independent safety control and evidence plane for autonomous systems.** It binds an agent's structured intent, the action independently observed at an enforcement point, independent authorization, the policy decision, and the observed effect into one verifiable safety transaction.

Rosetta complements MCP and A2A. It does not replace their methods, message roles, task states, discovery, transports, or authentication. Protocol adapters carry Rosetta intent and receipt references through additive, namespaced metadata while the Core remains transport neutral.

## Architecture

- **Rosetta Core 1.0** - normative lifecycle, authorization binding, deterministic policy decisions, effect receipts, delegation attenuation, revocation, conformance, telemetry, discovery, MCP/A2A bindings, and signed attestations.
- **Rosetta Guard** - reference enforcement runtime and gateways.
- **Rosetta Reflex** - optional Reflexon-derived adaptive control: regimes, hysteresis, dwell, bounded adaptation, and verification-budget allocation.
- **Rosetta Detect** - optional LECR, trajectory, semantic, and coordination detectors. Detection evidence may tighten controls but may never create authority.

## Core lifecycle

```text
Intent Manifest
      -> Independently Observed Action Request
      -> Independent Authorization Grant
      -> Policy Decision
      -> Enforcement
      -> Observed Effect Receipt
      -> Signed / exportable evidence
```

The core invariant is: **no material effect without an exact request-bound authorization and a decision made at a recognized enforcement point.**

## Normative invariants

1. Complete mediation for every boundary claimed as enforced.
2. No authority from agent or model output.
3. Exact request binding for authorization and policy decisions.
4. Effect containment within request, grant, and decision constraints.
5. Delegation attenuation across the complete capability chain.
6. Revocation and fencing dominance over earlier grants.
7. Cryptographic linkage and replay-resistant evidence.
8. Adaptive monotonicity: probabilistic systems may tighten but never expand authority.

## Universal adoption design

Rosetta Core is intentionally small and policy-language agnostic. The Python package is one reference implementation; other implementations can conform by consuming the JSON Schemas and passing the language-independent vectors under `spec/core/`.

Supported integration surfaces include:

- additive MCP `_meta` intent and receipt bindings;
- URI-identified A2A extensions and Agent Card declarations;
- SPIFFE workload identities;
- OAuth Rich Authorization Request (`authorization_details`) mappings;
- OPA-compatible policy decision points;
- CloudEvents and OpenTelemetry representations;
- signed in-toto-style transaction attestations;
- `/.well-known/rosetta-core.json` capability discovery.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

## Quick verification

```bash
pytest -q --cov=rosetta --cov-branch
ruff check src tests examples experiments tools adapters.py regression.py rosetta_auto.py rosetta_realworld.py
ruff format --check src tests examples experiments tools adapters.py regression.py rosetta_auto.py rosetta_realworld.py
mypy src/rosetta
bandit -q -r src/rosetta
python -m rosetta.core.cli run-bundled-conformance
```

## Run the API-free evidence suite

```bash
python -m rosetta.experiments --output artifacts --iterations 5000
python -m rosetta.experiments --verify-manifest artifacts/manifests/api_free_manifest.json
```

## Rosetta Core CLI

```bash
rosetta-core list-schemas
rosetta-core show-schema safety-transaction-1.0.json
rosetta-core run-bundled-conformance
rosetta-core show-discovery
rosetta-core validate-transaction transaction.json --level core
rosetta-core validate-mcp request.json --principal-id example --purpose read_report
rosetta-core validate-a2a request.json --principal-id example --recipient-agent-id worker
rosetta-core emit-cloudevent transaction.json --disclosure summary
```

## Reference gateways

```bash
rosetta-core-gateway --help
rosetta-a2a-gateway --help
```

The gateways are research reference Policy Enforcement Points. They perform pre-forward Core evaluation and attach lifecycle receipts without changing MCP or A2A semantics.

## Examples

```bash
python examples/demo_core_lifecycle.py
python examples/demo_core_bindings.py
python examples/demo_verification.py
```

## Release verification

<!-- RELEASE_METRICS_START -->
- **Release:** 3.0.0
- **Tests:** 326 passed, 0 failed, 0 skipped
- **Branch-aware coverage:** 85.55% against an 85% gate
- **Normative conformance:** 12/12 vectors passed
- **Core lifecycle benchmark:** 1.699 ms P50, 2.026 ms P95, 3.232 ms P99; approximately 569 complete in-process lifecycles/s over 5,000 measured calls
- **Guard kernel benchmark:** 0.191 ms P50, 0.226 ms P95, 0.408 ms P99; approximately 2,416 call-loop operations/s
- **Honest authorized workload:** 0.0% detector false-positive rate and 0.0% intervention rate in the API-free pilot
- **Independent evidence ablation:** 0.0% detector rate with self-report only versus 100.0% pre-forward block rate with independent gateway evidence

Benchmarks are single-process Python reference measurements. They exclude network transit, external PDPs, durable remote storage, and model-verifier latency.
<!-- RELEASE_METRICS_END -->

## Scope

This release is a **research standards candidate and reference implementation**, not production certification. It does not claim universal covert-channel detection, full MCP/A2A server conformance, control over non-cooperating remote principals, or suitability for a regulated deployment without an independent security review and domain-specific policy profile.

## Documents

- `spec/SPECIFICATION.md` - normative architecture and protocol specification.
- `docs/IMPLEMENTATION_VERIFICATION_REPORT.md` - implementation and verification evidence.
- `IMPLEMENTATION_STATUS.md` - implemented, prototype, and future-scope matrix.
- `MIGRATION.md` - migration from Rosetta 2.6.
- `RESIDUAL_RISKS.md` - known limitations and operational risks.
- `SECURITY.md` - vulnerability reporting and security posture.

## Repository and citation

- Source: https://github.com/rosettaprotocol/rosetta-protocol
- Releases: https://github.com/rosettaprotocol/rosetta-protocol/releases
- Citation metadata: `CITATION.cff`
- Standards change process: `docs/RSP_PROCESS.md`

## License

Apache License 2.0. The specification, reference implementation, conformance corpus, and implementation-required patent claims are intended to be available under an irrevocable royalty-free permission for open-source and research implementation, subject to the final published patent-license instrument.
