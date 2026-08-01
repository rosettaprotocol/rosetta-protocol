# Rosetta Protocol 3.0 Residual Risks

Rosetta Core reduces specific authorization, mediation, delegation, and evidence failures. It does not eliminate all autonomous-system risk.

## Architectural risks

- Complete mediation can be defeated by an uninstrumented alternate path.
- A compromised enforcement point can falsify observations unless effects are independently observed or attested.
- Domain policy can authorize harmful behavior even when the protocol is technically conformant.
- Shared identity or poor key custody can collapse principal separation.
- Federated control depends on bilateral trust and cannot force termination of a remote runtime.

## Detection risks

- LECR and semantic verifiers are incomplete.
- Covert communication may use timing, shared artifacts, external state, multimodal content, or novel codes.
- Adaptive baselines remain susceptible to sufficiently slow or context-aware poisoning.
- LLM verifiers may be manipulated, unavailable, or wrong.

## Operational risks

- The Python gateways are reference implementations, not hardened high-availability services.
- JSONL stores are not a distributed tamper-evident database.
- Production replay prevention, clock discipline, key rotation, and disaster recovery are deployment responsibilities.
- Excessively strict policy can deny legitimate work; shadow calibration and intervention-cost measurement are required.
- Excessively permissive profiles or resource patterns can defeat attenuation.

## Standardization risks

- One implementation does not establish a universal standard.
- MCP and A2A evolve; bindings require continuous conformance maintenance.
- Neutral governance, multiple language implementations, patent clarity, and external review are prerequisites for broad adoption.

## Claim boundary

Conformance means that the tested lifecycle and evidence invariants are satisfied for declared boundaries. It does not certify that an agent, model, organization, or deployment is universally safe.
