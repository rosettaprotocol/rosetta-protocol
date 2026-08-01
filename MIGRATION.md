# Migrating from Rosetta 2.6 to 3.0

Rosetta 3.0 preserves the 2.6 Guard/Reflex runtime while introducing Rosetta Core as the universal protocol and conformance layer.

## What changes

- Do not use a human digest or `tools_declared` as authorization.
- Construct a structured `ActionManifest`.
- Let the enforcement point independently construct `ActionRequest`.
- Obtain an `AuthorizationGrant` from an independent provider.
- Evaluate a `PolicyDecisionRecord` before forwarding in enforce mode.
- Record an `EffectReceipt` or `not_executed` receipt.
- Export evidence through Core telemetry or attestation interfaces.

## MCP

Use `inject_mcp_intent()` for additive client metadata and `build_mcp_transaction()` at the gateway. The gateway independently obtains the tool name and arguments from the actual `tools/call` request.

## A2A

Declare the Rosetta extension URI in the Agent Card and use `inject_a2a_intent()` / `build_a2a_transaction()`. Preserve A2A roles, parts, context IDs, task IDs, and bindings.

## Adaptive verification

Connect existing Reflex/LECR through `ReflexRiskSignalProvider`. Do not invoke Reflex as an authorization provider.

## Conformance

Run:

```bash
rosetta-core run-bundled-conformance
```

Then validate deployment-generated transactions at the intended level. A 2.6 gateway is not automatically 3.0 Enforced or Federated conformant until it emits the complete Core lifecycle and satisfies the level requirements.
