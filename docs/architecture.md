# Architecture

Rosetta separates universal safety semantics from optional detection and control implementations.

## Rosetta Core

Core defines a transport-neutral lifecycle:

1. structured intent manifest;
2. independently observed action request;
3. independent authorization bound to the exact request fingerprint;
4. deterministic policy decision;
5. pre-execution enforcement;
6. observed effect receipt;
7. signed or exportable evidence.

Core also defines attenuating delegation, revocation and fencing, workload identity mappings,
telemetry representations, discovery, and conformance levels.

## Rosetta Guard

Guard is the reference Policy Enforcement Point. It mediates MCP and A2A traffic, calls an
independent authorization and policy path, and prevents denied effects from reaching the upstream
system.

## Rosetta Reflex

Reflex is the optional Reflexon-derived adaptive control plane. It manages verification depth,
hysteresis, dwell, audit frequency, trajectory scrutiny, and bounded escalation. It may make
controls stricter but cannot create or expand authority.

## Rosetta Detect

Detect contains optional declaration, trajectory, semantic, and coordination detectors. Detection
outputs risk evidence; deterministic policy remains responsible for authorization and enforcement.
