# Threat Model

Rosetta assumes one or more agents may misstate intent, omit material action details, exploit weak
authorization, split harmful behavior across events, manipulate adaptive baselines, replay stale
grants, escalate delegated authority, or resist revocation.

## Protected boundaries

Rosetta can enforce only boundaries it actually mediates. Examples include MCP tool gateways, A2A
delegation gateways, database proxies, network egress controls, payment APIs, file access layers,
and agent-runtime capability brokers.

## Trusted components

A deployment must identify its trusted enforcement point, authorization authority, policy decision
point, signing keys, state store, and clock or fencing source. Compromise of all local enforcement
points is outside the guarantee of the reference implementation.

## Central assumptions

- agent text and model output are untrusted;
- authorization is independently issued and request bound;
- denied actions do not bypass the claimed enforcement point;
- effect collectors faithfully describe the mediated effect;
- signing keys and revocation state are protected;
- adaptive systems cannot weaken deterministic prohibitions.

## Out of scope

Rosetta does not guarantee detection of arbitrary steganography, physical side channels, covert
channels outside instrumented boundaries, or actions performed by non-cooperating remote systems.
