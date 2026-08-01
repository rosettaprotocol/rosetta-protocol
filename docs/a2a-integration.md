# A2A Integration

Rosetta uses an additive URI-identified A2A extension. It does not change A2A roles, task states,
message parts, discovery, protocol bindings, or version negotiation.

The extension can carry references to:

- structured intent;
- task and delegation lineage;
- capability and authorization records;
- policy decisions and obligations;
- lifecycle and effect receipts;
- revocation or quarantine findings.

The reference A2A gateway evaluates delegations before forwarding, records failures as effects, and
preserves A2A request/response semantics. Agent Cards can declare supported Rosetta Core extension
versions and conformance levels.
