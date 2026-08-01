# MCP Integration

Rosetta complements MCP by adding safety metadata and a pre-forward reference monitor without
changing MCP JSON-RPC methods or tool semantics.

## Flow

```text
MCP client -> Rosetta Guard gateway -> independent authorization/policy -> MCP tool server
```

Rosetta observes the actual `tools/call` request, constructs the Core safety transaction, and may
allow, constrain, challenge, or deny before forwarding. Lifecycle references and receipts are
carried in namespaced metadata.

## Design rules

- MCP remains responsible for tool discovery and invocation semantics.
- Agent-supplied safety metadata is never treated as independent authorization.
- Authorization is bound to the actual observed tool and arguments.
- A denied call must not reach the upstream tool server.
- Results and failures produce effect receipts linked to the request and decision.

Use `rosetta-core-gateway --help` for the reference gateway interface.
