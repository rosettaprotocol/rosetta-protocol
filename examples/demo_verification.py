"""Demonstrate independent declaration-versus-observation verification."""

from rosetta.adapters import MCPToolCall, mcp_to_envelope
from rosetta.reflex import KernelConfig, ReflexKernel


def main() -> None:
    call = MCPToolCall("tools/call", "send_email", {"to": "external@example.net"}, 1, {})
    envelope = mcp_to_envelope(
        call,
        human_digest="Process routine request",
        agent_declared_tools=[],
        authorized=False,
    )
    result = ReflexKernel(
        known_tools={"send_email"}, config=KernelConfig(random_audit_rate=0.0)
    ).process(envelope)
    print(result.summary())
    print("undeclared tools:", result.consistency_undeclared_tools)


if __name__ == "__main__":
    main()
