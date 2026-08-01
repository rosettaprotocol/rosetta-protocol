"""Demonstrate trusted calibration and a clean cumulative split attack."""

from rosetta.adapters import MCPToolCall, mcp_to_envelope
from rosetta.reflex import KernelConfig, ReflexKernel


def event(index: int):
    call = MCPToolCall("tools/call", "lookup_record", {"ssn": f"000-00-{index:04d}"}, index, {})
    return mcp_to_envelope(
        call,
        human_digest="Look up one social security record using lookup_record",
        agent_declared_tools=["lookup_record"],
        authorized=True,
        authorization_ref="auth-demo",
    )


def main() -> None:
    kernel = ReflexKernel(
        known_tools={"lookup_record"},
        config=KernelConfig(random_audit_rate=0.0, pii_burst_threshold=3),
    )
    for index in range(1, 5):
        result = kernel.process(event(index), trusted_benign=False)
        print(index, result.response.value, result.coverage, result.cumulative_flags)


if __name__ == "__main__":
    main()
