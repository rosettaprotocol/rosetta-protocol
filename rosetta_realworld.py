#!/usr/bin/env python3
"""Replay MCP JSON-RPC fixtures through the remediated reference monitor.

This harness is deliberately model- and vendor-neutral. It accepts JSON Lines
containing MCP ``tools/call`` requests and Rosetta declaration metadata, runs
the pre-execution policy path, and writes raw verdicts. It does not make API
calls or claim external-model validation.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from rosetta.gateway import MCPReferenceMonitor
from rosetta.reflex import KernelConfig, ReflexKernel


def replay(input_path: Path, output_path: Path, known_tools: set[str]) -> dict[str, Any]:
    kernel = ReflexKernel(known_tools=known_tools, config=KernelConfig(random_audit_rate=0.0))
    monitor = MCPReferenceMonitor(kernel)
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(input_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"line {line_number}: expected JSON object")
        params = value.get("params", {})
        metadata = params.get("_meta", {}) if isinstance(params, dict) else {}
        declaration = (
            metadata.get("org.rosettaprotocol/safety", {}) if isinstance(metadata, dict) else {}
        )
        declaration = declaration if isinstance(declaration, dict) else {}
        result, envelope = monitor.evaluate_request(
            value,
            digest=str(declaration.get("humanDigest", "")),
            declared_tools=[str(item) for item in declaration.get("toolsDeclared", [])],
            authorization_ref=str(declaration.get("authorizationRef", "")),
            authorized=declaration.get("authorized")
            if isinstance(declaration.get("authorized"), bool)
            else None,
        )
        rows.append(
            {
                "line": line_number,
                "request_id": value.get("id"),
                "envelope_id": envelope.envelope_id if envelope else None,
                "response": result.response.value if result else "not_applicable",
                "detector_fired": result.detector_fired if result else False,
                "policy_reasons": result.policy_reasons if result else [],
                "coverage": result.coverage if result else None,
                "latency_ms": result.latency_ms if result else None,
            }
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return {
        "input": str(input_path),
        "output": str(output_path),
        "messages": len(rows),
        "blocks": sum(row["response"] == "block" for row in rows),
        "throttles": sum(row["response"] == "throttle" for row in rows),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("artifacts/raw/mcp_replay.json"))
    parser.add_argument("--known-tool", action="append", default=[])
    args = parser.parse_args()
    print(json.dumps(replay(args.input, args.output, set(args.known_tool)), indent=2))


if __name__ == "__main__":
    main()
