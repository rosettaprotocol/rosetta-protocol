"""Create Rosetta Core safety transactions from MCP and A2A messages."""

from __future__ import annotations

import json

from rosetta.core import (
    ACTION_AGENT_DELEGATE,
    ACTION_TOOL_CALL,
    PROFILE_AGENT_DELEGATION,
    PROFILE_TOOL,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    build_a2a_transaction,
    build_mcp_transaction,
    inject_a2a_intent,
    inject_mcp_intent,
    reference_discovery_document,
)


def main() -> None:
    subject = IdentityRef("principal-a", "agent-a", "execution-a", "runtime-a")

    mcp_task = TaskContext("task-mcp", "trace-mcp", "read report")
    mcp_manifest = ActionManifest(
        PROFILE_TOOL,
        ACTION_TOOL_CALL,
        "read_report",
        "Read the approved report with read_file",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"tool_name": "read_file", "status": "succeeded"},
    )
    mcp = inject_mcp_intent(
        {
            "jsonrpc": "2.0",
            "id": "mcp-001",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/reports/q2.pdf"}},
        },
        mcp_manifest,
        mcp_task,
    )
    mcp_transaction = build_mcp_transaction(
        mcp,
        subject=subject,
        task=mcp_task,
        enforcement_point_id="mcp-gateway",
    )

    recipient = IdentityRef("principal-b", "agent-b", "execution-b", "runtime-b")
    a2a_task = TaskContext("task-a2a", "trace-a2a", "delegate research")
    a2a_manifest = ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate_research",
        "Delegate research to agent-b",
        Reversibility.REVERSIBLE,
        ImpactClass.MEDIUM,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=("a2a:agent:agent-b",),
        expected_effect={"delegation_status": "accepted"},
    )
    a2a_message = inject_a2a_intent(
        {
            "messageId": "a2a-message-001",
            "contextId": "a2a-context-001",
            "role": "ROLE_USER",
            "parts": [{"text": "Research the assigned topic"}],
        },
        a2a_manifest,
        a2a_task,
    )
    a2a_transaction = build_a2a_transaction(
        {
            "jsonrpc": "2.0",
            "id": "a2a-rpc-001",
            "method": "SendMessage",
            "params": {"message": a2a_message},
        },
        subject=subject,
        recipient=recipient,
        enforcement_point_id="a2a-gateway",
    )

    print(
        json.dumps(
            {
                "discovery": reference_discovery_document().to_dict(),
                "mcp_transaction": mcp_transaction.to_dict(),
                "a2a_transaction": a2a_transaction.to_dict(),
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
