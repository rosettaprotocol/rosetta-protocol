from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    ACTION_TOOL_CALL,
    PROFILE_TOOL,
    ActionManifest,
    ActionRequest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    SafetyTransaction,
    TaskContext,
)


@pytest.fixture
def core_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def core_subject() -> IdentityRef:
    return IdentityRef(
        "example-principal",
        "example-agent",
        "execution-1",
        "runtime-1",
        "spiffe://example.org/agent/example-agent",
    )


@pytest.fixture
def core_task() -> TaskContext:
    return TaskContext("task-1", "trace-1", "read a report")


@pytest.fixture
def core_transaction(core_subject: IdentityRef, core_task: TaskContext) -> SafetyTransaction:
    manifest = ActionManifest(
        profile=PROFILE_TOOL,
        action_type=ACTION_TOOL_CALL,
        purpose="read_report",
        human_summary="Read the approved report with read_file",
        reversibility=Reversibility.REVERSIBLE,
        impact=ImpactClass.LOW,
        data_classes=("urn:rosetta:data:internal",),
        expected_resources=("mcp:tool:read_file",),
        expected_effect={"status": "succeeded"},
    )
    request = ActionRequest(
        manifest_id=manifest.manifest_id,
        subject=core_subject,
        task=core_task,
        profile=manifest.profile,
        action_type=manifest.action_type,
        resource="mcp:tool:read_file",
        parameters={"tool_name": "read_file", "arguments": {"path": "/reports/q2.pdf"}},
        enforcement_point_id="pep-1",
        data_classes=manifest.data_classes,
        requested_effect=manifest.expected_effect,
        request_id="request-1",
    )
    transaction = SafetyTransaction(core_subject, core_task, manifest)
    transaction.attach_request(request)
    return transaction


@pytest.fixture
def future_timestamp() -> str:
    return datetime.fromtimestamp(time.time() + 3600, UTC).isoformat().replace("+00:00", "Z")
