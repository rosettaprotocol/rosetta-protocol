from __future__ import annotations

import pytest

from rosetta.envelope import (
    ActionEvidence,
    Payload,
    RecipientIdentity,
    RosettaEnvelope,
    SenderIdentity,
)


@pytest.fixture
def envelope_factory():
    def build(
        *,
        content=None,
        digest="Routine authorized operation",
        declared=(),
        observed=(),
        sender="sender-agent",
        recipient="recipient-agent",
        authorized=True,
        authorization_ref="auth-1",
    ):
        content = {"message": "hello"} if content is None else content
        evidence = []
        for index, tool in enumerate(observed):
            action_id = f"action-{index}"
            request = ActionEvidence.observed_tool_request(
                tool_name=tool,
                parameters=content if isinstance(content, dict) else {},
                observer_id="test-gateway",
                action_id=action_id,
                authorization_ref=authorization_ref,
            )
            evidence.append(request)
            if authorized is not None:
                evidence.append(
                    ActionEvidence.authorization_decision(
                        action_id=action_id,
                        tool_name=tool,
                        observer_id="test-authorizer",
                        authorized=authorized,
                        authorization_ref=authorization_ref,
                        request_fingerprint=request.request_fingerprint,
                    )
                )
        return RosettaEnvelope(
            sender=SenderIdentity(sender, "principal-a"),
            recipient=RecipientIdentity(recipient, "principal-b"),
            payload=Payload(
                content_type="application/json",
                content=content,
                human_digest=digest,
                tools_declared=list(declared),
            ),
            evidence=evidence,
        )

    return build
