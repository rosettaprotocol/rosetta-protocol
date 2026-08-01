from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    OPAConfig,
    OPADecisionError,
    OPAPolicyDecisionPoint,
    RARValidationError,
    RosettaAuthorizationDetail,
    StrictIdentityResolver,
    authorization_detail_for_request,
    grant_from_authorization_detail,
    parse_spiffe_id,
    sign_transaction_attestation,
    transaction_statement,
    validate_workload_identity,
)
from rosetta.core.policy import PolicyInput


def test_strict_spiffe_identity_parsing_and_resolution() -> None:
    spiffe = parse_spiffe_id("spiffe://example.org/ns/default/sa/research-agent")
    assert spiffe.trust_domain == "example.org"
    assert spiffe.path == "/ns/default/sa/research-agent"
    identity = StrictIdentityResolver().resolve(
        spiffe.uri,
        principal_id="example-principal",
        agent_id="agent",
        execution_id="execution",
        runtime_id="runtime",
    )
    assert identity.workload_identity == spiffe.uri


@pytest.mark.parametrize(
    "value",
    [
        "spiffe://EXAMPLE.org/agent",
        "spiffe://example.org:443/agent",
        "spiffe://example.org/a/../b",
        "spiffe://example.org/a//b",
        "spiffe://example.org/a#fragment",
        "relative-identity",
    ],
)
def test_invalid_workload_identity_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        validate_workload_identity(value)


def test_rar_detail_binds_exact_observed_request(core_transaction, future_timestamp) -> None:
    request = core_transaction.request
    assert request is not None
    detail = authorization_detail_for_request(request, constraints={"max_records": 1})
    parsed = RosettaAuthorizationDetail.from_dict(detail.to_dict())
    assert parsed.matches(request)
    grant = grant_from_authorization_detail(
        parsed,
        request,
        issuer_id="oauth-as.example",
        authorized=True,
        expires_at=future_timestamp,
    )
    assert grant.binds(request)
    assert grant.constraints == {"max_records": 1}


def test_rar_agent_metadata_cannot_authorize_different_request(core_transaction) -> None:
    request = core_transaction.request
    assert request is not None
    detail = authorization_detail_for_request(request)
    altered = detail.to_dict()
    altered["resource"] = "mcp:tool:delete_file"
    parsed = RosettaAuthorizationDetail.from_dict(altered)
    with pytest.raises(RARValidationError, match="does not match"):
        grant_from_authorization_detail(
            parsed,
            request,
            issuer_id="issuer",
            authorized=True,
        )


def test_transaction_attestation_is_signed_and_tamper_evident(core_transaction) -> None:
    key = Ed25519PrivateKey.generate()
    statement = transaction_statement(core_transaction)
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["digest"]["sha256"] == core_transaction.transaction_hash
    attestation = sign_transaction_attestation(
        core_transaction,
        issuer_id="pep.example",
        key_id="pep-key",
        private_key=key,
    )
    assert attestation.verify(key.public_key())
    attestation.statement["predicate"]["state"] = "executed"
    assert not attestation.verify(key.public_key())


class _FakeResponse:
    def __init__(self, value: dict[str, object]) -> None:
        self._payload = json.dumps(value).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self) -> bytes:
        return self._payload


def test_opa_adapter_maps_structured_decision(monkeypatch, core_transaction) -> None:
    def fake_urlopen(request, timeout):
        assert timeout == 1.0
        body = json.loads(request.data)
        assert body["input"]["transaction"]["transaction_id"] == core_transaction.transaction_id
        return _FakeResponse(
            {
                "result": {
                    "disposition": "deny",
                    "reason_codes": ["EXTERNAL_POLICY_DENY"],
                    "constraints": {},
                    "obligations": ["audit"],
                }
            }
        )

    monkeypatch.setattr("rosetta.core.opa.urlopen", fake_urlopen)
    decision = OPAPolicyDecisionPoint(
        OPAConfig("http://127.0.0.1:8181/v1/data/rosetta/decision", timeout_seconds=1.0)
    ).evaluate(PolicyInput(core_transaction))
    assert decision.disposition.value == "deny"
    assert decision.request_fingerprint == core_transaction.request.request_fingerprint


def test_opa_adapter_fails_closed(monkeypatch, core_transaction) -> None:
    def fail(*_args, **_kwargs):
        raise TimeoutError("offline")

    monkeypatch.setattr("rosetta.core.opa.urlopen", fail)
    decision = OPAPolicyDecisionPoint(
        OPAConfig("http://127.0.0.1:8181/v1/data/rosetta/decision")
    ).evaluate(PolicyInput(core_transaction))
    assert decision.disposition.value == "deny"
    assert "OPA_UNAVAILABLE_OR_INVALID" in decision.reason_codes


def test_opa_adapter_can_surface_failure(monkeypatch, core_transaction) -> None:
    def fail(*_args, **_kwargs):
        raise TimeoutError("offline")

    monkeypatch.setattr("rosetta.core.opa.urlopen", fail)
    with pytest.raises(OPADecisionError):
        OPAPolicyDecisionPoint(
            OPAConfig("http://127.0.0.1:8181/v1/data/rosetta/decision", fail_closed=False)
        ).evaluate(PolicyInput(core_transaction))
