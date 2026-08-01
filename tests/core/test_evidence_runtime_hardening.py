from __future__ import annotations

import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rosetta.core import (
    CallbackEventSink,
    DisclosureLevel,
    EffectStatus,
    InMemoryTransactionStore,
    JsonlTransactionStore,
    RosettaCoreRuntime,
    RuntimeSigningConfig,
    SafetyTransaction,
    SignedAttestation,
    StaticAuthorizationRule,
    StaticRuleAuthorizer,
    attestation_digest,
    sign_transaction_attestation,
    transaction_statement,
    transaction_to_cloudevent,
    transaction_to_otel_attributes,
    utc_timestamp,
    validate_cloudevent,
)


def _statement(core_transaction) -> dict:
    return transaction_statement(core_transaction)


def _allow_runtime(**kwargs) -> RosettaCoreRuntime:
    return RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),)),
        **kwargs,
    )


@pytest.mark.parametrize(
    "mutator,match",
    [
        (lambda value: "not-an-object", "statement must be an object"),
        (lambda value: {**value, "_type": "wrong"}, "Statement v1"),
        (lambda value: {**value, "subject": []}, "non-empty array"),
        (lambda value: {**value, "subject": ["bad"]}, "entry must be an object"),
        (
            lambda value: {**value, "subject": [{"name": "", "digest": {"sha256": "0" * 64}}]},
            "subject name",
        ),
        (
            lambda value: {**value, "subject": [{"name": "x", "digest": []}]},
            "digest must be an object",
        ),
        (
            lambda value: {**value, "subject": [{"name": "x", "digest": {"sha256": "z" * 64}}]},
            "SHA-256 hex",
        ),
        (lambda value: {**value, "predicateType": 4}, "must be a string"),
        (lambda value: {**value, "predicateType": "relative"}, "absolute URI"),
        (lambda value: {**value, "predicate": []}, "predicate must be an object"),
    ],
)
def test_signed_attestation_rejects_malformed_statement(core_transaction, mutator, match) -> None:
    statement = mutator(_statement(core_transaction))
    with pytest.raises(ValueError, match=match):
        SignedAttestation(statement, "issuer", utc_timestamp())


def test_signed_attestation_rejects_bad_timestamp_and_key_types(core_transaction) -> None:
    with pytest.raises(ValueError, match="RFC3339"):
        SignedAttestation(_statement(core_transaction), "issuer", "not-a-time")
    with pytest.raises(ValueError, match="key_id and signature"):
        SignedAttestation(_statement(core_transaction), "issuer", utc_timestamp(), key_id=1)  # type: ignore[arg-type]


def test_attestation_sign_verify_full_disclosure_and_digest(core_transaction) -> None:
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    attestation = sign_transaction_attestation(
        core_transaction,
        issuer_id="pep.example",
        key_id="pep-key",
        private_key=key,
        disclosure="full",
    )
    assert attestation.statement["predicate"]["transaction_id"] == core_transaction.transaction_id
    assert attestation.verify(key.public_key())
    assert not attestation.verify(other.public_key())
    assert len(attestation_digest(attestation)) == 64
    attestation.signature = "not-base64"
    assert not attestation.verify(key.public_key())


@pytest.mark.parametrize("disclosure", ["none", "summary", "FULL"])
def test_transaction_statement_rejects_unknown_disclosure(core_transaction, disclosure) -> None:
    with pytest.raises(ValueError, match="metadata or full"):
        transaction_statement(core_transaction, disclosure=disclosure)


def test_transaction_statement_rejects_relative_predicate_uri(core_transaction) -> None:
    with pytest.raises(ValueError, match="absolute URI"):
        transaction_statement(core_transaction, predicate_type="local-predicate")


def test_cloudevent_summary_full_and_validation(core_transaction) -> None:
    summary = transaction_to_cloudevent(core_transaction)
    assert summary["source"] == f"urn:rosetta:principal:{core_transaction.subject.identity_hash}"
    assert "parameters" not in json.dumps(summary["data"])
    valid, errors = validate_cloudevent(summary)
    assert valid and not errors

    full = transaction_to_cloudevent(core_transaction, disclosure=DisclosureLevel.FULL)
    assert full["data"]["request"]["parameters"]["tool_name"] == "read_file"

    invalid = copy.deepcopy(summary)
    invalid.pop("id")
    invalid["specversion"] = "0.3"
    invalid["source"] = ""
    invalid["datacontenttype"] = "text/plain"
    valid, errors = validate_cloudevent(invalid)
    assert not valid
    assert "missing:id" in errors
    assert "unsupported_specversion" in errors
    assert "invalid_source" in errors
    assert "invalid_datacontenttype" in errors


def test_otel_attributes_cover_full_lifecycle(core_transaction) -> None:
    initial = transaction_to_otel_attributes(core_transaction)
    assert initial["rosetta.action.request.id"] == "request-1"
    assert "rosetta.authorization.grant.id" not in initial

    runtime = _allow_runtime()
    outcome = runtime.evaluate(core_transaction)
    runtime.record_effect(
        core_transaction,
        status=EffectStatus.SUCCEEDED,
        observer_id="pep-1",
        actual_effect={"tool_name": "read_file", "status": "succeeded"},
        data_classes=core_transaction.request.data_classes,
    )
    attributes = transaction_to_otel_attributes(core_transaction)
    assert attributes["rosetta.authorization.authorized"] is True
    assert attributes["rosetta.policy.decision.id"] == outcome.policy_decision.decision_id
    assert attributes["rosetta.effect.within_authority"] is True


def test_runtime_signing_configuration_is_all_or_nothing() -> None:
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="decision key"):
        RuntimeSigningConfig(decision_private_key=key)
    with pytest.raises(ValueError, match="decision key"):
        RuntimeSigningConfig(decision_key_id="id")
    with pytest.raises(ValueError, match="effect key"):
        RuntimeSigningConfig(effect_private_key=key)
    with pytest.raises(ValueError, match="effect key"):
        RuntimeSigningConfig(effect_key_id="id")


def test_memory_store_callback_sink_and_missing_ids(core_transaction) -> None:
    store = InMemoryTransactionStore()
    assert store.get("missing") is None
    assert store.list_ids() == ()
    store.put(core_transaction)
    assert store.list_ids() == (core_transaction.transaction_id,)
    restored = store.get(core_transaction.transaction_id)
    assert restored is not None and restored.to_dict() == core_transaction.to_dict()

    events: list[dict] = []
    sink = CallbackEventSink(events.append)
    sink.emit({"event": "ok"})
    assert events == [{"event": "ok"}]


def test_jsonl_store_ignores_blank_lines_and_lists_ids(tmp_path, core_transaction) -> None:
    path = tmp_path / "transactions.jsonl"
    path.write_text("\n", encoding="utf-8")
    store = JsonlTransactionStore(path)
    assert store.list_ids() == ()
    store.put(core_transaction)
    restored = JsonlTransactionStore(path)
    assert restored.list_ids() == (core_transaction.transaction_id,)


def test_runtime_requires_observed_request_and_real_authorization(core_transaction) -> None:
    transaction = SafetyTransaction(
        core_transaction.subject,
        core_transaction.task,
        core_transaction.manifest,
    )
    runtime = _allow_runtime()
    with pytest.raises(ValueError, match="observed request"):
        runtime.authorize(transaction)

    class BrokenAuthorizer:
        def authorize(self, transaction):
            return None

    broken = RosettaCoreRuntime(BrokenAuthorizer())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="did not return"):
        broken.authorize(core_transaction)
