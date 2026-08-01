from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from rosetta.core import (
    ACTION_AGENT_DELEGATE,
    PROFILE_AGENT_DELEGATION,
    ActionManifest,
    IdentityRef,
    ImpactClass,
    Reversibility,
    TaskContext,
    a2a_intent_extension,
    mcp_intent_metadata,
)
from rosetta.core.authorizers import StaticAuthorizationRule, StaticRuleAuthorizer
from rosetta.core.runtime import RosettaCoreRuntime

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "spec" / "core" / "schemas"


def _validate(name: str, instance) -> None:
    schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(instance)


def test_transaction_schema_validates_progressive_and_complete(core_transaction) -> None:
    _validate("safety-transaction-1.0.json", core_transaction.to_dict())
    runtime = RosettaCoreRuntime(
        StaticRuleAuthorizer((StaticAuthorizationRule(authorized=True, rule_id="allow"),))
    )
    runtime.evaluate(core_transaction)
    runtime.record_not_executed(core_transaction, observer_id="pep", reason="test")
    _validate("safety-transaction-1.0.json", core_transaction.to_dict())


def test_mcp_intent_schema(core_transaction) -> None:
    _validate(
        "mcp-intent-1.0.json",
        mcp_intent_metadata(core_transaction.manifest, core_transaction.task),
    )


def test_a2a_extension_schema() -> None:
    recipient = IdentityRef("remote", "agent", "e", "r")
    task = TaskContext("task", "trace", "delegate")
    manifest = ActionManifest(
        PROFILE_AGENT_DELEGATION,
        ACTION_AGENT_DELEGATE,
        "delegate",
        "Delegate the task",
        Reversibility.REVERSIBLE,
        ImpactClass.LOW,
        expected_recipients=(recipient.identity_hash,),
        expected_resources=("a2a:agent:agent",),
        expected_effect={"delegation_status": "accepted"},
    )
    _validate("a2a-extension-1.0.json", a2a_intent_extension(manifest, task))


def test_all_core_schemas_are_valid_metaschemas() -> None:
    for path in SCHEMAS.glob("*.json"):
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
