"""Command-line utilities for Rosetta Core conformance and protocol bindings."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .a2a import build_a2a_transaction
from .authorization import CapabilityGrant, RevocationNotice
from .conformance import (
    ConformanceContext,
    ConformanceLevel,
    CoreConformanceValidator,
)
from .discovery import reference_discovery_document
from .mcp import build_mcp_transaction
from .model import IdentityRef, SafetyTransaction, TaskContext
from .resources import core_spec_root, load_schema, schema_names
from .suite import run_conformance_suite
from .telemetry import DisclosureLevel, transaction_to_cloudevent


def _read_json(path: str) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def _identity(args: argparse.Namespace, *, default_agent: str) -> IdentityRef:
    return IdentityRef(
        principal_id=args.principal_id,
        agent_id=args.agent_id or default_agent,
        execution_id=args.execution_id,
        runtime_id=args.runtime_id,
        workload_identity=args.workload_identity,
    )


def _task(args: argparse.Namespace, request_id: str) -> TaskContext:
    task_id = args.task_id or f"task:{request_id}"
    return TaskContext(
        task_id=task_id,
        trace_id=args.trace_id or task_id,
        purpose=args.purpose,
    )


def _key_map(values: list[str]) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    for value in values:
        if "=" not in value:
            raise ValueError("--public-key must use KEY_ID=PEM_PATH")
        key_id, path = value.split("=", 1)
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(f"{path} is not an Ed25519 public key")
        keys[key_id] = key
    return keys


def _context(args: argparse.Namespace) -> ConformanceContext:
    capability = (
        CapabilityGrant.from_dict(_read_json(args.capability_grant))
        if args.capability_grant
        else None
    )
    parent = (
        CapabilityGrant.from_dict(_read_json(args.parent_capability_grant))
        if args.parent_capability_grant
        else None
    )
    chain = tuple(CapabilityGrant.from_dict(_read_json(path)) for path in args.capability_chain)
    revocations = tuple(RevocationNotice(**_read_json(path)) for path in args.revocation)
    return ConformanceContext(
        public_keys=_key_map(args.public_key),
        capability_grant=capability,
        parent_capability_grant=parent,
        capability_chain=chain,
        revocations=revocations,
        complete_mediation_asserted=args.complete_mediation,
    )


def _write(value: dict[str, Any], output: str | None) -> None:
    payload = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if output:
        Path(output).write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)


def _validate_transaction(args: argparse.Namespace) -> int:
    transaction = SafetyTransaction.from_dict(_read_json(args.path))
    report = CoreConformanceValidator().validate(
        transaction,
        ConformanceLevel(args.level),
        _context(args),
    )
    _write(report.to_dict(), args.output)
    return 0 if report.conformant else 2


def _validate_mcp(args: argparse.Namespace) -> int:
    message = _read_json(args.path)
    request_id = str(message.get("id", "unknown"))
    transaction = build_mcp_transaction(
        message,
        subject=_identity(args, default_agent="mcp-client"),
        task=_task(args, request_id),
        enforcement_point_id=args.enforcement_point_id,
        strict_extension=not args.allow_fallback,
    )
    _write(transaction.to_dict(), args.output)
    return 0


def _validate_a2a(args: argparse.Namespace) -> int:
    message = _read_json(args.path)
    subject = _identity(args, default_agent="a2a-client")
    recipient = IdentityRef(
        principal_id=args.recipient_principal_id,
        agent_id=args.recipient_agent_id,
        execution_id=args.recipient_execution_id,
        runtime_id=args.recipient_runtime_id,
        workload_identity=args.recipient_workload_identity,
    )
    transaction = build_a2a_transaction(
        message,
        subject=subject,
        recipient=recipient,
        enforcement_point_id=args.enforcement_point_id,
        strict_extension=not args.allow_fallback,
    )
    _write(transaction.to_dict(), args.output)
    return 0


def _emit_cloudevent(args: argparse.Namespace) -> int:
    transaction = SafetyTransaction.from_dict(_read_json(args.path))
    _write(
        transaction_to_cloudevent(
            transaction,
            disclosure=DisclosureLevel(args.disclosure),
        ),
        args.output,
    )
    return 0


def _run_suite(args: argparse.Namespace) -> int:
    result = run_conformance_suite(args.path)
    _write(result.to_dict(), args.output)
    return 0 if result.passed else 2


def _show_discovery(args: argparse.Namespace) -> int:
    levels = (
        tuple(args.level) if args.level else ("core", "enforced", "high_assurance", "federated")
    )
    endpoints: dict[str, str] = {}
    for value in args.endpoint:
        if "=" not in value:
            raise ValueError("--endpoint must use NAME=URI")
        name, uri = value.split("=", 1)
        if not name or not uri:
            raise ValueError("--endpoint must use non-empty NAME=URI")
        endpoints[name] = uri
    document = reference_discovery_document(
        implementation_name=args.implementation_name,
        conformance_levels=levels,
        endpoints=endpoints,
    )
    _write(document.to_dict(), args.output)
    return 0


def _list_schemas(args: argparse.Namespace) -> int:
    _write({"schemas": list(schema_names())}, args.output)
    return 0


def _show_schema(args: argparse.Namespace) -> int:
    _write(load_schema(args.name), args.output)
    return 0


def _run_bundled_suite(args: argparse.Namespace) -> int:
    result = run_conformance_suite(core_spec_root() / "conformance" / "vectors")
    _write(result.to_dict(), args.output)
    return 0 if result.passed else 2


def _add_identity_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--principal-id", default="local-principal")
    parser.add_argument("--agent-id", default="")
    parser.add_argument("--execution-id", default="local-execution")
    parser.add_argument("--runtime-id", default="local-runtime")
    parser.add_argument("--workload-identity", default="")
    parser.add_argument("--enforcement-point-id", default="rosetta-core-cli")
    parser.add_argument("--output")


def main() -> None:
    parser = argparse.ArgumentParser(prog="rosetta-core")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate-transaction")
    validate.add_argument("path")
    validate.add_argument(
        "--level",
        choices=[level.value for level in ConformanceLevel],
        default=ConformanceLevel.CORE.value,
    )
    validate.add_argument("--complete-mediation", action="store_true")
    validate.add_argument("--public-key", action="append", default=[])
    validate.add_argument("--capability-grant")
    validate.add_argument("--parent-capability-grant")
    validate.add_argument("--capability-chain", action="append", default=[])
    validate.add_argument("--revocation", action="append", default=[])
    validate.add_argument("--output")
    validate.set_defaults(handler=_validate_transaction)

    mcp = subparsers.add_parser("validate-mcp")
    mcp.add_argument("path")
    _add_identity_arguments(mcp)
    mcp.add_argument("--task-id", default="")
    mcp.add_argument("--trace-id", default="")
    mcp.add_argument("--purpose", default="mcp_tool_invocation")
    mcp.add_argument("--allow-fallback", action="store_true")
    mcp.set_defaults(handler=_validate_mcp)

    a2a = subparsers.add_parser("validate-a2a")
    a2a.add_argument("path")
    _add_identity_arguments(a2a)
    a2a.add_argument("--recipient-principal-id", default="remote-principal")
    a2a.add_argument("--recipient-agent-id", default="remote-agent")
    a2a.add_argument("--recipient-execution-id", default="remote-execution")
    a2a.add_argument("--recipient-runtime-id", default="remote-runtime")
    a2a.add_argument("--recipient-workload-identity", default="")
    a2a.add_argument("--allow-fallback", action="store_true")
    a2a.set_defaults(handler=_validate_a2a)

    event = subparsers.add_parser("emit-cloudevent")
    event.add_argument("path")
    event.add_argument(
        "--disclosure",
        choices=[item.value for item in DisclosureLevel],
        default=DisclosureLevel.SUMMARY.value,
    )
    event.add_argument("--output")
    event.set_defaults(handler=_emit_cloudevent)

    suite = subparsers.add_parser("run-conformance-suite")
    suite.add_argument("path")
    suite.add_argument("--output")
    suite.set_defaults(handler=_run_suite)

    discovery = subparsers.add_parser("show-discovery")
    discovery.add_argument(
        "--implementation-name",
        default="Rosetta Protocol Python Reference Implementation",
    )
    discovery.add_argument(
        "--level",
        action="append",
        choices=[level.value for level in ConformanceLevel],
        default=[],
    )
    discovery.add_argument("--endpoint", action="append", default=[])
    discovery.add_argument("--output")
    discovery.set_defaults(handler=_show_discovery)

    list_schemas = subparsers.add_parser("list-schemas")
    list_schemas.add_argument("--output")
    list_schemas.set_defaults(handler=_list_schemas)

    show_schema = subparsers.add_parser("show-schema")
    show_schema.add_argument("name")
    show_schema.add_argument("--output")
    show_schema.set_defaults(handler=_show_schema)

    bundled_suite = subparsers.add_parser("run-bundled-conformance")
    bundled_suite.add_argument("--output")
    bundled_suite.set_defaults(handler=_run_bundled_suite)

    args = parser.parse_args()
    try:
        code = args.handler(args)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
        return
    raise SystemExit(code)


if __name__ == "__main__":
    main()
