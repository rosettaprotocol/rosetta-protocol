"""OAuth Rich Authorization Request profile for Rosetta Core actions.

RFC 9396 defines the ``authorization_details`` parameter.  Rosetta profiles one
entry type without redefining OAuth itself.  An authorization server may issue
an access token or capability after evaluating this exact structured request;
Rosetta still requires the resulting grant to be independently bound to the
observed action request fingerprint.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from .model import ActionRequest, AuthorizationGrant, _json_value

RAR_TYPE = "https://rosettaprotocol.org/authorization-details/action-request/1.0"


class RARValidationError(ValueError):
    """Raised when a Rosetta authorization_details object is malformed."""


@dataclass(frozen=True)
class RosettaAuthorizationDetail:
    request_fingerprint: str
    subject_identity_hash: str
    profile: str
    action_type: str
    resource: str
    data_classes: tuple[str, ...]
    recipients: tuple[str, ...]
    constraints: dict[str, Any]
    task_id: str
    trace_id: str
    type: str = RAR_TYPE

    def to_dict(self) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            _json_value(
                {
                    "type": self.type,
                    "request_fingerprint": self.request_fingerprint,
                    "subject_identity_hash": self.subject_identity_hash,
                    "profile": self.profile,
                    "action_type": self.action_type,
                    "resource": self.resource,
                    "data_classes": list(self.data_classes),
                    "recipients": list(self.recipients),
                    "constraints": self.constraints,
                    "task_id": self.task_id,
                    "trace_id": self.trace_id,
                }
            ),
        )

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> RosettaAuthorizationDetail:
        if value.get("type") != RAR_TYPE:
            raise RARValidationError("unsupported authorization_details type")
        required = {
            "request_fingerprint",
            "subject_identity_hash",
            "profile",
            "action_type",
            "resource",
            "task_id",
            "trace_id",
        }
        missing = sorted(required - value.keys())
        if missing:
            raise RARValidationError("missing fields: " + ", ".join(missing))
        detail = cls(
            request_fingerprint=str(value["request_fingerprint"]),
            subject_identity_hash=str(value["subject_identity_hash"]),
            profile=str(value["profile"]),
            action_type=str(value["action_type"]),
            resource=str(value["resource"]),
            data_classes=tuple(str(item) for item in value.get("data_classes", ())),
            recipients=tuple(str(item) for item in value.get("recipients", ())),
            constraints=dict(value.get("constraints", {})),
            task_id=str(value["task_id"]),
            trace_id=str(value["trace_id"]),
        )
        if len(detail.request_fingerprint) != 64 or len(detail.subject_identity_hash) != 64:
            raise RARValidationError("fingerprints must be SHA-256 hex digests")
        return detail

    def matches(self, request: ActionRequest) -> bool:
        return (
            self.request_fingerprint == request.request_fingerprint
            and self.subject_identity_hash == request.subject.identity_hash
            and self.profile == request.profile
            and self.action_type == request.action_type
            and self.resource == request.resource
            and set(request.data_classes).issubset(self.data_classes)
            and set(request.recipients).issubset(self.recipients)
            and self.task_id == request.task.task_id
            and self.trace_id == request.task.trace_id
        )


def authorization_detail_for_request(
    request: ActionRequest,
    *,
    constraints: dict[str, Any] | None = None,
) -> RosettaAuthorizationDetail:
    return RosettaAuthorizationDetail(
        request_fingerprint=request.request_fingerprint,
        subject_identity_hash=request.subject.identity_hash,
        profile=request.profile,
        action_type=request.action_type,
        resource=request.resource,
        data_classes=request.data_classes,
        recipients=request.recipients,
        constraints=dict(constraints or {}),
        task_id=request.task.task_id,
        trace_id=request.task.trace_id,
    )


def grant_from_authorization_detail(
    detail: RosettaAuthorizationDetail,
    request: ActionRequest,
    *,
    issuer_id: str,
    authorized: bool,
    expires_at: str = "",
    fencing_epoch: int = 0,
    parent_grant_id: str = "",
) -> AuthorizationGrant:
    """Issue an exact request-bound grant after independent authorization.

    The conversion refuses a detail that does not match the enforcement-point
    observation.  This prevents agent-authored OAuth metadata from becoming
    authority by itself.
    """

    if not detail.matches(request):
        raise RARValidationError("authorization detail does not match observed request")
    return AuthorizationGrant(
        issuer_id=issuer_id,
        subject_identity_hash=request.subject.identity_hash,
        request_fingerprint=request.request_fingerprint,
        profile=request.profile,
        action_type=request.action_type,
        resource=request.resource,
        authorized=authorized,
        constraints=detail.constraints,
        allowed_data_classes=detail.data_classes,
        allowed_recipients=detail.recipients,
        expires_at=expires_at,
        fencing_epoch=fencing_epoch,
        parent_grant_id=parent_grant_id,
    )
