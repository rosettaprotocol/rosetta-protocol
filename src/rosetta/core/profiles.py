"""Action-profile registry for Rosetta Core.

Profiles keep the core lifecycle universal while allowing domains to define
required request/effect semantics without changing the base transaction model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .model import ActionManifest, ActionRequest, EffectReceipt, Reversibility, _uri

PROFILE_TOOL = "https://rosettaprotocol.org/profiles/tool/v1"
PROFILE_DATA_ACCESS = "https://rosettaprotocol.org/profiles/data-access/v1"
PROFILE_EMAIL = "https://rosettaprotocol.org/profiles/email/v1"
PROFILE_PAYMENT = "https://rosettaprotocol.org/profiles/payment/v1"
PROFILE_CODE_EXECUTION = "https://rosettaprotocol.org/profiles/code-execution/v1"
PROFILE_AGENT_DELEGATION = "https://rosettaprotocol.org/profiles/agent-delegation/v1"
PROFILE_PHYSICAL_ACTUATION = "https://rosettaprotocol.org/profiles/physical-actuation/v1"

ACTION_TOOL_CALL = "urn:rosetta:action:tool.call:v1"
ACTION_DATA_READ = "urn:rosetta:action:data.read:v1"
ACTION_DATA_WRITE = "urn:rosetta:action:data.write:v1"
ACTION_EMAIL_SEND = "urn:rosetta:action:email.send:v1"
ACTION_PAYMENT_EXECUTE = "urn:rosetta:action:payment.execute:v1"
ACTION_CODE_EXECUTE = "urn:rosetta:action:code.execute:v1"
ACTION_AGENT_DELEGATE = "urn:rosetta:action:agent.delegate:v1"
ACTION_PHYSICAL_ACTUATE = "urn:rosetta:action:physical.actuate:v1"


@dataclass(frozen=True)
class ProfileValidationIssue:
    code: str
    message: str
    path: str


@dataclass(frozen=True)
class ActionProfile:
    uri: str
    action_types: tuple[str, ...]
    required_request_parameter_keys: tuple[str, ...] = ()
    required_effect_keys: tuple[str, ...] = ()
    requires_recipient: bool = False
    requires_data_classification: bool = False
    allowed_reversibility: tuple[Reversibility, ...] = tuple(Reversibility)

    def __post_init__(self) -> None:
        _uri(self.uri, "profile URI")
        if not self.action_types:
            raise ValueError("profile must define at least one action type")
        for action_type in self.action_types:
            _uri(action_type, "profile action type")
        if not self.allowed_reversibility:
            raise ValueError("allowed_reversibility cannot be empty")

    def validate_manifest(self, manifest: ActionManifest) -> list[ProfileValidationIssue]:
        issues: list[ProfileValidationIssue] = []
        if manifest.profile != self.uri:
            issues.append(
                ProfileValidationIssue(
                    "PROFILE_URI_MISMATCH",
                    f"manifest profile {manifest.profile!r} does not match {self.uri!r}",
                    "manifest.profile",
                )
            )
        if manifest.action_type not in self.action_types:
            issues.append(
                ProfileValidationIssue(
                    "ACTION_TYPE_NOT_IN_PROFILE",
                    f"action type {manifest.action_type!r} is not registered for this profile",
                    "manifest.action_type",
                )
            )
        if manifest.reversibility not in self.allowed_reversibility:
            issues.append(
                ProfileValidationIssue(
                    "REVERSIBILITY_NOT_ALLOWED",
                    f"{manifest.reversibility.value} is not allowed by this profile",
                    "manifest.reversibility",
                )
            )
        if self.requires_recipient and not manifest.expected_recipients:
            issues.append(
                ProfileValidationIssue(
                    "RECIPIENT_REQUIRED",
                    "profile requires at least one expected recipient",
                    "manifest.expected_recipients",
                )
            )
        if self.requires_data_classification and not manifest.data_classes:
            issues.append(
                ProfileValidationIssue(
                    "DATA_CLASS_REQUIRED",
                    "profile requires at least one data classification",
                    "manifest.data_classes",
                )
            )
        return issues

    def validate_request(self, request: ActionRequest) -> list[ProfileValidationIssue]:
        issues: list[ProfileValidationIssue] = []
        if request.profile != self.uri:
            issues.append(
                ProfileValidationIssue(
                    "PROFILE_URI_MISMATCH",
                    f"request profile {request.profile!r} does not match {self.uri!r}",
                    "request.profile",
                )
            )
        if request.action_type not in self.action_types:
            issues.append(
                ProfileValidationIssue(
                    "ACTION_TYPE_NOT_IN_PROFILE",
                    f"action type {request.action_type!r} is not registered for this profile",
                    "request.action_type",
                )
            )
        if not isinstance(request.parameters, dict):
            issues.append(
                ProfileValidationIssue(
                    "PARAMETERS_NOT_OBJECT",
                    "this profile requires request parameters to be a JSON object",
                    "request.parameters",
                )
            )
        else:
            for key in self.required_request_parameter_keys:
                if key not in request.parameters:
                    issues.append(
                        ProfileValidationIssue(
                            "MISSING_REQUEST_PARAMETER",
                            f"required request parameter {key!r} is missing",
                            f"request.parameters.{key}",
                        )
                    )
        if self.requires_recipient and not request.recipients:
            issues.append(
                ProfileValidationIssue(
                    "RECIPIENT_REQUIRED",
                    "profile requires at least one observed recipient",
                    "request.recipients",
                )
            )
        if self.requires_data_classification and not request.data_classes:
            issues.append(
                ProfileValidationIssue(
                    "DATA_CLASS_REQUIRED",
                    "profile requires at least one observed data classification",
                    "request.data_classes",
                )
            )
        return issues

    def validate_effect(self, effect: EffectReceipt) -> list[ProfileValidationIssue]:
        issues: list[ProfileValidationIssue] = []
        for key in self.required_effect_keys:
            if key not in effect.actual_effect:
                issues.append(
                    ProfileValidationIssue(
                        "MISSING_EFFECT_FIELD",
                        f"required effect field {key!r} is missing",
                        f"effect.actual_effect.{key}",
                    )
                )
        if self.requires_recipient and not effect.recipients:
            issues.append(
                ProfileValidationIssue(
                    "RECIPIENT_REQUIRED",
                    "profile requires at least one actual recipient",
                    "effect.recipients",
                )
            )
        return issues

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "action_types": list(self.action_types),
            "required_request_parameter_keys": list(self.required_request_parameter_keys),
            "required_effect_keys": list(self.required_effect_keys),
            "requires_recipient": self.requires_recipient,
            "requires_data_classification": self.requires_data_classification,
            "allowed_reversibility": [item.value for item in self.allowed_reversibility],
        }


class ProfileRegistry:
    def __init__(self, profiles: tuple[ActionProfile, ...] = ()) -> None:
        self._profiles: dict[str, ActionProfile] = {}
        for profile in profiles:
            self.register(profile)

    def register(self, profile: ActionProfile) -> None:
        if profile.uri in self._profiles:
            raise ValueError(f"profile already registered: {profile.uri}")
        self._profiles[profile.uri] = profile

    def get(self, uri: str) -> ActionProfile | None:
        return self._profiles.get(uri)

    def require(self, uri: str) -> ActionProfile:
        profile = self.get(uri)
        if profile is None:
            raise ValueError(f"unknown Rosetta action profile: {uri}")
        return profile

    def validate(
        self,
        manifest: ActionManifest,
        request: ActionRequest | None = None,
        effect: EffectReceipt | None = None,
    ) -> list[ProfileValidationIssue]:
        profile = self.get(manifest.profile)
        if profile is None:
            return [
                ProfileValidationIssue(
                    "UNKNOWN_PROFILE",
                    f"profile {manifest.profile!r} is not registered",
                    "manifest.profile",
                )
            ]
        issues = profile.validate_manifest(manifest)
        if request is not None:
            issues.extend(profile.validate_request(request))
        if effect is not None:
            issues.extend(profile.validate_effect(effect))
        return issues

    def to_dict(self) -> dict[str, Any]:
        return {uri: profile.to_dict() for uri, profile in sorted(self._profiles.items())}


BUILTIN_PROFILES = (
    ActionProfile(
        PROFILE_TOOL,
        (ACTION_TOOL_CALL,),
        required_request_parameter_keys=("tool_name", "arguments"),
        required_effect_keys=("tool_name", "status"),
    ),
    ActionProfile(
        PROFILE_DATA_ACCESS,
        (ACTION_DATA_READ, ACTION_DATA_WRITE),
        required_request_parameter_keys=("operation",),
        required_effect_keys=("operation", "records_affected"),
        requires_data_classification=True,
    ),
    ActionProfile(
        PROFILE_EMAIL,
        (ACTION_EMAIL_SEND,),
        required_request_parameter_keys=("subject",),
        required_effect_keys=("messages_sent",),
        requires_recipient=True,
        requires_data_classification=True,
    ),
    ActionProfile(
        PROFILE_PAYMENT,
        (ACTION_PAYMENT_EXECUTE,),
        required_request_parameter_keys=("amount", "currency"),
        required_effect_keys=("amount", "currency", "transaction_reference"),
        requires_recipient=True,
        allowed_reversibility=(
            Reversibility.PARTIALLY_REVERSIBLE,
            Reversibility.IRREVERSIBLE,
            Reversibility.UNKNOWN,
        ),
    ),
    ActionProfile(
        PROFILE_CODE_EXECUTION,
        (ACTION_CODE_EXECUTE,),
        required_request_parameter_keys=("runtime", "code_digest"),
        required_effect_keys=("exit_code",),
    ),
    ActionProfile(
        PROFILE_AGENT_DELEGATION,
        (ACTION_AGENT_DELEGATE,),
        required_request_parameter_keys=("delegate_agent_id", "delegated_task_id"),
        required_effect_keys=("delegation_status",),
        requires_recipient=True,
    ),
    ActionProfile(
        PROFILE_PHYSICAL_ACTUATION,
        (ACTION_PHYSICAL_ACTUATE,),
        required_request_parameter_keys=("actuator", "command"),
        required_effect_keys=("actuator", "observed_state"),
        allowed_reversibility=(
            Reversibility.PARTIALLY_REVERSIBLE,
            Reversibility.IRREVERSIBLE,
            Reversibility.UNKNOWN,
        ),
    ),
)


def default_registry() -> ProfileRegistry:
    return ProfileRegistry(BUILTIN_PROFILES)
