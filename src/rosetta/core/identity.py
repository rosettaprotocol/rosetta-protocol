"""Standards-native workload identity helpers for Rosetta Core.

Rosetta Core does not replace enterprise identity.  This module validates and
normalizes workload identity URIs, with strict support for SPIFFE IDs, and binds
them to :class:`IdentityRef` records used in safety transactions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import unquote, urlsplit

from .model import IdentityRef, _canonical_text


class IdentityResolutionError(ValueError):
    """Raised when a workload identity cannot be validated or resolved."""


@dataclass(frozen=True)
class SpiffeID:
    """Parsed SPIFFE workload identity.

    The parser deliberately enforces the security-relevant subset of the SPIFFE
    ID grammar: a lowercase ``spiffe`` scheme, a non-empty trust domain, no
    userinfo/port/query/fragment, an absolute path, and no dot segments.
    """

    trust_domain: str
    path: str

    @property
    def uri(self) -> str:
        return f"spiffe://{self.trust_domain}{self.path}"


def parse_spiffe_id(value: str) -> SpiffeID:
    _canonical_text(value, "workload_identity", max_bytes=2048)
    parsed = urlsplit(value)
    if parsed.scheme != "spiffe":
        raise IdentityResolutionError("workload identity must use the spiffe scheme")
    if not parsed.netloc:
        raise IdentityResolutionError("SPIFFE ID requires a trust domain")
    if parsed.username or parsed.password or parsed.port is not None:
        raise IdentityResolutionError("SPIFFE ID must not include userinfo or a port")
    if parsed.query or parsed.fragment:
        raise IdentityResolutionError("SPIFFE ID must not include query or fragment")
    if parsed.hostname != parsed.netloc or parsed.netloc.lower() != parsed.netloc:
        raise IdentityResolutionError("SPIFFE trust domain must be lowercase canonical text")
    if parsed.hostname is None or "." not in parsed.hostname:
        raise IdentityResolutionError("SPIFFE trust domain must be a valid DNS-like name")
    if parsed.path and not parsed.path.startswith("/"):
        raise IdentityResolutionError("SPIFFE path must be absolute")
    decoded_path = unquote(parsed.path)
    segments = [segment for segment in decoded_path.split("/") if segment]
    if any(segment in {".", ".."} for segment in segments):
        raise IdentityResolutionError("SPIFFE path must not contain dot segments")
    if "//" in parsed.path:
        raise IdentityResolutionError("SPIFFE path must not contain empty segments")
    return SpiffeID(parsed.netloc, parsed.path)


def validate_workload_identity(value: str) -> str:
    """Validate a workload identity URI and return its canonical form.

    SPIFFE receives strict validation.  Other absolute URI schemes remain
    usable for OIDC, cloud workload, PKI, or local identities, but must be
    canonical and must not contain a fragment.
    """

    _canonical_text(value, "workload_identity", max_bytes=2048)
    parsed = urlsplit(value)
    if not parsed.scheme:
        raise IdentityResolutionError("workload identity must be an absolute URI")
    if parsed.fragment:
        raise IdentityResolutionError("workload identity must not include a fragment")
    if parsed.scheme == "spiffe":
        return parse_spiffe_id(value).uri
    return value


class WorkloadIdentityResolver(Protocol):
    """Resolve a transport-authenticated workload identity to Rosetta identity."""

    def resolve(
        self,
        workload_identity: str,
        *,
        principal_id: str,
        agent_id: str,
        execution_id: str,
        runtime_id: str,
    ) -> IdentityRef: ...


class StrictIdentityResolver:
    """Minimal resolver that validates externally authenticated identity data.

    Authentication itself belongs to the transport/runtime (mTLS, workload API,
    OIDC, cloud IAM).  The resolver refuses missing identities and performs no
    unsafe inference from agent-authored payloads.
    """

    def resolve(
        self,
        workload_identity: str,
        *,
        principal_id: str,
        agent_id: str,
        execution_id: str,
        runtime_id: str,
    ) -> IdentityRef:
        return IdentityRef(
            principal_id=principal_id,
            agent_id=agent_id,
            execution_id=execution_id,
            runtime_id=runtime_id,
            workload_identity=validate_workload_identity(workload_identity),
        )
