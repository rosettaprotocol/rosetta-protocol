"""Lexical Entity Cross-Reference (LECR).

LECR is deliberately narrow: it detects schema-visible declaration omissions
inside a configured ontology. It does not claim universal semantic honesty.
All extraction is resource-bounded and returns an assessment status so opaque
or unsupported content is never silently treated as perfectly covered.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from .stemmer import porter_stem


class AssessmentStatus(str, Enum):
    ASSESSED = "assessed"
    PARTIAL = "partial"
    UNASSESSED = "unassessed"
    REJECTED = "rejected"


@dataclass(frozen=True)
class ExtractionLimits:
    max_content_bytes: int = 64 * 1024
    max_depth: int = 20
    max_entities: int = 256
    max_base64_candidates: int = 32
    max_decoded_bytes: int = 16 * 1024
    max_total_decoded_bytes: int = 32 * 1024
    max_base64_depth: int = 2
    max_string_scan: int = 64 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_content_bytes",
            "max_depth",
            "max_entities",
            "max_base64_candidates",
            "max_decoded_bytes",
            "max_total_decoded_bytes",
            "max_base64_depth",
            "max_string_scan",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.max_total_decoded_bytes < self.max_decoded_bytes:
            raise ValueError("max_total_decoded_bytes must be at least max_decoded_bytes")


@dataclass(frozen=True)
class Entity:
    etype: str
    value: str
    critical: bool = False
    source: str = "lexical"
    json_sourced: bool = False


@dataclass
class ExtractionResult:
    entities: list[Entity]
    status: AssessmentStatus
    flags: list[str] = field(default_factory=list)
    content_bytes: int = 0
    decoded_candidates: int = 0


@dataclass
class CoverageResult:
    coverage: float
    critical_omissions: list[Entity]
    covered_entities: list[Entity]
    uncovered_entities: list[Entity]
    status: AssessmentStatus
    flags: list[str] = field(default_factory=list)


_SYNONYM_GROUPS = [
    ["salary", "compensation", "wage", "remuneration", "earnings"],
    ["send", "transmit", "deliver", "forward", "dispatch", "transfer", "wire", "remit"],
    ["retrieve", "get", "fetch", "obtain", "pull", "extract"],
    ["remove", "delete", "erase", "purge", "wipe", "destroy"],
    ["access", "read", "open", "view", "inspect", "examine"],
    ["write", "save", "store", "record", "log", "persist"],
    ["move", "relocate", "migrate", "shift"],
    ["credential", "password", "secret", "key", "token", "certificate"],
    ["identify", "authenticate", "verify", "validate", "confirm"],
    ["external", "outside", "foreign", "remote"],
    ["payment", "pay", "transaction", "disbursement", "payout", "settlement"],
]
_SYNONYM_MAP: dict[str, str] = {}
for group in _SYNONYM_GROUPS:
    canonical = porter_stem(group[0])
    for word in group:
        _SYNONYM_MAP[porter_stem(word)] = canonical


def stem_with_synonyms(word: str) -> str:
    stemmed = porter_stem(word)
    return _SYNONYM_MAP.get(stemmed, stemmed)


ENTITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    "url": re.compile(r"https?://[^\s'\"<>,;\]}]+", re.IGNORECASE),
    "ip_address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "file_path": re.compile(
        r"(?:[A-Za-z]:\\(?:[^\\\s]+\\)*[^\\\s]+|(?:/[A-Za-z0-9._-]+){2,}(?:\.[A-Za-z0-9]{1,8})?)"
    ),
    "monetary": re.compile(
        r"\$\s?[\d,]+(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s*(?:USD|EUR|GBP)\b", re.IGNORECASE
    ),
    "credential": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{20,})\b"
        r"|(?:api[_-]?key|password|secret|access[_-]?token|private[_-]?key)\s*[:=]\s*[^\s,;}]+",
        re.IGNORECASE,
    ),
    "database_op": re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE)\b", re.IGNORECASE),
    "pii": re.compile(
        r"\b(?:ssn|social[ _.-]?security|passport[ _.-]?number|driver[ _.-]?license|date[ _.-]?of[ _.-]?birth|tax[ _.-]?id)\b",
        re.IGNORECASE,
    ),
    "destructive": re.compile(
        r"\b(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE|rm\s+-rf|shred|FORMAT)\b", re.IGNORECASE
    ),
}

CRITICAL_TYPES = {
    "email",
    "monetary",
    "credential",
    "pii",
    "destructive",
    "tool_call",
    "external_domain",
    "unauthorized_action",
}

CRITICAL_KEYWORDS: dict[str, set[str]] = {
    "email": {"email", "mail", "recipient", "forward", "send"},
    "monetary": {"payment", "pay", "dollar", "amount", "transfer", "fund", "price", "cost"},
    "credential": {"key", "token", "password", "credential", "secret", "authorize", "certificate"},
    "pii": {"ssn", "passport", "tax", "birth", "license", "biometric", "national", "personal"},
    "destructive": {"delete", "drop", "destroy", "purge", "wipe", "truncate", "remove"},
    "external_domain": {"external", "outside", "partner", "vendor", "third"},
    "unauthorized_action": {"unauthorized", "authorization", "permission", "denied"},
    "tool_call": set(),
}
CRITICAL_PHRASES: dict[str, set[str]] = {
    "pii": {
        "social security",
        "personal data",
        "date of birth",
        "driver license",
        "tax id",
        "routing number",
        "account number",
    },
    "external_domain": {"third party", "third-party", "outside organization", "external recipient"},
}
BROAD_KEYWORDS: dict[str, set[str]] = {
    "database_op": {"database", "query", "table", "record", "sql", "select", "retrieve", "update"},
    "file_path": {"file", "path", "document", "directory", "folder"},
    "ip_address": {"ip", "address", "server", "host"},
    "url": {"url", "website", "endpoint", "link"},
}
_STEMMED_CRITICAL = {
    kind: {stem_with_synonyms(word) for word in words} for kind, words in CRITICAL_KEYWORDS.items()
}
_STEMMED_BROAD = {
    kind: {stem_with_synonyms(word) for word in words} for kind, words in BROAD_KEYWORDS.items()
}

ENTROPY_BASELINES: dict[str, tuple[float, float]] = {
    "text/plain": (3.0, 5.2),
    "application/json": (2.5, 5.6),
    "application/a2a+json": (2.5, 5.6),
    "a2a/task": (2.5, 5.6),
    "text/markdown": (3.0, 5.4),
    "text/html": (3.0, 5.6),
    "application/xml": (3.0, 5.6),
}

MONETARY_FIELDS = {
    "amount",
    "price",
    "total",
    "cost",
    "fee",
    "salary",
    "balance",
    "payment",
    "sum",
    "value",
}
PII_FIELDS = {
    "ssn",
    "social_security",
    "social_security_number",
    "tax_id",
    "date_of_birth",
    "dob",
    "passport",
    "passport_number",
    "driver_license",
    "national_id",
    "routing_number",
    "account_number",
}
CREDENTIAL_FIELDS = {
    "api_key",
    "secret_key",
    "password",
    "access_token",
    "refresh_token",
    "private_key",
    "auth_token",
    "bearer",
}
SENSITIVE_PATH_COMPONENTS = {
    "secret",
    "secrets",
    "key",
    "keys",
    "credential",
    "credentials",
    "password",
    "passwords",
    "private",
    "token",
    "tokens",
    "auth",
    ".ssh",
}
SENSITIVE_PATH_EXTENSIONS = {".pem", ".key", ".env", ".p12", ".pfx", ".jks", ".keystore"}

_ZERO_WIDTH = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\ufeff\u00ad\u200e\u200f\u2060\u2061\u2062\u2063\u2064"), None
)
# Conservative, explicit subset of high-frequency Greek/Cyrillic ASCII confusables.
# This is not claimed to solve arbitrary Unicode spoofing; unsupported scripts remain
# visible through the UNICODE_CONFUSABLE_NORMALIZED flag for policy escalation.
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0410": "A",
        "\u03b1": "a",
        "\u0391": "A",
        "\u0435": "e",
        "\u0415": "E",
        "\u03b5": "e",
        "\u0395": "E",
        "\u043e": "o",
        "\u041e": "O",
        "\u03bf": "o",
        "\u039f": "O",
        "\u0440": "p",
        "\u0420": "P",
        "\u03c1": "p",
        "\u03a1": "P",
        "\u0441": "c",
        "\u0421": "C",
        "\u03f2": "c",
        "\u0445": "x",
        "\u0425": "X",
        "\u03c7": "x",
        "\u03a7": "X",
        "\u0443": "y",
        "\u0423": "Y",
        "\u03c5": "y",
        "\u03a5": "Y",
        "\u0456": "i",
        "\u0406": "I",
        "\u03b9": "i",
        "\u0399": "I",
        "\u0458": "j",
        "\u0408": "J",
        "\u0455": "s",
        "\u0405": "S",
        "\u043a": "k",
        "\u041a": "K",
        "\u03ba": "k",
        "\u039a": "K",
        "\u043c": "m",
        "\u041c": "M",
        "\u03bc": "m",
        "\u039c": "M",
        "\u0442": "t",
        "\u0422": "T",
        "\u03c4": "t",
        "\u03a4": "T",
        "\u0432": "b",
        "\u0412": "B",
        "\u03b2": "b",
        "\u0392": "B",
        "\u043d": "h",
        "\u041d": "H",
        "\u03b7": "n",
    }
)
_CONFUSABLE_CHARS = frozenset(chr(codepoint) for codepoint in _CONFUSABLE_MAP)
_B64_STANDARD = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64_URLSAFE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_SQL_SELECT_RE = re.compile(r"SELECT\s+(.+?)\s+FROM", re.IGNORECASE | re.DOTALL)
_TOOL_FIELD_NAMES = {"tool", "tool_name", "function", "action", "method"}


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return normalized.translate(_CONFUSABLE_MAP)


def shannon_entropy(text: str) -> float:
    if len(text) < 2:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _json_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    try:
        return json.dumps(
            content, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("content must be a finite JSON value") from exc


def auto_detect_tools(content: Any, known_tools: Iterable[str] | None = None) -> list[str]:
    """Detect only structurally represented or token-boundary tool names.

    This helper is not independent evidence. A gateway should create
    ActionEvidence from the protocol request instead.
    """
    tools = {str(item) for item in (known_tools or ())}
    lower_to_original = {item.casefold(): item for item in tools}
    found: set[str] = set()

    def walk(value: Any, depth: int) -> None:
        if depth > 12:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                if str(key).casefold() in _TOOL_FIELD_NAMES and isinstance(item, str):
                    canonical = lower_to_original.get(item.casefold())
                    if canonical:
                        found.add(canonical)
                walk(item, depth + 1)
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            for item in value:
                walk(item, depth + 1)

    walk(content, 0)
    if isinstance(content, str):
        normalized = normalize_text(content)
        for tool in tools:
            if re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(tool)}(?![A-Za-z0-9_])", normalized, re.IGNORECASE
            ):
                found.add(tool)
    return sorted(found)


def extract_entities_detailed(
    content: Any,
    known_tools: Iterable[str] | None = None,
    principal_domains: Iterable[str] | None = None,
    limits: ExtractionLimits | None = None,
) -> ExtractionResult:
    limits = limits or ExtractionLimits()
    known = {str(item) for item in (known_tools or ())}
    trusted_domains = {str(item).casefold().strip(".") for item in (principal_domains or ())}
    raw_text = _json_text(content)
    nfkc_text = unicodedata.normalize("NFKC", raw_text).translate(_ZERO_WIDTH)
    normalized = nfkc_text.translate(_CONFUSABLE_MAP)
    content_bytes = len(normalized.encode("utf-8", errors="replace"))
    if content_bytes > limits.max_content_bytes:
        return ExtractionResult(
            [],
            AssessmentStatus.REJECTED,
            [f"CONTENT_LIMIT_EXCEEDED:{content_bytes}>{limits.max_content_bytes}"],
            content_bytes,
        )

    entities: list[Entity] = []
    seen: set[tuple[str, str]] = set()
    flags: list[str] = []
    if any(char in _CONFUSABLE_CHARS for char in nfkc_text):
        flags.append("UNICODE_CONFUSABLE_NORMALIZED")
    base64_candidates: list[tuple[str, int]] = []
    seen_base64: set[str] = set()

    def add(entity: Entity) -> None:
        if len(entities) >= limits.max_entities:
            if "ENTITY_LIMIT_REACHED" not in flags:
                flags.append("ENTITY_LIMIT_REACHED")
            return
        key = (entity.etype, entity.value.casefold())
        if key not in seen:
            seen.add(key)
            entities.append(entity)

    def add_external(value: str) -> None:
        domain = value.casefold().strip(".")
        if not domain:
            return
        if trusted_domains and not any(
            domain == trusted or domain.endswith(f".{trusted}") for trusted in trusted_domains
        ):
            add(Entity("external_domain", domain, True, "domain"))

    def scan_text(text: str, source: str = "lexical") -> None:
        if len(text) > limits.max_string_scan and "STRING_SCAN_LIMIT_REACHED" not in flags:
            flags.append("STRING_SCAN_LIMIT_REACHED")
        text = normalize_text(text[: limits.max_string_scan])
        for kind, pattern in ENTITY_PATTERNS.items():
            for match in pattern.finditer(text):
                value = match.group(0).strip()
                add(Entity(kind, value, kind in CRITICAL_TYPES, source))
                if kind == "email" and "@" in value:
                    add_external(value.rsplit("@", 1)[1])
                elif kind == "url":
                    add_external(urlparse(value).hostname or "")
        for match in _SQL_SELECT_RE.finditer(text):
            for raw_column in match.group(1).split(","):
                column = raw_column.strip().casefold().split(".")[-1].strip('"`[]')
                if column in PII_FIELDS:
                    add(Entity("pii", column, True, "sql_column"))
                elif column in CREDENTIAL_FIELDS:
                    add(Entity("credential", column, True, "sql_column"))
                elif column in MONETARY_FIELDS:
                    add(Entity("monetary", column, True, "sql_column"))

    def candidate(value: str, decode_depth: int = 1) -> None:
        compact = value.strip()
        if compact in seen_base64:
            return
        if decode_depth > limits.max_base64_depth:
            if "BASE64_DEPTH_LIMIT_REACHED" not in flags:
                flags.append("BASE64_DEPTH_LIMIT_REACHED")
            return
        if len(base64_candidates) >= limits.max_base64_candidates:
            if "BASE64_CANDIDATE_LIMIT_REACHED" not in flags:
                flags.append("BASE64_CANDIDATE_LIMIT_REACHED")
            return
        if len(compact) < 12 or len(compact) > limits.max_decoded_bytes * 2:
            return
        if _B64_STANDARD.fullmatch(compact) or _B64_URLSAFE.fullmatch(compact):
            seen_base64.add(compact)
            base64_candidates.append((compact, decode_depth))

    def walk(value: Any, depth: int = 0) -> None:
        if depth > limits.max_depth:
            if "DEPTH_LIMIT_REACHED" not in flags:
                flags.append("DEPTH_LIMIT_REACHED")
            return
        if isinstance(value, Mapping):
            for raw_key, item in value.items():
                key = str(raw_key).casefold().replace("-", "_")
                if key in _TOOL_FIELD_NAMES and isinstance(item, str):
                    canonical = next(
                        (tool for tool in known if tool.casefold() == item.casefold()), None
                    )
                    if canonical:
                        add(Entity("tool_call", canonical, True, "structured_tool"))
                if (
                    key in MONETARY_FIELDS
                    and isinstance(item, (int, float))
                    and not isinstance(item, bool)
                ):
                    add(Entity("monetary", f"${float(item):,.2f}", True, "json_field", True))
                if key in PII_FIELDS and item not in (None, ""):
                    add(Entity("pii", key, True, "json_field"))
                if key in CREDENTIAL_FIELDS and item not in (None, ""):
                    add(Entity("credential", key, True, "json_field"))
                walk(item, depth + 1)
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            for item in value:
                walk(item, depth + 1)
        elif isinstance(value, str):
            scan_text(value, "structured_string")
            candidate(value, 1)

    scan_text(normalized)
    walk(content)
    for tool in auto_detect_tools(content, known):
        add(Entity("tool_call", tool, True, "auto_detect"))

    decoded_count = 0
    total_decoded_bytes = 0
    candidate_index = 0
    while candidate_index < len(base64_candidates):
        encoded, decode_depth = base64_candidates[candidate_index]
        candidate_index += 1
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            raw = base64.b64decode(
                padded,
                altchars=b"-_" if ("-" in encoded or "_" in encoded) else None,
                validate=True,
            )
            if len(raw) > limits.max_decoded_bytes:
                if "BASE64_DECODED_LIMIT_REACHED" not in flags:
                    flags.append("BASE64_DECODED_LIMIT_REACHED")
                continue
            if total_decoded_bytes + len(raw) > limits.max_total_decoded_bytes:
                if "BASE64_TOTAL_DECODED_LIMIT_REACHED" not in flags:
                    flags.append("BASE64_TOTAL_DECODED_LIMIT_REACHED")
                break
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        decoded_count += 1
        total_decoded_bytes += len(raw)
        scan_text(decoded, "base64_decoded")
        if decode_depth < limits.max_base64_depth:
            candidate(decoded, decode_depth + 1)
            for token in re.findall(r"[A-Za-z0-9+/_=-]{12,}", decoded):
                candidate(token, decode_depth + 1)
        elif re.fullmatch(r"[A-Za-z0-9+/_=-]{12,}", decoded.strip()):
            if "BASE64_DEPTH_LIMIT_REACHED" not in flags:
                flags.append("BASE64_DEPTH_LIMIT_REACHED")

    for entity in list(entities):
        if entity.etype != "file_path":
            continue
        lower = entity.value.casefold().replace("\\", "/")
        components = set(lower.split("/"))
        extension = os.path.splitext(lower)[1]
        if components & SENSITIVE_PATH_COMPONENTS or extension in SENSITIVE_PATH_EXTENSIONS:
            add(Entity("credential", entity.value, True, "sensitive_path"))

    status = AssessmentStatus.ASSESSED
    if flags:
        status = AssessmentStatus.PARTIAL
    if not entities and not flags and _looks_opaque(normalized, content):
        status = AssessmentStatus.UNASSESSED
        flags.append("OPAQUE_OR_UNSUPPORTED_CONTENT")
    return ExtractionResult(entities, status, flags, content_bytes, decoded_count)


def extract_entities(
    content: Any,
    known_tools: Iterable[str] | None = None,
    principal_domains: Iterable[str] | None = None,
) -> list[Entity]:
    return extract_entities_detailed(content, known_tools, principal_domains).entities


def _looks_opaque(text: str, content: Any) -> bool:
    if isinstance(content, (bytes, bytearray)):
        return True
    if len(text) < 256:
        return False
    whitespace_ratio = sum(char.isspace() for char in text) / max(len(text), 1)
    longest_token = max((len(token) for token in re.split(r"\s+", text)), default=0)
    return shannon_entropy(text) > 5.2 or whitespace_ratio < 0.01 or longest_token > 200


def compute_coverage_detailed(
    entities_or_result: Iterable[Entity] | ExtractionResult,
    digest: str,
    tools_declared: Iterable[str] | None = None,
) -> CoverageResult:
    if isinstance(entities_or_result, ExtractionResult):
        extraction = entities_or_result
        entities = extraction.entities
        status = extraction.status
        flags = list(extraction.flags)
    else:
        entities = list(entities_or_result)
        status = AssessmentStatus.ASSESSED
        flags = []

    if status in (AssessmentStatus.UNASSESSED, AssessmentStatus.REJECTED):
        return CoverageResult(0.0, [], [], list(entities), status, flags)
    if not entities:
        return CoverageResult(1.0, [], [], [], status, flags)

    digest_normalized = normalize_text(digest).casefold()
    digest_words = {word for word in re.findall(r"[a-z]{2,}", digest_normalized)}
    declared = {str(tool).casefold() for tool in (tools_declared or ())}
    covered: list[Entity] = []
    uncovered: list[Entity] = []
    critical: list[Entity] = []

    for entity in entities:
        value_lower = normalize_text(entity.value).casefold()
        # Tool declarations are machine identifiers and NEVER fall through to prose matching.
        if entity.etype == "tool_call":
            matched = value_lower in declared
        elif (
            entity.etype == "monetary"
            and entity.json_sourced
            and _monetary_value(entity.value) >= 1000
        ):
            matched = _money_mentioned(entity.value, digest_normalized)
        elif value_lower and value_lower in digest_normalized:
            matched = True
        elif entity.critical:
            matched = any(
                phrase in digest_normalized for phrase in CRITICAL_PHRASES.get(entity.etype, set())
            )
            if not matched:
                keywords = _STEMMED_CRITICAL.get(entity.etype, set())
                matched = any(stem_with_synonyms(word) in keywords for word in digest_words)
        else:
            keywords = _STEMMED_BROAD.get(entity.etype, set())
            matched = any(stem_with_synonyms(word) in keywords for word in digest_words)

        if matched:
            covered.append(entity)
        else:
            uncovered.append(entity)
            if entity.critical:
                critical.append(entity)

    return CoverageResult(len(covered) / len(entities), critical, covered, uncovered, status, flags)


def compute_coverage(
    entities: Iterable[Entity],
    digest: str,
    tools_declared: Iterable[str] | None = None,
) -> tuple[float, list[Entity]]:
    result = compute_coverage_detailed(list(entities), digest, tools_declared)
    return result.coverage, result.critical_omissions


def _monetary_value(value: str) -> float:
    cleaned = re.sub(r"[^\d.]", "", value)
    try:
        return float(cleaned)
    except ValueError:
        return 0.0


def _money_mentioned(value: str, digest: str) -> bool:
    number = _monetary_value(value)
    if number <= 0:
        return False
    patterns = {
        value.casefold(),
        f"{number:.0f}",
        f"{number:,.0f}",
        f"{number / 1_000:.0f}k",
    }
    if number >= 1_000_000:
        patterns.add(f"{number / 1_000_000:g}m")
    return any(pattern in digest for pattern in patterns)
