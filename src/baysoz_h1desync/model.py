"""Core data models for baysoz-h1desync.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class FramingDecision(str, Enum):
    """How a parser profile decides to frame the request body."""

    CONTENT_LENGTH = "content-length"
    CHUNKED = "chunked"
    NONE = "none"  # no body (e.g. GET) / EOF-delimited in some models
    REJECT = "reject"  # parser would reject as malformed


@dataclass(frozen=True)
class HeaderField:
    name: str
    value: str
    raw_name: str
    raw_value: str
    line_no: int
    obs_fold: bool = False
    bare_lf: bool = False


@dataclass
class ParsedRequest:
    raw: bytes
    normalized: str
    method: str
    target: str
    version: str
    headers: list[HeaderField] = field(default_factory=list)
    body: str = ""
    header_end_index: int = -1
    parse_errors: list[str] = field(default_factory=list)
    line_endings: dict[str, int] = field(default_factory=dict)

    @property
    def header_map_lower(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for h in self.headers:
            out.setdefault(h.name.lower(), []).append(h.value)
        return out

    def headers_named(self, name: str) -> list[HeaderField]:
        needle = name.lower()
        return [h for h in self.headers if h.name.lower() == needle]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ProfileResult:
    profile: str
    decision: FramingDecision
    content_length: int | None
    transfer_encoding: str | None
    reason: str
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "decision": self.decision.value,
            "content_length": self.content_length,
            "transfer_encoding": self.transfer_encoding,
            "reason": self.reason,
            "flags": list(self.flags),
        }


@dataclass
class ScanReport:
    source: str
    ok: bool
    findings: list[Finding] = field(default_factory=list)
    profiles: list[ProfileResult] = field(default_factory=list)
    request: dict[str, Any] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "ok": self.ok,
            "stats": self.stats,
            "request": self.request,
            "profiles": [p.to_dict() for p in self.profiles],
            "findings": [f.to_dict() for f in self.findings],
        }
