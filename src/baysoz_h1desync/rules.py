"""Rule definitions for baysoz-h1desync.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    title: str
    description: str
    remediation: str


RULES: dict[str, Rule] = {}


def _r(rule_id: str, severity: Severity, title: str, description: str, remediation: str) -> Rule:
    rule = Rule(rule_id, severity, title, description, remediation)
    RULES[rule_id] = rule
    return rule


R_CL_TE_CONFLICT = _r(
    "H1D001",
    Severity.CRITICAL,
    "Content-Length and Transfer-Encoding both present",
    "Request contains both Content-Length and Transfer-Encoding headers. RFC 9112 requires "
    "recipients to reject such messages; proxies and backends that prioritize different "
    "headers create CL.TE/TE.CL desync windows.",
    "Remove one framing header. Prefer Transfer-Encoding: chunked only when necessary and "
    "ensure all hops reject ambiguous framing.",
)
R_TE_OBFUSCATION = _r(
    "H1D002",
    Severity.CRITICAL,
    "Obfuscated Transfer-Encoding value",
    "Transfer-Encoding header value is not a canonical 'chunked' token. Obfuscations "
    "(case tricks, whitespace, duplicate tokens, unknown codings like 'xchunked') are used "
    "to make one hop ignore TE while another honors it.",
    "Normalize to a single 'Transfer-Encoding: chunked' header. Reject requests with "
    "unknown or malformed transfer-codings.",
)
R_MULTIPLE_CL = _r(
    "H1D003",
    Severity.CRITICAL,
    "Multiple Content-Length headers",
    "Multiple Content-Length headers were observed. Differing or duplicate CL values "
    "are a classic request-smuggling vector (CL.CL) and must be rejected.",
    "Send exactly one valid Content-Length header or use chunked encoding.",
)
R_CL_MISMATCH = _r(
    "H1D004",
    Severity.CRITICAL,
    "Conflicting Content-Length values",
    "Multiple Content-Length headers carry different values. This is unambiguously "
    "malformed and exploitable across parser differentials.",
    "Reject the request. Never forward messages with conflicting Content-Length values.",
)
R_INVALID_CL = _r(
    "H1D005",
    Severity.HIGH,
    "Invalid Content-Length value",
    "Content-Length is not a valid non-negative decimal integer or contains forbidden "
    "formatting (sign, leading zeros ambiguity, whitespace abuse, overflow).",
    "Use a single, plain decimal Content-Length with no sign or padding.",
)
R_BARE_LF = _r(
    "H1D006",
    Severity.HIGH,
    "Bare LF line endings in header section",
    "Header lines are terminated with bare LF instead of CRLF. Some parsers accept bare LF "
    "while others do not, enabling header smuggling and boundary confusion.",
    "Normalize to CRLF line endings and reject bare LF in request headers.",
)
R_OBS_FOLD = _r(
    "H1D007",
    Severity.HIGH,
    "Obsolete header line folding (obs-fold)",
    "A header continuation line (obs-fold) was observed. Obsolete folding is forbidden by "
    "RFC 9112 and can be used to smuggle headers past intermediaries.",
    "Reject obs-folded headers. Serialize header values on a single line.",
)
R_MISSING_HOST = _r(
    "H1D008",
    Severity.MEDIUM,
    "Missing Host header",
    "HTTP/1.1 request is missing a Host header. This is invalid and can cause routing "
    "ambiguity in virtual-hosted environments.",
    "Include exactly one Host header.",
)
R_DUPLICATE_HOST = _r(
    "H1D009",
    Severity.HIGH,
    "Duplicate Host header",
    "Multiple Host headers were observed. Conflicting host routing is a security risk and "
    "can enable request routing confusion.",
    "Send exactly one Host header.",
)
R_TE_NOT_FINAL_CHUNKED = _r(
    "H1D010",
    Severity.HIGH,
    "Transfer-Encoding does not end with chunked",
    "RFC 9112 requires that if Transfer-Encoding is present in a request, the final "
    "coding must be 'chunked'. Other terminal codings create ambiguous framing.",
    "Use 'chunked' as the final transfer coding or reject the request.",
)
R_CL_TE_DIFFERENTIAL = _r(
    "H1D011",
    Severity.CRITICAL,
    "Parser differential: framing disagreement detected",
    "Modeled parser profiles disagree on how to frame this request's body (e.g., one uses "
    "Content-Length, another uses chunked, another rejects). This is a desync condition.",
    "Eliminate framing ambiguity. Enforce RFC-strict parsing at all hops and reject "
    "messages with CL/TE conflicts or malformed framing.",
)
R_AMBIGUOUS_BODY_NO_FRAMING = _r(
    "H1D012",
    Severity.MEDIUM,
    "Ambiguous body framing for request with payload indicators",
    "Request appears to carry a body or smuggling payload but has no valid Content-Length "
    "or Transfer-Encoding framing. Different parsers may consume different byte counts.",
    "Define explicit body framing. Reject requests with payload bytes and no framing.",
)
R_SPACE_BEFORE_COLON = _r(
    "H1D013",
    Severity.HIGH,
    "Whitespace between header name and colon",
    "Header name contains whitespace before the colon. This is forbidden and causes "
    "differential parsing (some parsers ignore the header, others accept it).",
    "Remove whitespace between the header name and colon.",
)
R_DUPLICATE_HEADER_CONFLICT = _r(
    "H1D014",
    Severity.MEDIUM,
    "Duplicate singular header with conflicting values",
    "A header that should be singular appears multiple times with different values.",
    "Ensure singular headers (Host, Content-Length) appear only once.",
)
R_REQUEST_LINE_ANOMALY = _r(
    "H1D015",
    Severity.MEDIUM,
    "Request-line anomaly",
    "The HTTP request line is malformed or uses an unexpected form that can cause "
    "differential interpretation across parsers.",
    "Use a well-formed request line: METHOD SP request-target SP HTTP/1.1 CRLF.",
)
R_NON_HTTP11_TE = _r(
    "H1D016",
    Severity.HIGH,
    "Transfer-Encoding present on non-HTTP/1.1 message",
    "Transfer-Encoding is only defined for HTTP/1.1. Presence on other versions creates "
    "parser ambiguity.",
    "Use Transfer-Encoding only with HTTP/1.1 or reject the message.",
)


def all_rules() -> list[Rule]:
    return list(RULES.values())
