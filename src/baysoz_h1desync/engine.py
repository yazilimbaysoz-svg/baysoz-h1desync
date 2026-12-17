"""Analysis engine: rules + differential evaluation.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .model import Finding, FramingDecision, ScanReport, Severity
from .parser import parse_request
from .profiles import evaluate_all
from .rules import (
    R_AMBIGUOUS_BODY_NO_FRAMING,
    R_BARE_LF,
    R_CL_MISMATCH,
    R_CL_TE_CONFLICT,
    R_CL_TE_DIFFERENTIAL,
    R_DUPLICATE_HEADER_CONFLICT,
    R_DUPLICATE_HOST,
    R_INVALID_CL,
    R_MISSING_HOST,
    R_MULTIPLE_CL,
    R_NON_HTTP11_TE,
    R_OBS_FOLD,
    R_REQUEST_LINE_ANOMALY,
    R_SPACE_BEFORE_COLON,
    R_TE_NOT_FINAL_CHUNKED,
    R_TE_OBFUSCATION,
)


def _finding(rule, message: str, evidence: dict[str, Any] | None = None) -> Finding:
    return Finding(
        rule_id=rule.rule_id,
        severity=rule.severity,
        title=rule.title,
        message=message,
        evidence=evidence or {},
        remediation=rule.remediation,
    )


def _has_flag(results, flag_prefix: str) -> list[str]:
    out: list[str] = []
    for r in results:
        for f in r.flags:
            if f == flag_prefix or f.startswith(flag_prefix):
                out.append(f"{r.profile}:{f}")
    return out


def analyze_request(
    raw: bytes | str,
    *,
    source: str = "<inline>",
    profile_names: list[str] | None = None,
) -> ScanReport:
    req = parse_request(raw)
    findings: list[Finding] = []
    profiles = evaluate_all(req, profile_names)

    # Request-line checks
    if req.parse_errors:
        for err in req.parse_errors:
            findings.append(
                _finding(
                    R_REQUEST_LINE_ANOMALY,
                    f"Request parse anomaly: {err}",
                    {"error": err, "request_line": req.normalized.split("\n")[0][:200]},
                )
            )
    if req.method and not req.method.isupper():
        findings.append(
            _finding(
                R_REQUEST_LINE_ANOMALY,
                f"Unusual method casing: {req.method!r}",
                {"method": req.method},
            )
        )
    if req.version and req.version not in ("HTTP/1.0", "HTTP/1.1", "HTTP/0.9"):
        findings.append(
            _finding(
                R_REQUEST_LINE_ANOMALY,
                f"Unexpected HTTP version: {req.version!r}",
                {"version": req.version},
            )
        )

    # Host
    host_headers = req.headers_named("host")
    if req.version == "HTTP/1.1" and len(host_headers) == 0:
        findings.append(_finding(R_MISSING_HOST, "HTTP/1.1 request has no Host header.", {}))
    if len(host_headers) > 1:
        findings.append(
            _finding(
                R_DUPLICATE_HOST,
                f"Found {len(host_headers)} Host headers.",
                {"values": [h.value for h in host_headers]},
            )
        )

    # CL/TE analysis
    cl_headers = req.headers_named("content-length")
    te_headers = req.headers_named("transfer-encoding")

    if cl_headers and te_headers:
        findings.append(
            _finding(
                R_CL_TE_CONFLICT,
                "Request contains both Content-Length and Transfer-Encoding headers.",
                {
                    "content_length_values": [h.value for h in cl_headers],
                    "transfer_encoding_values": [h.value for h in te_headers],
                },
            )
        )

    if len(cl_headers) > 1:
        values = [h.value.strip() for h in cl_headers]
        findings.append(
            _finding(
                R_MULTIPLE_CL,
                f"Multiple Content-Length headers observed ({len(cl_headers)}).",
                {"values": values},
            )
        )
        # Check conflict
        parsed_vals = []
        conflict = False
        for v in values:
            for part in v.split(","):
                p = part.strip()
                if p.isdigit():
                    parsed_vals.append(int(p))
                else:
                    conflict = True
        if len(set(parsed_vals)) > 1:
            conflict = True
        if conflict:
            findings.append(
                _finding(
                    R_CL_MISMATCH,
                    "Content-Length headers carry conflicting values.",
                    {"values": values},
                )
            )

    # Invalid CL
    for h in cl_headers:
        v = h.value.strip()
        if not v or not v.isascii() or not v.isdigit() or (len(v) > 1 and v.startswith("0")):
            # "0" is valid, "00" suspicious; but also +0, -0, spaces
            if not (v.isdigit() and (v == "0" or not v.startswith("0"))):
                findings.append(
                    _finding(
                        R_INVALID_CL,
                        f"Invalid Content-Length value: {h.value!r}",
                        {"value": h.value, "line": h.line_no},
                    )
                )
        if len(v) > 18:
            findings.append(
                _finding(
                    R_INVALID_CL,
                    "Content-Length value is excessively large.",
                    {"value_len": len(v), "line": h.line_no},
                )
            )

    # TE obfuscation
    for h in te_headers:
        raw = h.raw_value
        value = h.value
        tokens = [t.strip() for t in value.split(",") if t.strip()]
        lowered = [t.lower() for t in tokens]
        is_obfuscated = False
        reasons: list[str] = []
        # Normal OWS is a single leading space after colon; flag tabs/multi-space/other oddities.
        if "\t" in raw:
            is_obfuscated = True
            reasons.append("tab")
        if raw not in (value, f" {value}"):
            # allows "chunked" or " chunked" but flags odd spacing/forms
            if raw.strip().lower() == "chunked" and raw != " chunked":
                is_obfuscated = True
                reasons.append("whitespace")
        if any(t.lower() != "chunked" for t in tokens):
            is_obfuscated = True
            reasons.append("non-chunked-token")
        if any(t != t.lower() and t.lower() == "chunked" for t in tokens):
            is_obfuscated = True
            reasons.append("case-variation")
        if lowered.count("chunked") > 1:
            is_obfuscated = True
            reasons.append("duplicate-chunked")
        if not (len(tokens) == 1 and lowered == ["chunked"]):
            is_obfuscated = True
            reasons.append("not-canonical-chunked")
        if is_obfuscated:
            findings.append(
                _finding(
                    R_TE_OBFUSCATION,
                    f"Transfer-Encoding value is obfuscated/non-canonical: {value!r}",
                    {
                        "value": value,
                        "raw_value": raw,
                        "reasons": sorted(set(reasons)),
                        "line": h.line_no,
                    },
                )
            )
        # TE must end with chunked
        if not lowered or lowered[-1] != "chunked":
            findings.append(
                _finding(
                    R_TE_NOT_FINAL_CHUNKED,
                    "Transfer-Encoding does not end with 'chunked'.",
                    {"tokens": tokens, "line": h.line_no},
                )
            )

    # TE on non-HTTP/1.1
    if te_headers and req.version and req.version.upper() != "HTTP/1.1":
        findings.append(
            _finding(
                R_NON_HTTP11_TE,
                f"Transfer-Encoding present with version {req.version!r}.",
                {"version": req.version},
            )
        )

    # Bare LF / obs-fold / space-before-colon
    if req.line_endings.get("bare_lf", 0) > 0:
        findings.append(
            _finding(
                R_BARE_LF,
                f"Request uses bare LF line endings ({req.line_endings.get('bare_lf')} bare LF).",
                {"line_endings": req.line_endings},
            )
        )
    for h in req.headers:
        if h.obs_fold:
            findings.append(
                _finding(
                    R_OBS_FOLD,
                    f"Obs-folded header observed at line {h.line_no}: {h.raw_name!r}",
                    {"header": h.raw_name, "line": h.line_no},
                )
            )
        if h.raw_name != h.raw_name.rstrip(" \t"):
            findings.append(
                _finding(
                    R_SPACE_BEFORE_COLON,
                    f"Whitespace before colon in header name: {h.raw_name!r}",
                    {"raw_name": h.raw_name, "line": h.line_no},
                )
            )

    # Duplicate singular headers with conflicting values
    by_name: dict[str, list[str]] = {}
    for h in req.headers:
        by_name.setdefault(h.name.lower(), []).append(h.value)
    for name in ("host", "content-length"):
        vals = by_name.get(name, [])
        if len(vals) > 1 and len(set(vals)) != 1:
            findings.append(
                _finding(
                    R_DUPLICATE_HEADER_CONFLICT,
                    f"Singular header {name!r} appears with conflicting values.",
                    {"header": name, "values": vals},
                )
            )

    # Differential analysis
    decisions = {r.profile: r.decision for r in profiles}
    unique_decisions = set(decisions.values())
    # Meaningful when profiles disagree (e.g. CL vs TE vs REJECT).
    meaningful = {d for d in unique_decisions}
    if len(meaningful) > 1:
        # classify severity: CL vs CHUNKED disagreement is critical; reject-vs-accept is high
        has_cl = FramingDecision.CONTENT_LENGTH in meaningful
        has_te = FramingDecision.CHUNKED in meaningful
        sev = Severity.CRITICAL if (has_cl and has_te) else Severity.HIGH
        diff_evidence = {
            "profiles": {p.profile: p.to_dict() for p in profiles},
            "decisions": {k: v.value for k, v in decisions.items()},
        }
        findings.append(
            Finding(
                rule_id=R_CL_TE_DIFFERENTIAL.rule_id,
                severity=sev,
                title=R_CL_TE_DIFFERENTIAL.title,
                message=(
                    "Parser profiles disagree on request framing: "
                    + ", ".join(f"{k}={v.value}" for k, v in decisions.items())
                ),
                evidence=diff_evidence,
                remediation=R_CL_TE_DIFFERENTIAL.remediation,
            )
        )

    # Ambiguous body with no framing
    if (
        req.body.strip()
        and not cl_headers
        and not te_headers
        and req.method.upper() in {"POST", "PUT", "PATCH", "OPTIONS"}
    ):
        findings.append(
            _finding(
                R_AMBIGUOUS_BODY_NO_FRAMING,
                "Request has a body but no Content-Length or Transfer-Encoding framing.",
                {"method": req.method, "body_len": len(req.body)},
            )
        )

    # Deduplicate findings by (rule_id, message, evidence signature)
    seen: set[tuple[str, str, str]] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.message, str(sorted(f.evidence.items())))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    # Sort by severity desc then rule id
    deduped.sort(key=lambda x: (-x.severity.rank, x.rule_id, x.message))

    ok = not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in deduped)
    report = ScanReport(
        source=source,
        ok=ok,
        findings=deduped,
        profiles=profiles,
        request={
            "method": req.method,
            "target": req.target,
            "version": req.version,
            "header_count": len(req.headers),
            "headers": [{"name": h.name, "value": h.value, "line": h.line_no} for h in req.headers],
            "body_length": len(req.body),
            "parse_errors": req.parse_errors,
            "line_endings": req.line_endings,
        },
        stats={
            "finding_count": len(deduped),
            "critical": sum(1 for f in deduped if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in deduped if f.severity == Severity.HIGH),
            "medium": sum(1 for f in deduped if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in deduped if f.severity == Severity.LOW),
            "profiles_evaluated": len(profiles),
            "unique_decisions": sorted(d.value for d in unique_decisions),
        },
    )
    return report


def scan_file(path: str | Path, *, profile_names: list[str] | None = None) -> ScanReport:
    p = Path(path)
    data = p.read_bytes()
    return analyze_request(data, source=str(p), profile_names=profile_names)


def scan_path(path: str | Path, *, profile_names: list[str] | None = None) -> list[ScanReport]:
    p = Path(path)
    if p.is_file():
        return [scan_file(p, profile_names=profile_names)]
    reports: list[ScanReport] = []
    for child in sorted(p.rglob("*")):
        if child.is_file() and child.suffix.lower() in {".http", ".req", ".txt", ".raw"}:
            reports.append(scan_file(child, profile_names=profile_names))
    return reports
