"""Parser profile models for framing differential analysis.

These are documented, deterministic models (not emulations of specific vendors).
They exist to expose how plausible parser differences create desync windows.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import FramingDecision, HeaderField, ParsedRequest, ProfileResult


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    prefer_te: bool  # when both CL and TE present
    prefer_cl: bool  # when both CL and TE present (mutually exclusive with prefer_te)
    accept_bare_lf: bool
    accept_obs_fold: bool
    reject_ambiguous_cl: bool
    reject_te_obfuscation: bool
    accept_unknown_te: bool
    require_host: bool


PROFILES: dict[str, Profile] = {
    "rfc_strict": Profile(
        name="rfc_strict",
        description="RFC 9112 strict model: rejects ambiguity, requires CRLF, rejects obs-fold.",
        prefer_te=False,
        prefer_cl=False,
        accept_bare_lf=False,
        accept_obs_fold=False,
        reject_ambiguous_cl=True,
        reject_te_obfuscation=True,
        accept_unknown_te=False,
        require_host=True,
    ),
    "cl_priority": Profile(
        name="cl_priority",
        description="Proxy-like model that prioritizes Content-Length when both CL and TE present.",
        prefer_te=False,
        prefer_cl=True,
        accept_bare_lf=True,
        accept_obs_fold=False,
        reject_ambiguous_cl=True,
        reject_te_obfuscation=False,
        accept_unknown_te=True,
        require_host=False,
    ),
    "te_priority": Profile(
        name="te_priority",
        description=(
            "Backend-like model that prioritizes Transfer-Encoding when both CL and TE present."
        ),
        prefer_te=True,
        prefer_cl=False,
        accept_bare_lf=True,
        accept_obs_fold=False,
        reject_ambiguous_cl=True,
        reject_te_obfuscation=False,
        accept_unknown_te=False,
        require_host=False,
    ),
    "lenient_line_endings": Profile(
        name="lenient_line_endings",
        description=(
            "Lenient transport model that accepts bare LF and obs-fold; follows TE priority."
        ),
        prefer_te=True,
        prefer_cl=False,
        accept_bare_lf=True,
        accept_obs_fold=True,
        reject_ambiguous_cl=False,
        reject_te_obfuscation=False,
        accept_unknown_te=True,
        require_host=False,
    ),
    "obs_fold_tolerant": Profile(
        name="obs_fold_tolerant",
        description=(
            "Legacy tolerant model accepting obs-fold; strict on CL/TE conflicts otherwise."
        ),
        prefer_te=False,
        prefer_cl=False,
        accept_bare_lf=False,
        accept_obs_fold=True,
        reject_ambiguous_cl=True,
        reject_te_obfuscation=True,
        accept_unknown_te=False,
        require_host=True,
    ),
}


def _parse_content_length(headers: list[HeaderField]) -> tuple[int | None, list[str]]:
    flags: list[str] = []
    if not headers:
        return None, flags
    raw_values: list[str] = []
    for h in headers:
        # Content-Length can be sent as comma-separated in some cases but is invalid as multiple.
        for part in h.value.split(","):
            raw_values.append(part.strip())
    if len(raw_values) == 0:
        return None, ["cl:empty"]
    # reject non-digit
    parsed: list[int] = []
    for v in raw_values:
        if v == "" or not v.isascii() or not v.isdigit():
            flags.append(f"cl:invalid:{v!r}")
            return None, flags
        # Reject absurdly large to avoid memory/logic abuse in model
        if len(v) > 18:
            flags.append("cl:overflow")
            return None, flags
        try:
            n = int(v, 10)
        except ValueError:
            flags.append(f"cl:invalid:{v!r}")
            return None, flags
        if n < 0:
            flags.append("cl:negative")
            return None, flags
        parsed.append(n)
    if not parsed:
        return None, flags
    if len(set(parsed)) != 1:
        flags.append(f"cl:conflicting:{parsed!r}")
        return None, flags
    if len(headers) > 1 or len(raw_values) > 1:
        flags.append("cl:multiple")
    return parsed[0], flags


def _parse_transfer_encoding(headers: list[HeaderField]) -> tuple[str | None, list[str]]:
    flags: list[str] = []
    if not headers:
        return None, flags
    codings: list[str] = []
    for h in headers:
        for part in h.value.split(","):
            token = part.strip()
            if token:
                codings.append(token)
    if not codings:
        flags.append("te:empty")
        return None, flags
    normalized = [c.lower() for c in codings]
    # detect obfuscation: anything not exactly "chunked" tokens or duplicates/unknowns
    for c in codings:
        if c.lower() != "chunked":
            flags.append(f"te:unknown:{c!r}")
        # obfuscation indicators: raw whitespace, tab, or case-mixed token
        raw = h.raw_value
        if raw != raw.strip() or "\t" in raw:
            flags.append("te:whitespace-obfuscation")
    # Chunked must be final
    if not normalized or normalized[-1] != "chunked":
        flags.append("te:not-final-chunked")
    # duplicate chunked
    if normalized.count("chunked") > 1:
        flags.append("te:duplicate-chunked")
    # RFC says chunked MUST NOT be applied more than once; also unknown codings are suspicious
    canonical = ",".join(normalized)
    if canonical != "chunked":
        flags.append("te:not-canonical")
    return canonical, flags


def evaluate_profile(req: ParsedRequest, profile: Profile) -> ProfileResult:
    flags: list[str] = []
    # Line ending / obs-fold transport checks
    if req.line_endings.get("bare_lf", 0) > 0 and not profile.accept_bare_lf:
        return ProfileResult(
            profile=profile.name,
            decision=FramingDecision.REJECT,
            content_length=None,
            transfer_encoding=None,
            reason="bare LF line endings rejected by profile",
            flags=["transport:bare-lf"],
        )
    if any(h.obs_fold for h in req.headers) and not profile.accept_obs_fold:
        return ProfileResult(
            profile=profile.name,
            decision=FramingDecision.REJECT,
            content_length=None,
            transfer_encoding=None,
            reason="obs-fold header rejected by profile",
            flags=["header:obs-fold"],
        )

    # Header name sanity: space before colon
    for h in req.headers:
        if h.raw_name != h.raw_name.rstrip(" \t"):
            flags.append("header:space-before-colon")
            if profile.name == "rfc_strict":
                return ProfileResult(
                    profile=profile.name,
                    decision=FramingDecision.REJECT,
                    content_length=None,
                    transfer_encoding=None,
                    reason="whitespace between header name and colon",
                    flags=flags,
                )

    host_headers = req.headers_named("host")
    if profile.require_host and len(host_headers) == 0 and req.version.upper() == "HTTP/1.1":
        flags.append("host:missing")
        return ProfileResult(
            profile=profile.name,
            decision=FramingDecision.REJECT,
            content_length=None,
            transfer_encoding=None,
            reason="missing Host header (HTTP/1.1)",
            flags=flags,
        )
    if len(host_headers) > 1:
        flags.append("host:duplicate")

    cl_headers = req.headers_named("content-length")
    te_headers = req.headers_named("transfer-encoding")

    cl_value, cl_flags = _parse_content_length(cl_headers)
    te_value, te_flags = _parse_transfer_encoding(te_headers)
    flags.extend(cl_flags)
    flags.extend(te_flags)

    has_cl = len(cl_headers) > 0
    has_te = len(te_headers) > 0

    # Invalid CL
    if has_cl and cl_value is None:
        if "cl:conflicting:" in " ".join(cl_flags):
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                None,
                te_value,
                "conflicting Content-Length values",
                flags,
            )
        if "cl:multiple" in cl_flags and profile.reject_ambiguous_cl:
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                None,
                te_value,
                "multiple/ambiguous Content-Length headers",
                flags,
            )
        # invalid format
        if any(f.startswith("cl:invalid") or f == "cl:overflow" for f in cl_flags):
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                None,
                te_value,
                "invalid Content-Length value",
                flags,
            )

    # TE obfuscation / unknown
    if has_te:
        te_bad = any(
            f.startswith("te:unknown")
            or f in ("te:not-canonical", "te:not-final-chunked", "te:empty")
            for f in te_flags
        )
        if te_bad and profile.reject_te_obfuscation:
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                cl_value,
                te_value,
                "invalid/obfuscated Transfer-Encoding rejected by profile",
                flags,
            )
        # even lenient profiles that don't accept unknown TE must reject unknown codings
        if any(f.startswith("te:unknown") for f in te_flags) and not profile.accept_unknown_te:
            # te_priority with unknown is unsafe to interpret as chunked
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                cl_value,
                te_value,
                "unknown Transfer-Encoding coding",
                flags,
            )

    # Both present
    if has_cl and has_te:
        if profile.prefer_te:
            return ProfileResult(
                profile.name,
                FramingDecision.CHUNKED,
                cl_value,
                te_value,
                "both CL and TE present; profile prioritizes Transfer-Encoding",
                flags + ["conflict:cl+te", "resolution:te"],
            )
        if profile.prefer_cl:
            return ProfileResult(
                profile.name,
                FramingDecision.CONTENT_LENGTH,
                cl_value,
                te_value,
                "both CL and TE present; profile prioritizes Content-Length",
                flags + ["conflict:cl+te", "resolution:cl"],
            )
        # strict: reject
        return ProfileResult(
            profile.name,
            FramingDecision.REJECT,
            cl_value,
            te_value,
            "both Content-Length and Transfer-Encoding present (ambiguous)",
            flags + ["conflict:cl+te", "resolution:reject"],
        )

    # TE only
    if has_te:
        if te_value and te_value.endswith("chunked"):
            return ProfileResult(
                profile.name,
                FramingDecision.CHUNKED,
                None,
                te_value,
                "Transfer-Encoding chunked framing",
                flags,
            )
        return ProfileResult(
            profile.name,
            FramingDecision.REJECT,
            None,
            te_value,
            "Transfer-Encoding present but not ending with chunked",
            flags,
        )

    # CL only
    if has_cl:
        if cl_value is None:
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                None,
                None,
                "Content-Length present but invalid",
                flags,
            )
        # multiple CL headers but same value: strict rejects, lenient may accept
        if "cl:multiple" in cl_flags and profile.reject_ambiguous_cl:
            return ProfileResult(
                profile.name,
                FramingDecision.REJECT,
                cl_value,
                None,
                "multiple Content-Length headers",
                flags,
            )
        return ProfileResult(
            profile.name,
            FramingDecision.CONTENT_LENGTH,
            cl_value,
            None,
            "Content-Length framing",
            flags,
        )

    # No framing headers
    return ProfileResult(
        profile.name,
        FramingDecision.NONE,
        None,
        None,
        "no Content-Length or Transfer-Encoding; no body framing",
        flags,
    )


def evaluate_all(req: ParsedRequest, profile_names: list[str] | None = None) -> list[ProfileResult]:
    names = profile_names or list(PROFILES.keys())
    results: list[ProfileResult] = []
    for name in names:
        profile = PROFILES.get(name)
        if profile is None:
            results.append(
                ProfileResult(
                    profile=name,
                    decision=FramingDecision.REJECT,
                    content_length=None,
                    transfer_encoding=None,
                    reason=f"unknown profile: {name}",
                    flags=["profile:unknown"],
                )
            )
            continue
        results.append(evaluate_profile(req, profile))
    return results
