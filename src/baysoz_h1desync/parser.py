"""Raw HTTP/1.1 request parser with explicit normalization.

This parser is intentionally tolerant in reading but strict in reporting.
It preserves evidence (raw names/values, line endings, obs-fold) so the
rule engine can reason about ambiguity.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from .model import HeaderField, ParsedRequest


def _detect_line_endings(raw: bytes) -> dict[str, int]:
    crlf = raw.count(b"\r\n")
    # bare LF = LF not preceded by CR
    bare_lf = 0
    for i, b in enumerate(raw):
        if b == 0x0A and (i == 0 or raw[i - 1] != 0x0D):
            bare_lf += 1
    bare_cr = 0
    for i, b in enumerate(raw):
        if b == 0x0D and (i + 1 >= len(raw) or raw[i + 1] != 0x0A):
            bare_cr += 1
    return {"crlf": crlf, "bare_lf": bare_lf, "bare_cr": bare_cr}


def _normalize_to_lines(raw: bytes) -> tuple[list[str], dict[str, int]]:
    stats = _detect_line_endings(raw)
    # Normalize for parsing: CRLF -> LF, bare CR -> LF
    text = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").decode("latin-1")
    return text.split("\n"), stats


def parse_request(raw: bytes | str) -> ParsedRequest:
    """Parse a raw HTTP/1.x request.

    Accepts bytes or str. Parsing is evidence-preserving: errors are recorded
    rather than raised where possible.
    """
    if isinstance(raw, str):
        raw_bytes = raw.encode("latin-1", errors="strict")
    else:
        raw_bytes = raw
    lines, line_stats = _normalize_to_lines(raw_bytes)
    errors: list[str] = []
    if not lines or (len(lines) == 1 and lines[0] == ""):
        return ParsedRequest(
            raw=raw_bytes,
            normalized="",
            method="",
            target="",
            version="",
            parse_errors=["empty request"],
            line_endings=line_stats,
        )

    # Request line
    request_line = lines[0]
    parts = request_line.split(" ")
    if len(parts) == 3:
        method, target, version = parts
    elif len(parts) == 2:
        method, target = parts
        version = "HTTP/0.9"
        errors.append("missing HTTP version in request line")
    else:
        method = parts[0] if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        version = parts[2] if len(parts) > 2 else ""
        errors.append(f"malformed request line: {request_line!r}")

    headers: list[HeaderField] = []
    body_start = len(lines)
    # Find header/body separator (empty line)
    i = 1
    while i < len(lines):
        line = lines[i]
        if line == "":
            body_start = i + 1
            break
        # Obs-fold: continuation line starts with SP or HTAB
        if line.startswith((" ", "\t")):
            if headers:
                prev = headers[-1]
                # Preserve as obs-fold evidence but also attach to previous value
                folded = HeaderField(
                    name=prev.name,
                    value=(prev.value + " " + line.strip()).strip(),
                    raw_name=prev.raw_name,
                    raw_value=prev.raw_value + " " + line,
                    line_no=i + 1,
                    obs_fold=True,
                    bare_lf=False,
                )
                headers[-1] = folded
            else:
                errors.append(f"obs-fold at start of headers (line {i + 1})")
            i += 1
            continue
        if ":" not in line:
            errors.append(f"header line missing colon at line {i + 1}: {line!r}")
            i += 1
            continue
        raw_name, raw_value = line.split(":", 1)
        # Detect bare LF in original: we can only know from stats globally; mark per-line
        # by checking whether this region was CRLF in the original.
        # We'll mark bare_lf at header level using global stats as conservative indicator.
        name = raw_name.strip()
        value = raw_value.strip()
        bare_lf = line_stats["bare_lf"] > 0
        headers.append(
            HeaderField(
                name=name,
                value=value,
                raw_name=raw_name,
                raw_value=raw_value,
                line_no=i + 1,
                obs_fold=False,
                bare_lf=bare_lf,
            )
        )
        i += 1
    else:
        # no blank line found
        body_start = len(lines)

    body = "\n".join(lines[body_start:]) if body_start < len(lines) else ""
    # Trim a single trailing empty line introduced by final CRLF
    if body.endswith("\n"):
        # keep as-is; body may legitimately end with newline
        pass
    normalized = "\n".join(lines)
    return ParsedRequest(
        raw=raw_bytes,
        normalized=normalized,
        method=method,
        target=target,
        version=version,
        headers=headers,
        body=body,
        header_end_index=body_start,
        parse_errors=errors,
        line_endings=line_stats,
    )


def parse_request_file(path: str) -> ParsedRequest:
    """Read and parse a raw HTTP request from a file path."""
    with open(path, "rb") as f:
        data = f.read()
    req = parse_request(data)
    return req
