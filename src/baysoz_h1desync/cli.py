"""CLI for baysoz-h1desync.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __author__, __email__, __version__
from .engine import analyze_request, scan_path
from .model import ScanReport
from .profiles import PROFILES
from .rules import all_rules
from .sarif import to_sarif

BANNER = f"baysoz-h1desync {__version__} — by {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-h1desync",
        description=(
            "Offline HTTP/1.1 request-framing differential and desync oracle. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=(
            f"Examples:\n"
            "  baysoz-h1desync scan request.http\n"
            "  baysoz-h1desync scan corpus/ --format json\n"
            "  baysoz-h1desync diff a.http b.http\n"
            "  baysoz-h1desync witness request.http\n"
            "  baysoz-h1desync rules\n\n"
            f"Built by {__author__} <{__email__}> — https://github.com/yazilimbaysoz-svg/baysoz-h1desync"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a raw HTTP request file or directory for desync risks")
    scan.add_argument("path", help="Path to .http/.req/.txt/.raw file or directory")
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    scan.add_argument("--output", "-o", help="Write output to file instead of stdout")
    scan.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        choices=sorted(PROFILES.keys()),
        help="Parser profile to evaluate (repeatable). Default: all profiles.",
    )
    scan.add_argument(
        "--fail-on",
        choices=["any", "high", "critical", "never"],
        default="high",
        help="Exit non-zero threshold (default: high)",
    )

    diff = sub.add_parser("diff", help="Compare framing decisions for two request files")
    diff.add_argument("left", help="Left request file")
    diff.add_argument("right", help="Right request file")
    diff.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format (default: text)"
    )
    diff.add_argument("--output", "-o", help="Write output to file")

    witness = sub.add_parser(
        "witness", help="Emit normalized request and per-profile framing witness"
    )
    witness.add_argument("path", help="Path to request file")
    witness.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format (default: text)"
    )
    witness.add_argument("--output", "-o", help="Write output to file")

    rules = sub.add_parser("rules", help="List detection rules")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    rules.add_argument("--output", "-o", help="Write output to file")

    return p


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _severity_counts(reports: list[ScanReport]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in reports:
        for f in r.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


def _should_fail(reports: list[ScanReport], fail_on: str) -> bool:
    counts = _severity_counts(reports)
    if fail_on == "never":
        return False
    if fail_on == "any":
        return sum(counts.values()) > 0
    if fail_on == "critical":
        return counts["critical"] > 0
    # high (default): fail on high or critical
    return (counts["critical"] + counts["high"]) > 0


def _render_text_report(report: ScanReport) -> str:
    lines: list[str] = []
    status = "PASS" if report.ok else "FAIL"
    lines.append(f"[{status}] {report.source}")
    req = report.request
    lines.append(
        f"  request: {req.get('method','?')} {req.get('target','?')} {req.get('version','?')}"
    )
    lines.append(
        f"  findings: {report.stats['finding_count']} "
        f"(critical={report.stats['critical']} high={report.stats['high']} "
        f"medium={report.stats['medium']} low={report.stats['low']})"
    )
    lines.append("  profiles:")
    for p in report.profiles:
        lines.append(f"    - {p.profile}: {p.decision.value} ({p.reason})")
    for f in report.findings:
        lines.append(f"  [{f.severity.value.upper()}] {f.rule_id} {f.title}")
        lines.append(f"    {f.message}")
        if f.evidence:
            ev = json.dumps(f.evidence, ensure_ascii=False, sort_keys=True)
            lines.append(f"    evidence: {ev}")
        lines.append(f"    fix: {f.remediation}")
    return "\n".join(lines)


def _cmd_scan(args: argparse.Namespace) -> int:
    reports = scan_path(args.path, profile_names=args.profiles)
    if not reports:
        _emit(f"No .http/.req/.txt/.raw request files found under: {args.path}", args.output)
        return 1

    if args.format == "json":
        payload: dict[str, Any] = {
            "tool": "baysoz-h1desync",
            "version": __version__,
            "producer": f"{__author__} <{__email__}>",
            "reports": [r.to_dict() for r in reports],
            "summary": _severity_counts(reports),
        }
        _emit(json.dumps(payload, indent=2, ensure_ascii=False), args.output)
    elif args.format == "sarif":
        _emit(json.dumps(to_sarif(reports), indent=2, ensure_ascii=False), args.output)
    else:
        chunks = [BANNER, ""]
        for r in reports:
            chunks.append(_render_text_report(r))
            chunks.append("")
        counts = _severity_counts(reports)
        chunks.append(
            "summary: "
            + " ".join(f"{k}={v}" for k, v in counts.items())
            + f" files={len(reports)}"
        )
        _emit("\n".join(chunks), args.output)

    return 2 if _should_fail(reports, args.fail_on) else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    left_data = Path(args.left).read_bytes()
    right_data = Path(args.right).read_bytes()
    left = analyze_request(left_data, source=args.left)
    right = analyze_request(right_data, source=args.right)

    def _profile_map(r: ScanReport) -> dict[str, str]:
        return {p.profile: p.decision.value for p in r.profiles}

    lmap = _profile_map(left)
    rmap = _profile_map(right)
    keys = sorted(set(lmap) | set(rmap))
    deltas = []
    for k in keys:
        lv = lmap.get(k)
        rv = rmap.get(k)
        if lv != rv:
            deltas.append({"profile": k, "left": lv, "right": rv})

    payload = {
        "tool": "baysoz-h1desync",
        "version": __version__,
        "left": {"source": left.source, "profiles": lmap, "ok": left.ok},
        "right": {"source": right.source, "profiles": rmap, "ok": right.ok},
        "deltas": deltas,
        "identical_framing": len(deltas) == 0,
    }

    if args.format == "json":
        _emit(json.dumps(payload, indent=2, ensure_ascii=False), args.output)
    else:
        lines = [BANNER, f"diff: {args.left} <-> {args.right}"]
        for k in keys:
            marker = "!=" if lmap.get(k) != rmap.get(k) else "=="
            lines.append(f"  {k}: {lmap.get(k)} {marker} {rmap.get(k)}")
        lines.append(f"identical_framing: {len(deltas) == 0}")
        lines.append(f"deltas: {len(deltas)}")
        _emit("\n".join(lines), args.output)
    return 0 if len(deltas) == 0 else 2


def _cmd_witness(args: argparse.Namespace) -> int:
    data = Path(args.path).read_bytes()
    report = analyze_request(data, source=args.path)
    witness = {
        "tool": "baysoz-h1desync",
        "version": __version__,
        "source": args.path,
        "request": report.request,
        "profiles": [p.to_dict() for p in report.profiles],
        "finding_ids": [f.rule_id for f in report.findings],
        "ok": report.ok,
    }
    if args.format == "json":
        _emit(json.dumps(witness, indent=2, ensure_ascii=False), args.output)
    else:
        lines = [BANNER, f"witness: {args.path}"]
        lines.append(
            "request: "
            f"{report.request.get('method')} {report.request.get('target')} "
            f"{report.request.get('version')}"
        )
        lines.append("profiles:")
        for p in report.profiles:
            lines.append(f"  - {p.profile}: {p.decision.value} ({p.reason})")
        lines.append("findings: " + (", ".join(witness["finding_ids"]) or "none"))
        _emit("\n".join(lines), args.output)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = [
        {
            "id": r.rule_id,
            "severity": r.severity.value,
            "title": r.title,
            "description": r.description,
            "remediation": r.remediation,
        }
        for r in all_rules()
    ]
    if args.format == "json":
        _emit(
            json.dumps(
                {
                    "tool": "baysoz-h1desync",
                    "version": __version__,
                    "producer": f"{__author__} <{__email__}>",
                    "rules": rules,
                },
                indent=2,
                ensure_ascii=False,
            ),
            args.output,
        )
    else:
        lines = [BANNER, f"rules: {len(rules)}"]
        for r in rules:
            lines.append(f"- {r['id']} [{r['severity']}] {r['title']}")
        _emit("\n".join(lines), args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "witness":
        return _cmd_witness(args)
    if args.command == "rules":
        return _cmd_rules(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
