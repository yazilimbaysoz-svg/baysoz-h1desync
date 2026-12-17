"""SARIF 2.1.0 output for baysoz-h1desync.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .model import ScanReport
from .rules import RULES


def to_sarif(reports: list[ScanReport]) -> dict[str, Any]:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for report in reports:
        for finding in report.findings:
            rule = RULES.get(finding.rule_id)
            if finding.rule_id not in rules_seen:
                rules_seen[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": (rule.description if rule else finding.title)},
                    "help": {
                        "text": (rule.remediation if rule else finding.remediation),
                        "markdown": (rule.remediation if rule else finding.remediation),
                    },
                    "defaultConfiguration": {"level": finding.severity.sarif_level},
                    "properties": {
                        "security-severity": _security_severity(finding.severity.value),
                        "tags": ["security", "http", "desync", "request-smuggling"],
                    },
                }
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": finding.severity.sarif_level,
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.source},
                            }
                        }
                    ],
                    "properties": {
                        "severity": finding.severity.value,
                        "evidence": finding.evidence,
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-h1desync",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-h1desync",
                        "organization": "Baysöz Labs",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "producer": "Baysöz Labs <baysozlabs@proton.me>",
                        },
                    }
                ],
            }
        ],
    }


def _security_severity(severity: str) -> str:
    return {
        "critical": "9.8",
        "high": "8.1",
        "medium": "5.6",
        "low": "3.1",
        "info": "0.0",
    }.get(severity, "0.0")
