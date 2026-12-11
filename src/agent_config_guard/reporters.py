from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import RULES, SEVERITY_ORDER, Finding
from . import __version__


INFORMATION_URI = "https://github.com/zmalux/agent-config-guard"
SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning ranks alerts by this CVSS-like score.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {severity: counts.get(severity, 0) for severity in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)}


def as_json(findings: list[Finding], root: Path) -> str:
    payload = {
        "version": __version__,
        "summary": summary(findings),
        "findings": [finding.to_dict(root) for finding in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _sarif_rule(rule_id: str, severity: str, fallback_title: str, recommendation: str) -> dict[str, object]:
    rule = RULES.get(rule_id)
    title = rule.title if rule else fallback_title
    default_severity = rule.severity if rule else severity
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": title},
        "help": {"text": recommendation or title},
        "helpUri": f"{INFORMATION_URI}#what-it-detects",
        "defaultConfiguration": {"level": SARIF_LEVELS[default_severity]},
        "properties": {"tags": ["security"], "security-severity": SECURITY_SEVERITY[default_severity]},
    }


def as_sarif(findings: list[Finding], root: Path) -> str:
    rule_index: dict[str, int] = {}
    rules: list[dict[str, object]] = []
    results: list[dict[str, object]] = []
    for finding in findings:
        if finding.rule_id not in rule_index:
            rule_index[finding.rule_id] = len(rules)
            rules.append(_sarif_rule(finding.rule_id, finding.severity, finding.message, finding.recommendation))
        item = finding.to_dict(root)
        results.append({
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index[finding.rule_id],
            "level": SARIF_LEVELS[finding.severity],
            "message": {"text": finding.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["path"], "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": finding.line},
                }
            }],
            "properties": {"severity": finding.severity},
        })
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Agent Config Guard", "version": __version__, "semanticVersion": __version__, "informationUri": INFORMATION_URI, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def as_text(findings: list[Finding], root: Path) -> str:
    if not findings:
        return "Agent Config Guard: no findings."
    counts = ", ".join(f"{count} {severity}" for severity, count in summary(findings).items() if count)
    lines = [f"Agent Config Guard: {len(findings)} finding(s) ({counts})"]
    for finding in findings:
        item = finding.to_dict(root)
        lines.append(f"{finding.severity.upper():8} {finding.rule_id} {item['path']}:{finding.line} {finding.message}")
        if finding.recommendation:
            lines.append(f"         Fix: {finding.recommendation}")
    return "\n".join(lines)


def rules_table() -> str:
    width = max(len(rule.severity) for rule in RULES.values())
    return "\n".join(f"{rule.rule_id}  {rule.severity:<{width}}  {rule.title}" for rule in RULES.values())
