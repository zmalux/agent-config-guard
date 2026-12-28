from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from .catalog import RULES
from .models import SEVERITY_ORDER, Finding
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
        "help": {"text": f"{rule.why} {rule.fix}" if rule else recommendation or title},
        "helpUri": f"{INFORMATION_URI}/blob/main/docs/RULES.md#{rule_id.lower()}",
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
                    "artifactLocation": {"uri": quote(str(item["path"]), errors="backslashreplace"), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": finding.line},
                }
            }],
            "partialFingerprints": {"agentConfigGuard/v1": finding.fingerprint(root)},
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


def printable(text: str) -> str:
    """Escape control and invisible characters.

    Names and paths come from the scanned files. Without this, one of them
    could move the terminal cursor, fake a line of the report or, in a CI log,
    issue a workflow command.
    """
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in text)


def _count_line(findings: list[Finding]) -> str:
    counts = ", ".join(f"{count} {severity}" for severity, count in summary(findings).items() if count)
    noun = "finding" if len(findings) == 1 else "findings"
    return f"{len(findings)} {noun}: {counts}" if findings else "no findings"


COLORS = {"critical": "\x1b[1;91m", "high": "\x1b[93m", "medium": "\x1b[96m", "low": "\x1b[2m", "info": "\x1b[2m"}
RESET, BOLD, DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"


def as_text(findings: list[Finding], root: Path, color: bool = False) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    if not findings:
        return "Agent Config Guard: no findings."
    lines: list[str] = []
    for finding in findings:
        location = printable(f"{finding.to_dict(root)['path']}:{finding.line}")
        severity = paint(COLORS[finding.severity], f"{finding.severity.upper():8}")
        lines.append(f"{severity} {finding.rule_id} {paint(BOLD, location)} {printable(finding.message)}")
        if finding.recommendation:
            lines.append(paint(DIM, f"         Fix: {finding.recommendation}"))
    example = findings[0].rule_id
    lines += ["", f"Agent Config Guard: {_count_line(findings)}", f"Run agent-config-guard --explain {example} to learn more about a rule."]
    return "\n".join(lines)


def _markdown_cell(text: str) -> str:
    escaped = printable(text)
    for char in "\\`*_[]<>|#@":
        escaped = escaped.replace(char, f"&#{ord(char)};")
    return escaped


def as_markdown(findings: list[Finding], root: Path) -> str:
    """Render a table for pull request comments and GitHub job summaries."""
    lines = ["### Agent Config Guard", "", f"{_count_line(findings).capitalize()}."]
    if findings:
        lines += ["", "| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
    for finding in findings:
        rule = f"[{finding.rule_id}]({INFORMATION_URI}/blob/main/docs/RULES.md#{finding.rule_id.lower()})"
        location = f"{_markdown_cell(str(finding.to_dict(root)['path']))}:{finding.line}"
        lines.append(f"| {finding.severity} | {rule} | {location} | {_markdown_cell(finding.message)} |")
    return "\n".join(lines)


def _command_escape(text: str, is_property: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if is_property else text


def as_github(findings: list[Finding], root: Path) -> str:
    """Render GitHub Actions annotations, shown next to the line in a pull request."""
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "info": "notice"}
    lines = []
    for finding in findings:
        path = _command_escape(str(finding.to_dict(root)["path"]), True)
        title = _command_escape(f"{finding.rule_id} ({finding.severity})", True)
        message = _command_escape(printable(f"{finding.message} {finding.recommendation}"))
        lines.append(f"::{levels[finding.severity]} file={path},line={finding.line},title={title}::{message}")
    lines.append(f"Agent Config Guard: {_count_line(findings)}")
    return "\n".join(lines)
