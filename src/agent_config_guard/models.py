from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class Rule:
    """Static description of a rule, used by ``--list-rules`` and SARIF output."""

    rule_id: str
    severity: str
    title: str


RULES: dict[str, Rule] = {
    rule.rule_id: rule
    for rule in (
        Rule("CFG001", "high", "Invalid JSON that tools may interpret inconsistently"),
        Rule("CFG002", "medium", "Configuration larger than the scan limit"),
        Rule("CFG003", "medium", "Non-UTF-8 configuration"),
        Rule("CFG004", "medium", "Configuration file could not be read"),
        Rule("CFG005", "medium", "Configuration symlink resolves outside the scan root"),
        Rule("SEC001", "critical", "Credential-like field containing an inline value"),
        Rule("SEC002", "critical", "Value matching a high-confidence credential pattern"),
        Rule("NET001", "high", "Non-local remote URL using HTTP"),
        Rule("MCP001", "high", "MCP process launched through a command shell"),
        Rule("MCP002", "high", "Package-runner invocation without an exact version"),
        Rule("MCP003", "medium", "Automatic package-install confirmation"),
        Rule("MCP004", "critical", "Privileged container or host control access"),
        Rule("PRM001", "critical", "Agent permission prompts disabled for the project"),
        Rule("PRM002", "high", "Unrestricted shell or tool permission pre-approved"),
        Rule("PRM003", "medium", "All project MCP servers enabled without review"),
        Rule("HOK001", "high", "Agent hook downloads code and runs it in a shell"),
        Rule("INS001", "high", "Invisible or bidirectional Unicode control characters"),
        Rule("INS002", "high", "Suspicious overrides, shell downloads, or credential instructions"),
        Rule("INS003", "medium", "Instruction asking the agent to hide actions from the user"),
    )
}


@lru_cache(maxsize=4096)
def _report_path(path: Path, root: Path) -> str:
    # Reports usually hold many findings per file: resolve each (path, root)
    # pair once instead of hitting the filesystem for every finding.
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        try:
            # A symlink that resolves outside the root is still reported by
            # its location inside the root.
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.as_posix()


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: Path
    line: int = 1
    recommendation: str = ""

    def to_dict(self, root: Path) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": _report_path(self.path, root),
            "line": self.line,
            "recommendation": self.recommendation,
        }
