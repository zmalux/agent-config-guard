from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@lru_cache(maxsize=4096)
def _report_path(path: Path, root: Path) -> str:
    # Reports usually hold many findings per file: resolve each (path, root)
    # pair once instead of hitting the filesystem for every finding.
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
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

