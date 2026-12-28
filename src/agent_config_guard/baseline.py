"""Accept the findings a project already has and report only new ones."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import Finding


VERSION = 1


class BaselineError(Exception):
    """The baseline file is missing or is not a baseline."""


def render(findings: list[Finding], root: Path) -> str:
    entries: dict[str, dict[str, object]] = {}
    for finding in findings:
        entry = entries.setdefault(
            finding.fingerprint(root),
            {"rule_id": finding.rule_id, "path": finding.to_dict(root)["path"], "count": 0},
        )
        entry["count"] = int(str(entry["count"])) + 1
    return json.dumps({"version": VERSION, "accepted": entries}, indent=2, sort_keys=True) + "\n"


def load(path: Path) -> Counter[str]:
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        if document["version"] != VERSION:
            raise BaselineError(f"unsupported baseline version in {path}")
        return Counter({fingerprint: int(entry["count"]) for fingerprint, entry in document["accepted"].items()})
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise BaselineError(f"{path} is not a baseline file; create one with --write-baseline") from exc


def apply(findings: list[Finding], accepted: Counter[str], root: Path) -> list[Finding]:
    """Drop accepted findings. A second copy of an accepted one is new."""
    remaining = Counter(accepted)
    new: list[Finding] = []
    for finding in findings:
        fingerprint = finding.fingerprint(root)
        if remaining[fingerprint] > 0:
            remaining[fingerprint] -= 1
        else:
            new.append(finding)
    return new
