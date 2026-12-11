from __future__ import annotations

import os
from pathlib import Path

from .models import Finding
from .rules import scan_instructions, scan_json


JSON_NAMES = {".mcp.json", "mcp.json", "settings.json", "settings.local.json"}
INSTRUCTION_NAMES = {"agents.md", "claude.md", "copilot-instructions.md"}
CANDIDATE_NAMES = JSON_NAMES | INSTRUCTION_NAMES
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}
MAX_FILE_SIZE = 2 * 1024 * 1024


def _is_excluded(relative: str, exclude: tuple[str, ...]) -> bool:
    if not exclude:
        return False
    candidate = Path(relative)
    return any(candidate.match(pattern) or relative.startswith(pattern.rstrip("/") + "/") for pattern in exclude)


def _prunes_directory(relative: str, prefixes: tuple[str, ...]) -> bool:
    # A directory is skipped only when every file below it would be excluded
    # by the prefix rule, so pruning never changes which files are reported.
    return any(relative == prefix or relative.startswith(prefix + "/") for prefix in prefixes)


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Return candidate configuration files below ``root``.

    The walk prunes ignored and excluded directories before descending into
    them, and only stats entries whose file name is a candidate, so large
    dependency trees such as ``node_modules`` cost a single directory entry.
    Ignored names are matched against paths relative to ``root``, so a root
    that itself lives under e.g. ``build/`` is still scanned.
    """
    files: list[Path] = []
    root_str = os.fspath(root)
    prefixes = tuple(prefix for prefix in (pattern.rstrip("/") for pattern in exclude) if prefix)
    for current, dirnames, filenames in os.walk(root_str):
        relative_dir = os.path.relpath(current, root_str).replace(os.sep, "/")
        prefix = "" if relative_dir == "." else relative_dir + "/"
        kept = []
        for name in dirnames:
            if name in IGNORED_DIRS or _prunes_directory(prefix + name, prefixes):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            if name.lower() not in CANDIDATE_NAMES or _is_excluded(prefix + name, exclude):
                continue
            path = Path(current, name)
            if path.is_file():
                files.append(path)
    return sorted(files)


def scan(root: Path, exclude: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    for path in discover(root, exclude):
        if path.stat().st_size > MAX_FILE_SIZE:
            findings.append(Finding("CFG002", "medium", "Configuration file exceeds the 2 MiB scan limit.", path, 1, "Review unusually large agent configuration files manually."))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append(Finding("CFG003", "medium", "File is not valid UTF-8.", path, 1, "Use UTF-8 so hidden or ambiguous content can be reviewed consistently."))
            continue
        if path.name.lower().endswith(".json"):
            findings.extend(scan_json(path, text))
        else:
            findings.extend(scan_instructions(path, text))
    return sorted(findings, key=lambda item: (item.path.as_posix(), item.line, item.rule_id))
