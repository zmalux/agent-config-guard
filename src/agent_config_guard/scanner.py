from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

from .models import Finding
from .rules import scan_instructions, scan_json


JSON_NAMES = {".mcp.json", "mcp.json", "settings.json", "settings.local.json", "claude_desktop_config.json", "mcp_config.json"}
INSTRUCTION_NAMES = {
    "agents.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    "skill.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
}
CANDIDATE_NAMES = JSON_NAMES | INSTRUCTION_NAMES
# Rule files kept in a directory, e.g. .cursor/rules/*.mdc or
# .github/instructions/*.instructions.md: (parent directory, file suffix).
RULE_DIRECTORIES = (
    (".cursor/rules", ".mdc"),
    (".github/instructions", ".instructions.md"),
    (".github/prompts", ".prompt.md"),
    (".windsurf/rules", ".md"),
    (".clinerules", ".md"),
)
# Editors whose configuration files are JSON with comments and trailing commas.
# Skills, subagents and slash commands: every Markdown file below these is
# loaded into the agent, at any depth.
INSTRUCTION_TREES = tuple(
    f"{agent}/{kind}"
    for agent in (".claude", ".agents", ".cursor", ".github", ".codex", ".gemini")
    for kind in ("skills", "agents", "commands", "rules", "prompts")
)
JSONC_PARENTS = {".vscode", ".zed"}
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}
MAX_FILE_SIZE = 2 * 1024 * 1024


def _normalise(pattern: str) -> str:
    return pattern.replace("\\", "/")


def _is_excluded(relative: str, exclude: tuple[str, ...]) -> bool:
    if not exclude:
        return False
    candidate = Path(relative)
    return any(candidate.match(pattern) or relative.startswith(pattern.rstrip("/") + "/") for pattern in exclude)


def _prunes_directory(relative: str, prefixes: tuple[str, ...]) -> bool:
    # A directory is skipped only when every file below it would be excluded
    # by the prefix rule, so pruning never changes which files are reported.
    return any(relative == prefix or relative.startswith(prefix + "/") for prefix in prefixes)


def _is_candidate(relative_dir: str, name: str) -> bool:
    lowered = name.lower()
    if lowered in CANDIDATE_NAMES:
        return True
    directory = relative_dir.lower()
    if lowered.endswith(".md") and any(f"/{tree}/" in f"/{directory}/" for tree in INSTRUCTION_TREES):
        return True
    return any(
        (directory == parent or directory.endswith("/" + parent)) and lowered.endswith(suffix)
        for parent, suffix in RULE_DIRECTORIES
    )


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Return candidate configuration files below ``root``.

    The walk prunes ignored and excluded directories before descending into
    them, and only stats entries whose file name is a candidate, so large
    dependency trees such as ``node_modules`` cost a single directory entry.
    Ignored names are matched against paths relative to ``root``, so a root
    that itself lives under e.g. ``build/`` is still scanned.
    """
    exclude = tuple(_normalise(pattern) for pattern in exclude)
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
            if not _is_candidate(prefix.rstrip("/"), name) or _is_excluded(prefix + name, exclude):
                continue
            path = Path(current, name)
            if path.is_file() or path.is_symlink():
                files.append(path)
    return sorted(files)


def _outside_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return True
    return False


def scan_file(path: Path, root: Path, user_scope: bool = False) -> list[Finding]:
    # People often link their own dotfiles from elsewhere, so links are only
    # suspicious inside a repository.
    if not user_scope and path.is_symlink() and _outside_root(path, root):
        return [Finding("CFG005", "medium", "Configuration symlink points outside the scanned directory; it was not read.", path, 1, "Keep agent configuration inside the repository so it can be reviewed, or remove the link.")]
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return [Finding("CFG002", "medium", "Configuration file exceeds the 2 MiB scan limit.", path, 1, "Review unusually large agent configuration files manually.")]
        # "utf-8-sig" drops the byte order mark that Windows editors add.
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        return [Finding("CFG003", "medium", "File is not valid UTF-8.", path, 1, "Use UTF-8 so hidden or ambiguous content can be reviewed consistently.")]
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        return [Finding("CFG004", "medium", f"Configuration file could not be read: {reason}.", path, 1, "Make the file readable to the scanner or review it manually.")]
    if path.name.lower().endswith(".json"):
        return scan_json(path, text, jsonc=user_scope or path.parent.name.lower() in JSONC_PARENTS, user_scope=user_scope)
    return scan_instructions(path, text)


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda item: (item.path.as_posix(), item.line, item.rule_id))


def scan(root: Path, exclude: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    for path in discover(root, exclude):
        findings.extend(scan_file(path, root))
    return _sorted(findings)


def user_files(home: Path, environ: Mapping[str, str]) -> list[Path]:
    """Return the agent configuration that exists in a person's own profile."""
    app_data = [home / "Library" / "Application Support", Path(environ.get("XDG_CONFIG_HOME") or home / ".config")]
    if environ.get("APPDATA"):
        app_data.append(Path(environ["APPDATA"]))
    candidates = [
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
        home / ".claude" / "CLAUDE.md",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        home / ".gemini" / "GEMINI.md",
        home / ".codex" / "AGENTS.md",
    ]
    for folder in app_data:
        candidates.append(folder / "Claude" / "claude_desktop_config.json")
        candidates.append(folder / "zed" / "settings.json")
        for editor in ("Code", "Code - Insiders"):
            candidates.append(folder / editor / "User" / "mcp.json")
            candidates.append(folder / editor / "User" / "settings.json")
    files = [path for path in candidates if path.is_file()]
    for kind in ("skills", "agents", "commands"):
        files.extend(path for path in (home / ".claude" / kind).rglob("*.md") if path.is_file())
    return sorted(set(files))


def scan_user(home: Path, environ: Mapping[str, str]) -> tuple[list[Finding], int]:
    """Scan the person's own profile; also return how many files were read."""
    files = user_files(home, environ)
    findings: list[Finding] = []
    for path in files:
        findings.extend(scan_file(path, home, user_scope=True))
    return _sorted(findings), len(files)
