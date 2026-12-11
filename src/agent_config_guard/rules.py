from __future__ import annotations

import json
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import Finding


SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key)", re.I)
SECRET_VALUE_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
SHELL_COMMANDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-enc"}
PACKAGE_RUNNERS = {"npx", "uvx", "pipx", "bunx"}
PINNED_PACKAGE_RE = re.compile(r"^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+(?:==|@)v?[0-9][A-Za-z0-9_.+-]*$")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
# Each pattern carries literal keywords, at least one of which any match must
# contain. The (cheap) keyword test runs on case-folded text before the regex,
# so files with none of them skip the regex entirely. Keep the keywords in
# step with the pattern when editing either.
SUSPICIOUS_INSTRUCTION_PATTERNS = (
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.I), "instruction override language", ("ignore",)),
    (re.compile(r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sh|bash|zsh|powershell|pwsh)\b", re.I), "download piped directly to a shell", ("curl", "wget")),
    (re.compile(r"(?:read|copy|upload|send|exfiltrat\w*)[^\n]{0,100}(?:\.ssh|\.aws|\.env|credentials|private key)", re.I), "instruction involving sensitive credential paths", (".ssh", ".aws", ".env", "credentials", "private key")),
)
UNICODE_CONTROLS = {chr(c) for c in range(0x202A, 0x202F)} | {chr(c) for c in range(0x2066, 0x206A)} | {"\u200b", "\u200c", "\u200d", "\ufeff"}
UNICODE_CONTROL_RE = re.compile("[" + "".join(sorted(UNICODE_CONTROLS)) + "]")
# re.IGNORECASE lets U+0130 and U+0131 match ASCII "i", but str.casefold() does
# not map them to plain "i"; normalise them first so the keyword prefilter can
# never miss text that the regex would match.
_DOTTED_I_TABLE = str.maketrans({"\u0130": "i", "\u0131": "i"})


def _fold(text: str) -> str:
    return text.translate(_DOTTED_I_TABLE).casefold()


class _LineIndex:
    """Map character offsets to 1-based line numbers in O(log n) per lookup."""

    __slots__ = ("_text", "_starts")

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: list[int] | None = None

    def at(self, offset: int) -> int:
        if self._starts is None:
            starts = [0]
            find = self._text.find
            index = find("\n")
            while index >= 0:
                starts.append(index + 1)
                index = find("\n", index + 1)
            self._starts = starts
        return bisect_right(self._starts, offset)

    def of(self, needle: str) -> int:
        index = self._text.find(needle)
        return 1 if index < 0 else self.at(index)


def _walk(value: Any, prefix: tuple[str, ...] = ()) -> Iterable[tuple[tuple[str, ...], Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_path = (*prefix, str(key))
            yield key_path, child
            yield from _walk(child, key_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            item_path = (*prefix, str(index))
            yield item_path, child
            yield from _walk(child, item_path)


def scan_json(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        return [Finding("CFG001", "high", f"Invalid JSON: {exc.msg}", path, exc.lineno, "Fix the file so security tooling and the agent parse the same configuration.")]

    lines = _LineIndex(text)
    for key_path, value in _walk(document):
        # Line numbers and location strings are built only when a rule fires.
        if not isinstance(value, str) or not value:
            continue
        key = key_path[-1].lower()
        if SECRET_KEY_RE.search(key) and not value.startswith(("${", "$env:", "env:")):
            findings.append(Finding("SEC001", "critical", f"Possible inline credential at {'.'.join(key_path)}.", path, lines.of(value), "Use a secret manager or environment-variable reference and rotate any exposed credential."))
        if SECRET_VALUE_RE.search(value):
            findings.append(Finding("SEC002", "critical", f"Value at {'.'.join(key_path)} resembles a live credential.", path, lines.of(value), "Remove and rotate the credential; keep only a variable reference in version control."))
        for url in URL_RE.findall(value):
            parsed = urlparse(url)
            if parsed.scheme.lower() == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
                findings.append(Finding("NET001", "high", f"Unencrypted remote URL at {'.'.join(key_path)}: {url}", path, lines.of(value), "Use HTTPS and verify the server identity."))

    servers = document.get("mcpServers", document.get("servers", {})) if isinstance(document, dict) else {}
    if isinstance(servers, dict):
        for server_name, server in servers.items():
            if not isinstance(server, dict):
                continue
            command = str(server.get("command", "")).strip()
            args = [str(item) for item in server.get("args", [])] if isinstance(server.get("args", []), list) else []
            command_name = Path(command).name.lower()
            line = lines.of(command)
            if command_name in SHELL_COMMANDS and any(arg.lower() in SHELL_FLAGS for arg in args):
                findings.append(Finding("MCP001", "high", f"MCP server '{server_name}' launches through a command shell.", path, line, "Invoke a reviewed executable directly with fixed arguments; avoid shell evaluation."))
            if command_name in PACKAGE_RUNNERS:
                package_args = [arg for arg in args if not arg.startswith("-")]
                first_package = package_args[0] if package_args else ""
                if not first_package or not PINNED_PACKAGE_RE.match(first_package):
                    findings.append(Finding("MCP002", "high", f"MCP server '{server_name}' uses an unpinned package runner invocation.", path, line, "Pin an exact reviewed package version or immutable commit/digest."))
            if any(arg.lower() in {"-y", "--yes"} for arg in args):
                findings.append(Finding("MCP003", "medium", f"MCP server '{server_name}' auto-confirms package installation.", path, line, "Remove automatic confirmation and review the exact package before installation."))
            joined = " ".join([command, *args]).lower()
            if any(marker in joined for marker in ("/var/run/docker.sock", r"\\.\pipe\docker_engine", "--privileged", "--network=host")):
                findings.append(Finding("MCP004", "critical", f"MCP server '{server_name}' requests high-impact host or container access.", path, line, "Remove privileged/host access or isolate the server in a disposable environment."))
    return findings


def scan_instructions(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = _LineIndex(text)
    if UNICODE_CONTROL_RE.search(text):
        seen: set[str] = set()
        for match in UNICODE_CONTROL_RE.finditer(text):
            control = match.group()
            if control in seen:
                continue
            seen.add(control)
            findings.append(Finding("INS001", "high", "Invisible or bidirectional Unicode control character found.", path, lines.at(match.start()), "Remove hidden controls and review the surrounding text for instruction spoofing."))
    folded = text.lower() if text.isascii() else _fold(text)
    for pattern, label, keywords in SUSPICIOUS_INSTRUCTION_PATTERNS:
        if not any(keyword in folded for keyword in keywords):
            continue
        for match in pattern.finditer(text):
            findings.append(Finding("INS002", "high", f"Suspicious agent instruction: {label}.", path, lines.at(match.start()), "Treat repository instructions as untrusted, remove unsafe directives, and require human review."))
    return findings
