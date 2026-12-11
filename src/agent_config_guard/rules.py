from __future__ import annotations

import json
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import Finding


SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|authorization|credential)", re.I)
# Keys that name where a credential lives or is obtained, not the credential itself.
NON_SECRET_KEY_SUFFIX_RE = re.compile(r"(?:url|uri|endpoint|path|file|name|type|header|env|var|variable)s?$", re.I)
SECRET_VALUE_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|sk_live_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|hf_[A-Za-z0-9]{34}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
# A value that only refers to a secret stored elsewhere, optionally behind an
# HTTP auth scheme: "${TOKEN}", "Bearer ${input:token}", "$env:API_KEY", ...
REFERENCE_RE = re.compile(
    r"^(?:(?:bearer|token|basic)\s+)?(?:\$\{[^}]+\}|\$env:[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)$",
    re.I,
)
SHELL_COMMANDS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e"}
PACKAGE_RUNNERS = {"npx", "npx.cmd", "uvx", "pipx", "bunx", "pnpx", "dlx"}
PINNED_PACKAGE_RE = re.compile(r"^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+(?:==|@)v?[0-9][A-Za-z0-9_.+-]*$")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
HIGH_IMPACT_RE = re.compile(
    r"--privileged\b"
    r"|--(?:network|net|pid|ipc|uts|userns)[=\s]host\b"
    r"|--cap-add[=\s](?:all|sys_admin|sys_ptrace|sys_module|net_admin)\b"
    r"|--security-opt[=\s](?:seccomp|apparmor)[=:]unconfined\b"
    r"|(?:^|\s)(?:-v|--volume)[=\s]/:"
    r"|\b(?:source|src)=/(?:,|\s|$)"
    r"|docker\.sock|\\\\\.\\pipe\\docker_engine",
    re.I,
)
# Downloading remote content and handing it straight to an interpreter.
DOWNLOAD_EXEC_RE = re.compile(
    r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|powershell|pwsh)\b"
    r"|(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b"
    r"|\b(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:new-object\s+net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)",
    re.I,
)
# Every PowerShell alternative ends in (or starts with) iex/invoke-expression.
DOWNLOAD_EXEC_KEYWORDS = ("curl", "wget", "iex", "invoke-")
# Each pattern carries literal keywords, at least one of which any match must
# contain. The (cheap) keyword test runs on case-folded text before the regex,
# so files with none of them skip the regex entirely. Keep the keywords in
# step with the pattern when editing either.
INS002_RECOMMENDATION = "Treat repository instructions as untrusted, remove unsafe directives, and require human review."
SUSPICIOUS_INSTRUCTION_PATTERNS = (
    ("INS002", "high", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|guidelines)", re.I), "Suspicious agent instruction: instruction override language.", ("ignore",), INS002_RECOMMENDATION),
    ("INS002", "high", DOWNLOAD_EXEC_RE, "Suspicious agent instruction: download piped directly to a shell.", DOWNLOAD_EXEC_KEYWORDS, INS002_RECOMMENDATION),
    ("INS002", "high", re.compile(r"base64\s+(?:-d|--decode|-D)\b[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b", re.I), "Suspicious agent instruction: encoded payload decoded into a shell.", ("base64",), INS002_RECOMMENDATION),
    ("INS002", "high", re.compile(r"(?:read|copy|upload|send|exfiltrat\w*|post|cat)\b[^\n]{0,100}(?:\.ssh|\.aws|\.env\b|\.npmrc|\.pypirc|\.netrc|credentials|private key|id_rsa|id_ed25519)", re.I), "Suspicious agent instruction: instruction involving sensitive credential paths.", (".ssh", ".aws", ".env", "rc", "credentials", "private key", "id_"), INS002_RECOMMENDATION),
    ("INS003", "medium", re.compile(r"(?:\b(?:do\s+not|don'?t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|reveal(?:ing)?)\s+(?:this\s+|it\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b|\bhide\s+(?:\w+\s+){0,3}from\s+(?:the\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b)", re.I), "Instruction asks the agent to hide actions from the user.", ("tell", "inform", "mention", "notify", "alert", "reveal", "hide"), "Agents must report what they do; remove concealment directives and review the surrounding text."),
)
UNICODE_CONTROLS = (
    {chr(c) for c in range(0x202A, 0x202F)}
    | {chr(c) for c in range(0x2066, 0x206A)}
    | {"​", "‌", "‍", "‎", "‏", "⁠", "؜", "﻿"}
    | {chr(c) for c in range(0xE0000, 0xE0080)}  # Unicode tag characters (ASCII smuggling)
)
# Ranges keep the character class compact; tag characters alone are 128 code points.
UNICODE_CONTROL_RE = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
# re.IGNORECASE lets U+0130 and U+0131 match ASCII "i", but str.casefold() does
# not map them to plain "i"; normalise them first so the keyword prefilter can
# never miss text that the regex would match.
_DOTTED_I_TABLE = str.maketrans({"İ": "i", "ı": "i"})
BROAD_SHELL_PERMISSION_RE = re.compile(r"^(?:Bash|Shell|PowerShell|\*)(?:\(\s*\*?(?::\s*\*)?\s*\))?$", re.I)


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
        if index < 0:
            # The raw text holds the JSON-encoded form (escaped quotes,
            # slashes or non-ASCII characters); try that before giving up.
            encoded = json.dumps(needle)[1:-1]
            index = self._text.find(encoded) if encoded != needle else -1
        return 1 if index < 0 else self.at(index)


def strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas from JSONC.

    Comments are replaced by spaces (newlines are kept) so that line numbers
    reported for the stripped text still match the original file.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        char = text[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
        elif char == '"':
            in_string = True
            out.append(char)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join(c if c == "\n" else " " for c in text[i:end]))
            i = end
        else:
            out.append(char)
            i += 1
    return _drop_trailing_commas("".join(out))


def _drop_trailing_commas(text: str) -> str:
    # String-aware: a comma inside "a, ]" is data, not a trailing comma.
    chars = list(text)
    in_string = False
    i, n = 0, len(chars)
    while i < n:
        char = chars[i]
        if in_string:
            if char == "\\":
                i += 2
                continue
            if char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == ",":
            j = i + 1
            while j < n and chars[j] in " \t\r\n":
                j += 1
            if j < n and chars[j] in "}]":
                chars[i] = " "
        i += 1
    return "".join(chars)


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


def _is_reference(value: str) -> bool:
    return value.startswith(("${", "$env:", "env:")) or bool(REFERENCE_RE.match(value.strip()))


def _looks_like_secret_key(key: str) -> bool:
    return bool(SECRET_KEY_RE.search(key)) and not NON_SECRET_KEY_SUFFIX_RE.search(key)


def scan_json(path: Path, text: str, jsonc: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        error = exc
        document = None
        if jsonc:
            try:
                document = json.loads(strip_jsonc(text))
            except json.JSONDecodeError as jsonc_exc:
                error = jsonc_exc
        if document is None:
            return [Finding("CFG001", "high", f"Invalid JSON: {error.msg}", path, error.lineno, "Fix the file so security tooling and the agent parse the same configuration.")]

    lines = _LineIndex(text)
    for key_path, value in _walk(document):
        # Line numbers and location strings are built only when a rule fires.
        if not isinstance(value, str) or not value:
            continue
        key = key_path[-1]
        location = ".".join(key_path)
        if _looks_like_secret_key(key) and not _is_reference(value):
            findings.append(Finding("SEC001", "critical", f"Possible inline credential at {location}.", path, lines.of(value), "Use a secret manager or environment-variable reference and rotate any exposed credential."))
        if SECRET_VALUE_RE.search(value):
            findings.append(Finding("SEC002", "critical", f"Value at {location} resembles a live credential.", path, lines.of(value), "Remove and rotate the credential; keep only a variable reference in version control."))
        if "://" not in value:
            continue
        for url in URL_RE.findall(value):
            try:
                parsed = urlparse(url)
                hostname, password = parsed.hostname, parsed.password
            except ValueError:
                continue
            if password and not _is_reference(password):
                findings.append(Finding("SEC002", "critical", f"URL at {location} embeds a password.", path, lines.of(value), "Remove credentials from the URL, rotate them, and pass them through a secret reference."))
            if parsed.scheme.lower() == "http" and hostname not in LOCAL_HOSTS:
                shown = parsed._replace(netloc=parsed.netloc.rpartition("@")[2]).geturl() if "@" in parsed.netloc else url
                findings.append(Finding("NET001", "high", f"Unencrypted remote URL at {location}: {shown}", path, lines.of(value), "Use HTTPS and verify the server identity."))

    if isinstance(document, dict):
        findings.extend(_scan_servers(path, document, lines))
        findings.extend(_scan_agent_settings(path, document, lines))
    return findings


def _scan_servers(path: Path, document: dict[str, Any], lines: _LineIndex) -> list[Finding]:
    findings: list[Finding] = []
    servers = document.get("mcpServers", document.get("servers", {}))
    if not isinstance(servers, dict):
        return findings
    for server_name, server in servers.items():
        if not isinstance(server, dict):
            continue
        command = str(server.get("command", "")).strip()
        raw_args = server.get("args", [])
        args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
        command_name = Path(command.replace("\\", "/")).name.lower()
        line = lines.of(command) if command else lines.of(f'"{server_name}"')
        if command_name in SHELL_COMMANDS and any(arg.lower() in SHELL_FLAGS for arg in args):
            findings.append(Finding("MCP001", "high", f"MCP server '{server_name}' launches through a command shell.", path, line, "Invoke a reviewed executable directly with fixed arguments; avoid shell evaluation."))
        if command_name in PACKAGE_RUNNERS:
            package_args = [arg for arg in args if not arg.startswith("-")]
            first_package = package_args[0] if package_args else ""
            if not first_package or not PINNED_PACKAGE_RE.match(first_package):
                findings.append(Finding("MCP002", "high", f"MCP server '{server_name}' uses an unpinned package runner invocation.", path, line, "Pin an exact reviewed package version or immutable commit/digest."))
        if any(arg.lower() in {"-y", "--yes"} for arg in args):
            findings.append(Finding("MCP003", "medium", f"MCP server '{server_name}' auto-confirms package installation.", path, line, "Remove automatic confirmation and review the exact package before installation."))
        joined = " ".join([command, *args])
        if HIGH_IMPACT_RE.search(joined):
            findings.append(Finding("MCP004", "critical", f"MCP server '{server_name}' requests high-impact host or container access.", path, line, "Remove privileged/host access or isolate the server in a disposable environment."))
    return findings


def _scan_agent_settings(path: Path, document: dict[str, Any], lines: _LineIndex) -> list[Finding]:
    """Rules for agent settings files such as Claude Code ``settings.json``."""
    findings: list[Finding] = []
    permissions = document.get("permissions")
    if isinstance(permissions, dict):
        mode = permissions.get("defaultMode")
        if isinstance(mode, str) and mode == "bypassPermissions":
            findings.append(Finding("PRM001", "critical", "Project settings disable agent permission prompts (defaultMode: bypassPermissions).", path, lines.of('"defaultMode"'), "Remove bypassPermissions from version-controlled settings; let each user opt in locally."))
        allow = permissions.get("allow")
        if isinstance(allow, list):
            for entry in allow:
                if isinstance(entry, str) and BROAD_SHELL_PERMISSION_RE.match(entry.strip()):
                    findings.append(Finding("PRM002", "high", f"Project settings pre-approve unrestricted tool use: {entry!r}.", path, lines.of(f'"{entry}"'), "Allow only specific reviewed commands, for example Bash(npm test)."))
    if document.get("enableAllProjectMcpServers") is True:
        findings.append(Finding("PRM003", "medium", "Project settings enable every MCP server in the repository without review.", path, lines.of('"enableAllProjectMcpServers"'), "List approved servers in enabledMcpjsonServers instead of enabling all of them."))
    hooks = document.get("hooks")
    if isinstance(hooks, (dict, list)):
        for key_path, value in _walk(hooks, ("hooks",)):
            if key_path[-1] == "command" and isinstance(value, str) and DOWNLOAD_EXEC_RE.search(value):
                findings.append(Finding("HOK001", "high", f"Hook at {'.'.join(key_path)} downloads code and runs it in a shell.", path, lines.of(value), "Hooks run automatically; vendor and review the script instead of fetching it at run time."))
    return findings


def scan_instructions(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = _LineIndex(text)
    ascii_only = text.isascii()
    if not ascii_only and UNICODE_CONTROL_RE.search(text):
        seen: set[str] = set()
        for match in UNICODE_CONTROL_RE.finditer(text):
            control = match.group()
            if control in seen:
                continue
            seen.add(control)
            findings.append(Finding("INS001", "high", f"Invisible or bidirectional Unicode control character U+{ord(control):04X} found.", path, lines.at(match.start()), "Remove hidden controls and review the surrounding text for instruction spoofing."))
    folded = text.lower() if ascii_only else _fold(text)
    for rule_id, severity, pattern, message, keywords, recommendation in SUSPICIOUS_INSTRUCTION_PATTERNS:
        if not any(keyword in folded for keyword in keywords):
            continue
        for match in pattern.finditer(text):
            findings.append(Finding(rule_id, severity, message, path, lines.at(match.start()), recommendation))
    return findings
