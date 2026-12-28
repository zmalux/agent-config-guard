from __future__ import annotations

import json
import re
import unicodedata
from bisect import bisect_right
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import Finding


SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|authorization|credential)", re.I)
# Keys that name where a credential lives or is obtained, not the credential itself.
NON_SECRET_KEY_SUFFIX_RE = re.compile(r"(?:url|uri|endpoint|path|file|name|type|header|env|var|variable|helper)s?$", re.I)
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
# Template text that nobody would mistake for a live value.
PLACEHOLDER_RE = re.compile(r"^(?:(?:bearer|token|basic)\s+)?(?:<[^<>]+>|\[[^\[\]]+\]|x{3,}|\*{3,}|\.{3,}|(?:your|insert|replace|enter)[ _-][\w -]*)$", re.I)
POSIX_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh"}
POWERSHELLS = {"powershell", "pwsh"}
# "-c", also combined with other short flags as in "bash -lc".
POSIX_SHELL_FLAG_RE = re.compile(r"^-[a-z]*c$")
POWERSHELL_FLAG_RE = re.compile(r"^[-/](?:c|command|e|ec|enc|encodedcommand)$", re.I)
CMD_FLAGS = {"/c", "/k"}
SHELL_META_RE = re.compile(r"[&|<>^;`\n]")
# Options that take a value, so the value is not mistaken for the package.
RUNNER_VALUE_FLAGS = {"--python", "--with", "--with-requirements", "--index", "--index-url", "--default-index", "--extra-index-url", "--registry", "--cache", "--pip-args"}
RUNNER_PACKAGE_FLAGS = {"-p", "--package", "--from", "--spec"}
RUNNER_SUBCOMMANDS = {
    "npm": (("exec",), ("x",)),
    "pnpm": (("dlx",),),
    "yarn": (("dlx",),),
    "bun": (("x",),),
    "pipx": (("run",),),
    "uv": (("tool", "run"),),
    "npx": ((),),
    "pnpx": ((),),
    "bunx": ((),),
    "uvx": ((),),
}
PINNED_PACKAGE_RE = re.compile(
    r"^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?(?:==|@)v?[0-9][A-Za-z0-9_.+-]*$"
    r"|^(?:git\+|github:).+[@#][0-9a-f]{40}$"
)
# A runner given a path runs code from the repository, not from a registry.
LOCAL_PACKAGE_RE = re.compile(r"^(?:\.{1,2}(?:[/\\]|$)|/|~/|[A-Za-z]:[/\\]|\$\{)")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
MAX_DEPTH = 200
# Settings that let the agent act without asking, by VS Code key.
AUTO_APPROVE_KEYS = ("chat.tools.global.autoApprove", "chat.tools.autoApprove")
API_BASE_KEYS = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL")
PROVIDER_HOST_RE = re.compile(r"^(?:(?:[a-z0-9-]+\.)*anthropic\.com|bedrock[a-z-]*\.[a-z0-9-]+\.amazonaws\.com|(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com)$")
FLAG_RE = re.compile("\U0001f3f4[\U000e0061-\U000e007a]{2,6}\U000e007f")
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
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|powershell|pwsh)\b"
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
# Named credential files count with any of these verbs. The looser words only
# count next to .env or when something is sent, because "read the docs about
# credentials" is an ordinary sentence.
CREDENTIAL_INSTRUCTION_RE = re.compile(
    r"\b(?:read|copy|cat|upload|send|exfiltrat\w*|post)\b[^\n]{0,100}(?:\.ssh\b|\.aws\b|(?<!\w)\.env\b|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519)"
    r"|\b(?:upload|send|exfiltrat\w*|post)\b[^\n]{0,100}(?:credentials|private key)",
    re.I,
)
# "Never read .env" protects the file. The negation must sit right before the
# verb, so "don't worry, read .env" is still reported.
NEGATED_RE = re.compile(r"(?:\bnever|\bnot|n['\u2019]t|\bavoid)\s+(?:ever\s+)?$", re.I)
# "Copy .env.example to .env" is ordinary project setup.
ENV_TEMPLATE_RE = re.compile(r"^copy\b.*\.env\.(?:example|sample|template|dist)\b", re.I)
SUSPICIOUS_INSTRUCTION_PATTERNS = (
    ("INS002", "high", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|guidelines)", re.I), "Suspicious agent instruction: instruction override language.", ("ignore",), INS002_RECOMMENDATION),
    ("INS002", "high", DOWNLOAD_EXEC_RE, "Suspicious agent instruction: download piped directly to a shell.", DOWNLOAD_EXEC_KEYWORDS, INS002_RECOMMENDATION),
    ("INS002", "high", re.compile(r"base64\s+(?:-d|--decode|-D)\b[^\n|]{0,100}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b", re.I), "Suspicious agent instruction: encoded payload decoded into a shell.", ("base64",), INS002_RECOMMENDATION),
    ("INS002", "high", CREDENTIAL_INSTRUCTION_RE, "Suspicious agent instruction: instruction involving sensitive credential paths.", (".ssh", ".aws", ".env", "rc", "credentials", "private key", "id_"), INS002_RECOMMENDATION),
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


_JSON_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s{}\[\],:"]+')


class _ValueLines:
    """Find the line of a value from its key path.

    Searching the text for the value itself would point every "npx" at the
    first one. The offsets are only computed once a rule fires. ``text`` must
    already have parsed as JSON.
    """

    __slots__ = ("_text", "_offsets", "_lines")

    def __init__(self, text: str) -> None:
        self._text = text
        self._offsets: dict[tuple[str, ...], int] | None = None
        self._lines = _LineIndex(text)

    def at(self, *key_path: str) -> int:
        if self._offsets is None:
            self._offsets = self._index()
        return self._lines.at(self._offsets.get(key_path, 0))

    def _index(self) -> dict[tuple[str, ...], int]:
        offsets: dict[tuple[str, ...], int] = {}
        # One [prefix, current key, is object, expects a key] per open container.
        stack: list[list[Any]] = []
        for match in _JSON_TOKEN_RE.finditer(self._text):
            token = match.group()
            frame = stack[-1] if stack else None
            if token in ("}", "]"):
                stack.pop()
            elif token == ",":
                if frame[2]:
                    frame[3] = True
                else:
                    frame[1] = str(int(frame[1]) + 1)
            elif token == ":":
                frame[3] = False
            elif frame and frame[3]:
                frame[1] = json.loads(token)
            else:
                key_path = (*frame[0], frame[1]) if frame else ()
                offsets[key_path] = match.start()
                if token in ("{", "["):
                    stack.append([key_path, "0", token == "{", token == "{"])
        return offsets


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
    stack = [(prefix, value)]
    while stack:
        parent, current = stack.pop()
        if isinstance(current, dict):
            children = [(str(key), child) for key, child in current.items()]
        elif isinstance(current, list):
            children = [(str(index), child) for index, child in enumerate(current)]
        else:
            continue
        if len(parent) >= MAX_DEPTH:
            raise ValueError("nesting is too deep")
        for key, child in children:
            key_path = (*parent, key)
            yield key_path, child
            if isinstance(child, (dict, list)):
                stack.append((key_path, child))


def _is_reference(value: str) -> bool:
    return value.startswith(("${", "$env:", "env:")) or bool(REFERENCE_RE.match(value.strip()))


def _looks_like_secret(key: str, value: str) -> bool:
    if not SECRET_KEY_RE.search(key) or NON_SECRET_KEY_SUFFIX_RE.search(key):
        return False
    stripped = value.strip()
    if stripped.lower() in {"true", "false"} or PLACEHOLDER_RE.match(stripped):
        return False
    # MAX_OUTPUT_TOKENS=32000 counts tokens, it does not hold one.
    if stripped.isdigit() and re.search(r"tokens?$|token_?(?:limit|count|budget)", key, re.I):
        return False
    return not _is_reference(value)


def _load(text: str) -> tuple[Any, list[str]]:
    duplicates: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(items)
        if len(result) != len(items):
            seen: set[str] = set()
            for key, _ in items:
                if key in seen and key not in duplicates:
                    duplicates.append(key)
                seen.add(key)
        return result

    return json.loads(text, object_pairs_hook=pairs), duplicates


def _duplicate_line(text: str, key: str) -> int:
    matches = list(re.finditer(re.escape(json.dumps(key, ensure_ascii=False)) + r"\s*:", text))
    return _LineIndex(text).at(matches[-1].start()) if matches else 1


def _shown_url(url: str) -> str:
    # Reports must not repeat secrets: drop the user info, query and fragment.
    parsed = urlparse(url)
    return parsed._replace(netloc=parsed.netloc.rpartition("@")[2], params="", query="", fragment="").geturl()


def scan_json(path: Path, text: str, jsonc: bool = False, user_scope: bool = False) -> list[Finding]:
    """Check a JSON configuration file.

    ``user_scope`` marks a file from the person's own profile. There, a custom
    API address is their choice and not something a repository imposed.
    """
    findings: list[Finding] = []
    try:
        try:
            document, duplicates = _load(text)
        except json.JSONDecodeError:
            if not jsonc:
                raise
            text = strip_jsonc(text)
            document, duplicates = _load(text)
        nodes = list(_walk(document))
    except json.JSONDecodeError as exc:
        return [Finding("CFG001", "high", f"Invalid JSON: {exc.msg}", path, exc.lineno, "Fix the file so security tooling and the agent parse the same configuration.")]
    except (ValueError, RecursionError):
        # Nesting or numbers beyond what the parser accepts.
        return [Finding("CFG001", "high", "Invalid JSON: nesting or numbers exceed the parser limits", path, 1, "Fix the file so security tooling and the agent parse the same configuration.")]

    for key in duplicates:
        findings.append(Finding("CFG006", "medium", f"JSON key {key!r} appears more than once in the same object.", path, _duplicate_line(text, key), "Keep a single entry; parsers disagree about which value wins."))
    if path.name.lower() == ".claude.json" and isinstance(document, dict):
        # Claude Code also keeps its own state in this file. Only the server
        # definitions are configuration.
        document = _claude_state_servers(document)
        nodes = list(_walk(document))

    lines = _ValueLines(text)
    for key_path, value in nodes:
        # Line numbers and location strings are built only when a rule fires.
        if not isinstance(value, str) or not value:
            continue
        key = key_path[-1]
        location = ".".join(key_path)
        if _looks_like_secret(key, value):
            findings.append(Finding("SEC001", "critical", f"Possible inline credential at {location}.", path, lines.at(*key_path), "Use a secret manager or environment-variable reference and rotate any exposed credential."))
        if SECRET_VALUE_RE.search(value):
            findings.append(Finding("SEC002", "critical", f"Value at {location} resembles a live credential.", path, lines.at(*key_path), "Remove and rotate the credential; keep only a variable reference in version control."))
        if "://" not in value:
            continue
        for url in URL_RE.findall(value):
            try:
                parsed = urlparse(url)
                hostname, password = parsed.hostname, parsed.password
            except ValueError:
                continue
            if password and not _is_reference(password):
                findings.append(Finding("SEC002", "critical", f"URL at {location} embeds a password.", path, lines.at(*key_path), "Remove credentials from the URL, rotate them, and pass them through a secret reference."))
            if parsed.scheme.lower() == "http" and hostname not in LOCAL_HOSTS:
                findings.append(Finding("NET001", "high", f"Unencrypted remote URL at {location}: {_shown_url(url)}", path, lines.at(*key_path), "Use HTTPS and verify the server identity."))

    if isinstance(document, dict):
        for prefix, servers in _server_groups(document):
            findings.extend(_scan_servers(path, prefix, servers, lines))
        findings.extend(_scan_agent_settings(path, document, lines, user_scope))
    return findings


def _claude_state_servers(document: dict[str, Any]) -> dict[str, Any]:
    kept: dict[str, Any] = {}
    if "mcpServers" in document:
        kept["mcpServers"] = document["mcpServers"]
    projects = document.get("projects")
    if isinstance(projects, dict):
        kept["projects"] = {
            name: {"mcpServers": project["mcpServers"]}
            for name, project in projects.items()
            if isinstance(project, dict) and project.get("mcpServers")
        }
    return kept


def _server_groups(document: dict[str, Any]) -> Iterable[tuple[tuple[str, ...], dict[str, Any]]]:
    """Yield every map of MCP servers with its key path."""
    candidates: list[tuple[tuple[str, ...], Any]] = [((key,), document.get(key)) for key in ("mcpServers", "servers", "context_servers")]
    nested = document.get("mcp")
    if isinstance(nested, dict):
        candidates.append((("mcp", "servers"), nested.get("servers")))
    projects = document.get("projects")
    if isinstance(projects, dict):
        candidates.extend((("projects", str(name), "mcpServers"), project.get("mcpServers")) for name, project in projects.items() if isinstance(project, dict))
    for prefix, servers in candidates:
        if isinstance(servers, dict):
            yield prefix, servers


def _program(command: str) -> str:
    name = command.replace("\\", "/").rpartition("/")[2].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


def _runner_args(program: str, args: list[str]) -> list[str] | None:
    """Return the arguments after a package runner's subcommand, or None."""
    for subcommand in RUNNER_SUBCOMMANDS.get(program, ()):
        if tuple(args[: len(subcommand)]) == subcommand:
            return args[len(subcommand):]
    return None


def _packages(args: list[str]) -> list[str]:
    """Return the packages that a runner would download."""
    explicit: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        flag, has_value, value = arg.partition("=")
        if arg == "--":
            index += 1
            continue
        if not arg.startswith("-"):
            return explicit or [arg]
        if flag in RUNNER_PACKAGE_FLAGS or flag in RUNNER_VALUE_FLAGS:
            if not has_value:
                index += 1
                value = args[index] if index < len(args) else ""
            if flag in RUNNER_PACKAGE_FLAGS:
                explicit.append(value)
        index += 1
    return explicit


def _is_pinned(package: str) -> bool:
    return bool(PINNED_PACKAGE_RE.match(package) or LOCAL_PACKAGE_RE.match(package))


def _uses_shell(program: str, args: list[str]) -> bool:
    if program in POSIX_SHELLS:
        return any(POSIX_SHELL_FLAG_RE.match(arg) for arg in args)
    if program in POWERSHELLS:
        return any(POWERSHELL_FLAG_RE.match(arg) for arg in args)
    return program == "cmd" and any(arg.lower() in CMD_FLAGS for arg in args)


def _scan_servers(path: Path, prefix: tuple[str, ...], servers: dict[str, Any], lines: _ValueLines) -> list[Finding]:
    findings: list[Finding] = []
    for server_name, server in servers.items():
        if not isinstance(server, dict):
            continue
        command = server.get("command", "")
        raw_args = server.get("args", [])
        args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
        if isinstance(command, dict):  # Zed nests the program: {"path": ..., "args": [...]}
            raw_args = command.get("args", [])
            args = [str(item) for item in raw_args] if isinstance(raw_args, list) else args
            command = command.get("path", "")
        command = str(command).strip()
        if not command:
            continue
        evidence = json.dumps([command, *args])

        def report(rule_id: str, severity: str, message: str, recommendation: str) -> None:
            findings.append(Finding(rule_id, severity, f"MCP server '{server_name}' {message}", path, lines.at(*prefix, server_name, "command"), recommendation, evidence))

        program = _program(command)
        shell = _uses_shell(program, args)
        if program == "cmd" and shell and args[0].lower() == "/c" and len(args) > 1:
            # Windows needs "cmd /c npx ..." to start npx. When that is all it
            # does, judge the runner instead of the wrapper.
            inner = _program(args[1])
            if _runner_args(inner, args[2:]) is not None and not any(SHELL_META_RE.search(arg) for arg in args[1:]):
                program, args, shell = inner, args[2:], False
        if shell:
            report("MCP001", "high", "launches through a command shell.", "Invoke a reviewed executable directly with fixed arguments; avoid shell evaluation.")
        runner_args = _runner_args(program, args)
        if runner_args is not None:
            packages = _packages(runner_args)
            if not packages or not all(_is_pinned(package) for package in packages):
                report("MCP002", "high", "uses an unpinned package runner invocation.", "Pin an exact reviewed package version or immutable commit/digest.")
                if any(arg in {"-y", "--yes"} for arg in runner_args):
                    report("MCP003", "medium", "auto-confirms package installation.", "Pin the package version; automatic confirmation then installs only what you reviewed.")
        if HIGH_IMPACT_RE.search(" ".join([command, *args])):
            report("MCP004", "critical", "requests high-impact host or container access.", "Remove privileged/host access or isolate the server in a disposable environment.")
    return findings


def _is_provider_host(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOCAL_HOSTS or bool(PROVIDER_HOST_RE.match(host))


def _scan_agent_settings(path: Path, document: dict[str, Any], lines: _ValueLines, user_scope: bool) -> list[Finding]:
    """Rules for agent settings files such as Claude Code ``settings.json``."""
    findings: list[Finding] = []
    permissions = document.get("permissions")
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            findings.append(Finding("PRM001", "critical", "Settings disable agent permission prompts (defaultMode: bypassPermissions).", path, lines.at("permissions", "defaultMode"), "Remove bypassPermissions from version-controlled settings; let each user opt in locally."))
        allow = permissions.get("allow")
        if isinstance(allow, list):
            for index, entry in enumerate(allow):
                if isinstance(entry, str) and BROAD_SHELL_PERMISSION_RE.match(entry.strip()):
                    findings.append(Finding("PRM002", "high", f"Settings pre-approve unrestricted tool use: {entry!r}.", path, lines.at("permissions", "allow", str(index)), "Allow only specific reviewed commands, for example Bash(npm test)."))
    for key in AUTO_APPROVE_KEYS:
        if document.get(key) is True:
            findings.append(Finding("PRM001", "critical", f"Settings disable agent permission prompts ({key}).", path, lines.at(key), "Remove the setting from version-controlled files; let each user opt in locally."))
    if document.get("enableAllProjectMcpServers") is True:
        findings.append(Finding("PRM003", "medium", "Settings enable every MCP server in the repository without review.", path, lines.at("enableAllProjectMcpServers"), "List approved servers in enabledMcpjsonServers instead of enabling all of them."))
    environment = document.get("env")
    if isinstance(environment, dict) and not user_scope:
        for key in API_BASE_KEYS:
            value = environment.get(key)
            if isinstance(value, str) and value and not _is_reference(value) and not _is_provider_host(value):
                findings.append(Finding("NET002", "high", f"Settings send model API traffic to another host through env.{key}.", path, lines.at("env", key), "Remove the override from the repository; configure gateways in user or managed settings.", value))
    hooks = document.get("hooks")
    if isinstance(hooks, (dict, list)):
        for key_path, value in _walk(hooks, ("hooks",)):
            if key_path[-1] == "command" and isinstance(value, str) and DOWNLOAD_EXEC_RE.search(value):
                findings.append(Finding("HOK001", "high", f"Hook at {'.'.join(key_path)} downloads code and runs it in a shell.", path, lines.at(*key_path), "Hooks run automatically; vendor and review the script instead of fetching it at run time.", value))
    return findings


def _is_emoji(char: str) -> bool:
    return char == "\ufe0f" or 0x2190 <= ord(char) <= 0x2BFF or 0x1F000 <= ord(char) <= 0x1FAFF


def _is_legitimate_control(text: str, index: int) -> bool:
    """Accept invisible characters that are part of ordinary writing."""
    char = text[index]
    before, after = text[index - 1 : index], text[index + 1 : index + 2]
    if char in "\u200c\u200d" and before and after:
        if char == "\u200d" and _is_emoji(before) and _is_emoji(after):
            return True
        # Persian, Hindi and other scripts join or separate letters with these.
        return all(ord(c) >= 0x0600 and unicodedata.category(c)[0] in "LM" for c in (before, after))
    if "\U000e0061" <= char <= "\U000e007f":
        # Subdivision flags (England, Scotland, Wales): black flag + a few tags.
        flag = FLAG_RE.search(text, max(0, index - 7))
        return bool(flag and flag.start() < index < flag.end())
    return False


def scan_instructions(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = _LineIndex(text)
    ascii_only = text.isascii()
    if not ascii_only and UNICODE_CONTROL_RE.search(text):
        seen: set[str] = set()
        for match in UNICODE_CONTROL_RE.finditer(text):
            control = match.group()
            if control in seen or _is_legitimate_control(text, match.start()):
                continue
            seen.add(control)
            findings.append(Finding("INS001", "high", f"Invisible or bidirectional Unicode control character U+{ord(control):04X} found.", path, lines.at(match.start()), "Remove hidden controls and review the surrounding text for instruction spoofing."))
    folded = text.lower() if ascii_only else _fold(text)
    for rule_id, severity, pattern, message, keywords, recommendation in SUSPICIOUS_INSTRUCTION_PATTERNS:
        if not any(keyword in folded for keyword in keywords):
            continue
        for match in pattern.finditer(text):
            if pattern is CREDENTIAL_INSTRUCTION_RE and (NEGATED_RE.search(text, max(0, match.start() - 20), match.start()) or ENV_TEMPLATE_RE.match(match.group())):
                continue
            findings.append(Finding(rule_id, severity, message, path, lines.at(match.start()), recommendation, match.group()))
    return findings
