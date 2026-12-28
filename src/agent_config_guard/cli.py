from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, baseline
from .catalog import RULES, explain, rules_table
from .models import SEVERITY_ORDER
from .reporters import as_github, as_json, as_markdown, as_sarif, as_text
from .scanner import scan, scan_user


FORMATS = {"text": as_text, "json": as_json, "sarif": as_sarif, "markdown": as_markdown, "github": as_github}
EPILOG = """examples:
  agent-config-guard                       scan the current directory
  agent-config-guard --user                scan your own Claude, Cursor, VS Code... settings
  agent-config-guard --explain MCP002      say what a rule means and how to fix it
  agent-config-guard --write-baseline .agent-config-guard-baseline.json
                                           accept today's findings, then use --baseline

exit codes: 0 nothing at or above --fail-on, 1 findings, 2 usage or file error
"""


def _rule_id(value: str) -> str:
    rule_id = value.strip().upper()
    if rule_id not in RULES:
        raise argparse.ArgumentTypeError(f"unknown rule {value!r}; see --list-rules")
    return rule_id


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        prog="agent-config-guard",
        description="Statically audit coding-agent and MCP configuration without executing it.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    result.add_argument("--version", action="version", version=f"agent-config-guard {__version__}")
    result.add_argument("path", nargs="?", help="Repository or directory to scan (default: current directory).")
    result.add_argument("--user", action="store_true", help="Scan the agent configuration in your own user profile instead of a directory.")
    result.add_argument("--format", choices=tuple(FORMATS), default="text")
    result.add_argument("--output", type=Path, help="Write the report to a file instead of stdout.")
    result.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude a relative path or glob; may be repeated.")
    result.add_argument("--ignore", action="append", default=[], type=_rule_id, metavar="RULE", help="Do not report this rule; may be repeated.")
    result.add_argument("--baseline", type=Path, metavar="FILE", help="Report only findings that are not in this baseline.")
    result.add_argument("--write-baseline", type=Path, metavar="FILE", help="Save the current findings as accepted and exit.")
    result.add_argument("--fail-on", choices=(*SEVERITY_ORDER, "never"), default="high", help="Return exit code 1 at this severity or above ('never' only reports).")
    result.add_argument("--list-rules", action="store_true", help="Print the rule catalogue and exit.")
    result.add_argument("--explain", type=_rule_id, metavar="RULE", help="Explain one rule and exit.")
    return result


def _error(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def _write(path: Path, text: str) -> str | None:
    """Write a file; return the error message if it fails."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", errors="backslashreplace", newline="\n")
    except OSError as exc:
        return f"cannot write {path}: {exc.strerror or exc}"
    return None


def _use_color() -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb" or not sys.stdout.isatty():
        return False
    # The old Windows console prints the codes instead of the colors.
    return os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("TERM"))


def _prepare_stdout() -> None:
    # A redirected Windows console uses a legacy code page. Reports are UTF-8.
    if hasattr(sys.stdout, "reconfigure"):
        if sys.stdout.isatty():
            sys.stdout.reconfigure(errors="backslashreplace")
        else:
            sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    arguments = parser()
    args = arguments.parse_args(argv)
    _prepare_stdout()
    if args.list_rules:
        print(rules_table())
        return 0
    if args.explain:
        print(explain(RULES[args.explain]))
        return 0
    if args.user and (args.path or args.exclude):
        arguments.error("--user scans fixed locations and takes no path or --exclude")

    if args.user:
        root = Path.home()
        findings, count = scan_user(root, os.environ)
        print(f"Scanned {count} file(s) in your profile.", file=sys.stderr)
    else:
        root = Path(args.path or ".").resolve()
        if not root.is_dir():
            return _error(f"directory not found: {root}")
        findings = scan(root, tuple(args.exclude))
    findings = [finding for finding in findings if finding.rule_id not in args.ignore]

    if args.write_baseline:
        problem = _write(args.write_baseline, baseline.render(findings, root))
        if problem:
            return _error(problem)
        print(f"Accepted {len(findings)} finding(s) in {args.write_baseline}.")
        return 0
    if args.baseline:
        try:
            findings = baseline.apply(findings, baseline.load(args.baseline), root)
        except baseline.BaselineError as exc:
            return _error(str(exc))

    if args.output:
        problem = _write(args.output, FORMATS[args.format](findings, root) + "\n")
        if problem:
            return _error(problem)
    elif args.format == "text":
        print(as_text(findings, root, color=_use_color()))
    else:
        print(FORMATS[args.format](findings, root))
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[item.severity] >= threshold for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
