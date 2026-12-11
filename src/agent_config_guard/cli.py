from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .models import SEVERITY_ORDER
from .reporters import as_json, as_sarif, as_text, rules_table
from .scanner import scan
from . import __version__


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Statically audit coding-agent and MCP configuration without executing it.")
    result.add_argument("--version", action="version", version=f"agent-config-guard {__version__}")
    result.add_argument("path", nargs="?", default=".", help="Repository or directory to scan (default: current directory).")
    result.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    result.add_argument("--output", type=Path, help="Write the report to a file instead of stdout.")
    result.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude a relative path or glob; may be repeated.")
    result.add_argument("--fail-on", choices=(*SEVERITY_ORDER, "never"), default="high", help="Return exit code 1 at this severity or above ('never' only reports).")
    result.add_argument("--list-rules", action="store_true", help="Print the rule catalogue and exit.")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.list_rules:
        print(rules_table())
        return 0
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: directory not found: {root}", file=sys.stderr)
        return 2
    findings = scan(root, tuple(args.exclude))
    render = {"text": as_text, "json": as_json, "sarif": as_sarif}[args.format]
    report = render(findings, root)
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report to {args.output}: {exc.strerror or exc}", file=sys.stderr)
            return 2
    else:
        print(report)
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[item.severity] >= threshold for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
