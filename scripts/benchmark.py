"""Time discovery and scanning on a synthetic repository.

Usage: PYTHONPATH=src python scripts/benchmark.py [--packages N] [--modules N] [--repeat N]

The generated tree mimics a JavaScript monorepo: a large ``node_modules`` that
discovery must skip, plus many modules with MCP configuration and long agent
instruction files. Use it to compare the scanner before and after a change.
"""
from __future__ import annotations

import argparse
import json
import tempfile
import time
from pathlib import Path

from agent_config_guard.scanner import discover, scan


def build_tree(root: Path, packages: int, modules: int) -> None:
    for index in range(packages):
        package = root / "node_modules" / f"pkg{index}" / "lib"
        package.mkdir(parents=True)
        for number in range(50):
            (package / f"file{number}.js").write_text("module.exports = {};\n", encoding="utf-8")
    for index in range(modules):
        module = root / "packages" / f"mod{index}"
        module.mkdir(parents=True)
        servers = {f"server{n}": {"command": "node", "args": [f"server{n}.js"], "env": {"API_KEY": "${API_KEY}"}} for n in range(20)}
        (module / ".mcp.json").write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
        (module / "AGENTS.md").write_text("Follow the coding style of this module.\n" * 3000, encoding="utf-8")


def best_of(repeat: int, action) -> float:
    best = float("inf")
    for _ in range(repeat):
        start = time.perf_counter()
        action()
        best = min(best, time.perf_counter() - start)
    return best


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--packages", type=int, default=300, help="node_modules packages to generate (default: 300)")
    parser.add_argument("--modules", type=int, default=200, help="modules with agent configuration (default: 200)")
    parser.add_argument("--repeat", type=int, default=5, help="runs per measurement; the best is reported (default: 5)")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="agent-config-guard-bench-") as directory:
        root = Path(directory)
        build_tree(root, args.packages, args.modules)
        files = discover(root)
        findings = scan(root)
        discover_time = best_of(args.repeat, lambda: discover(root))
        scan_time = best_of(args.repeat, lambda: scan(root))
    print(f"discover: {discover_time * 1000:8.1f} ms  ({len(files)} files)")
    print(f"scan:     {scan_time * 1000:8.1f} ms  ({len(findings)} findings)")


if __name__ == "__main__":
    main()
