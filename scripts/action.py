"""Entry point of the GitHub Action (see action.yml).

Prints annotations, adds a table to the job summary and optionally writes
SARIF. It runs from the action's own checkout, so nothing is installed.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    print("::error::Agent Config Guard needs Python 3.10 or later; add actions/setup-python before it")
    raise SystemExit(2)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_config_guard.cli import main  # noqa: E402


def values(name: str) -> list[str]:
    return [line.strip() for line in os.environ.get(name, "").splitlines() if line.strip()]


def run() -> int:
    # "--name=value" keeps a value that starts with a dash from being an option.
    options = [f"--exclude={value}" for value in values("ACG_EXCLUDE")]
    options += [f"--ignore={value}" for value in values("ACG_IGNORE")]
    options += [f"--baseline={value}" for value in values("ACG_BASELINE")]
    target = ["--", (values("ACG_PATH") or ["."])[0]]

    for sarif in values("ACG_SARIF_FILE"):
        code = main([*options, "--format=sarif", "--fail-on=never", f"--output={sarif}", *target])
        if code:
            return code
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main([*options, "--format=markdown", "--fail-on=never", *target])
        if code:
            return code
        with open(summary_file, "a", encoding="utf-8", errors="backslashreplace") as handle:
            handle.write(buffer.getvalue())
    fail_on = (values("ACG_FAIL_ON") or ["high"])[0]
    return main([*options, "--format=github", f"--fail-on={fail_on}", *target])


if __name__ == "__main__":
    raise SystemExit(run())
