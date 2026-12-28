"""Write docs/RULES.md from the rule catalogue."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_config_guard.catalog import rules_markdown  # noqa: E402

(ROOT / "docs" / "RULES.md").write_text(rules_markdown(), encoding="utf-8", newline="\n")
