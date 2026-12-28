"""Draw the README images. Deterministic: the same code gives the same files.

The terminal image shows a real scan of tests/fixtures/unsafe.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_config_guard.reporters import summary  # noqa: E402
from agent_config_guard.scanner import scan  # noqa: E402

BACKGROUND, BORDER = "#050507", "#23252c"
WHITE, GRAY, DIM = "#ecece8", "#9a9ca6", "#5f626d"
BLUE, LIGHT_BLUE, YELLOW = "#2462ff", "#7ea2ff", "#e6ea6e"
MONO = "ui-monospace,SFMono-Regular,Consolas,Menlo,monospace"

FONT = {
    "A": (".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"),
    "C": (".####", "#....", "#....", "#....", "#....", "#....", ".####"),
    "D": ("####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."),
    "E": ("#####", "#....", "#....", "####.", "#....", "#....", "#####"),
    "F": ("#####", "#....", "#....", "####.", "#....", "#....", "#...."),
    "G": (".####", "#....", "#....", "#..##", "#...#", "#...#", ".####"),
    "I": ("###", ".#.", ".#.", ".#.", ".#.", ".#.", "###"),
    "N": ("#...#", "##..#", "##..#", "#.#.#", "#..##", "#..##", "#...#"),
    "O": (".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."),
    "R": ("####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"),
    "T": ("#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."),
    "U": ("#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."),
}

STYLE = (
    "@keyframes in{from{opacity:0}}@keyframes k{0%,100%{opacity:1}50%{opacity:.25}}"
    ".i{animation:in .35s ease-out backwards}.b{animation:k 3.6s ease-in-out infinite}"
    ".c{animation-delay:-1.3s}.d{animation-delay:-2.4s}"
    "@media(prefers-reduced-motion:reduce){.i,.b{animation:none}}"
)

Cell = tuple[int, int]


def word_cells(word: str) -> list[Cell]:
    """Every font pixel becomes a block of two by two cells."""
    cells, left = [], 0
    for letter in word:
        glyph = FONT[letter]
        for y, row in enumerate(glyph):
            for x, pixel in enumerate(row):
                if pixel == "#":
                    cells += [(left + 2 * x + dx, 2 * y + dy) for dx in (0, 1) for dy in (0, 1)]
        left += 2 * len(glyph[0]) + 2
    return cells


def shield_cells(width: int, height: int) -> list[Cell]:
    """An outline two cells thick around a solid core."""

    def half(y: int, margin: int) -> float:
        top, bottom = margin, height - 1 - margin * 1.5
        if not top <= y <= bottom:
            return -1
        straight = height * 0.45
        full = width / 2 - margin
        if y <= straight:
            return full
        return full * (1 - ((y - straight) / (bottom - straight)) ** 1.8) ** 0.75

    cells = []
    for y in range(height):
        for x in range(width):
            distance = abs(x + 0.5 - width / 2)
            if distance <= half(y, 0) and not distance <= half(y, 2) or distance <= half(y, 5):
                cells.append((x, y))
    return cells


def draw(cells: list[Cell], left: float, top: float, pitch: float, rng: random.Random, start: float) -> str:
    """Draw cells as squares and characters that appear from left to right."""
    columns: dict[int, list[str]] = {}
    size = round(pitch * 0.78, 2)
    for x, y in cells:
        px, py = round(left + x * pitch, 2), round(top + y * pitch, 2)
        roll = rng.random()
        if roll < 0.13:
            shape = f'<rect class="b {rng.choice(["", "c", "d"])}" x="{px}" y="{py}" width="{size}" height="{size}" fill="{BLUE}"/>'
        elif roll < 0.3:
            shape = f'<text x="{px + size / 2:.2f}" y="{py + size:.2f}" font-size="{pitch * 1.15:.1f}" text-anchor="middle">{escape(rng.choice("01$X>"))}</text>'
        else:
            shape = f'<path d="M{px} {py}h{size}v{size}h-{size}z"/>'
        columns.setdefault(x, []).append(shape)
    return "".join(f'<g class="i" style="animation-delay:{start + x * 0.018:.2f}s">{"".join(shapes)}</g>' for x, shapes in sorted(columns.items()))


def svg(width: int, height: int, label: str, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(label)}">'
        f'<style>{STYLE}</style><rect width="{width}" height="{height}" fill="{BACKGROUND}"/>'
        f'<g fill="{WHITE}" font-family="{MONO}">{body}</g></svg>\n'
    )


def text(x: float, y: float, content: str, color: str = WHITE, size: int = 14, extra: str = "") -> str:
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" xml:space="preserve" {extra}>{escape(content)}</text>'


def hero(small: bool) -> str:
    rng = random.Random(7)
    width, height, pitch = (420, 400, 5.0) if small else (846, 412, 6.0)
    lines = ("AGENT", "CONFIG", "GUARD")
    left, top = (42, 48) if small else (366, 44)
    body = "" if small else draw(shield_cells(41, 48), 72, 44, 6.0, rng, 0)
    for number, word in enumerate(lines):
        body += draw(word_cells(word), left, top + number * 17.0 * pitch, pitch, rng, 0.35)
    if small:
        for number, line in enumerate(("offline security scanner for", "agent and MCP configuration")):
            body += text(210, 338 + number * 22, line, GRAY, 14, 'text-anchor="middle"')
    else:
        body += text(423, 378, "offline security scanner / coding agents / mcp servers", GRAY, 14, 'text-anchor="middle"')
    return svg(width, height, "Agent Config Guard", body)


def terminal(small: bool) -> str:
    root = ROOT / "tests" / "fixtures" / "unsafe"
    findings = scan(root)
    colors = {"critical": YELLOW, "high": WHITE, "medium": GRAY}
    width = 420 if small else 846
    size, step = (12, 25) if small else (13, 27)
    x_rule, x_place, x_message = (90, 144, 0) if small else (112, 172, 462)
    short = {
        "INS002": "suspicious instruction",
        "MCP002": "package version is not pinned",
        "MCP003": "installs without asking",
        "SEC001": "credential written in the file",
        "MCP001": "server starts through a shell",
        "NET001": "remote server over plain HTTP",
    }
    body = f'<path d="M.5 .5H{width - .5}V{{height}}H.5z" fill="none" stroke="{BORDER}"/>'
    y = 38
    body += text(24, y, "> agent-config-guard tests/fixtures/unsafe", DIM, size)
    y += 10
    for number, finding in enumerate(findings):
        y += step
        path = f"{finding.path.relative_to(root).as_posix()}:{finding.line}"
        row = text(24, y, finding.severity.upper(), colors[finding.severity], size)
        row += text(x_rule, y, finding.rule_id, LIGHT_BLUE, size) + text(x_place, y, path, GRAY, size)
        if not small:
            row += text(x_message, y, short[finding.rule_id], WHITE, size)
        body += f'<g class="i" style="animation-delay:{0.5 + number * 0.16:.2f}s">{row}</g>'
    y += step + 12
    total = ", ".join(f"{count} {name}" for name, count in summary(findings).items() if count)
    line = f"{len(findings)} findings: {total}"
    advance = size * 0.602
    body += text(24, y, line, WHITE, size)
    body += f'<rect class="b" x="{24 + (len(line) + 1) * advance:.1f}" y="{y - 11}" width="8" height="14" fill="{BLUE}"/>'
    height = y + 26
    return svg(width, height, f"Scan of the unsafe test fixture: {line}", body.replace("{height}", str(height - 0.5)))


def main() -> None:
    for name, render in (("hero", hero), ("terminal", terminal)):
        for small in (False, True):
            target = ROOT / "assets" / f"{name}{'-small' if small else ''}.svg"
            target.write_text(render(small), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
