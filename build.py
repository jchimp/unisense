#!/usr/bin/env python3
"""Build unisense.html: one self-contained file from the pages in src/.

Each tool page (src/<tool>.html) gets its local <script src="..."> files inlined, then is
embedded in src/shell.html as a JS string. The shell loads it into an iframe with srcdoc,
which keeps the CSS and JS of the two tools apart.

Usage:
    python build.py [--out PATH] [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
TOOLS = ("pfsense", "unifi")
SCRIPT_SRC = re.compile(r'<script src="([^":]+)"></script>')


def inline_scripts(html: str, base: Path) -> str:
    """Replace each local <script src="x.js"></script> with the file's contents.

    Args:
        html: Page source.
        base: Folder that the script paths are relative to.

    Returns:
        The page with the scripts inlined.

    Raises:
        ValueError: If a script contains "</script", which would end the inline tag early.
    """
    def repl(m: re.Match[str]) -> str:
        code = (base / m.group(1)).read_text(encoding="utf-8")
        if "</script" in code.lower():
            raise ValueError(f"{m.group(1)} contains '</script' and cannot be inlined")
        return f"<script>\n{code}\n</script>"
    return SCRIPT_SRC.sub(repl, html)


def js_string(text: str) -> str:
    """Encode text as a JS string literal that is safe inside a <script> element."""
    # Escaping every "<" means no "</script>" or "<!--" can appear in the literal.
    return json.dumps(text, ensure_ascii=False).replace("<", "\\u003c")


def build() -> str:
    """Return the built single-file page."""
    shell = (SRC / "shell.html").read_text(encoding="utf-8")
    for tool in TOOLS:
        marker = f'/*__TOOL:{tool}__*/""'
        if marker not in shell:
            raise ValueError(f"marker {marker} not found in shell.html")
        page = inline_scripts((SRC / f"{tool}.html").read_text(encoding="utf-8"), SRC)
        shell = shell.replace(marker, js_string(page), 1)
    return shell


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=ROOT / "unisense.html",
                    help="Output file (default: unisense.html in the repo root)")
    ap.add_argument("--dry-run", action="store_true", help="Build in memory; write nothing")
    args = ap.parse_args()
    try:
        html = build()
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    size_kb = len(html.encode("utf-8")) / 1024
    if args.dry_run:
        print(f"Build OK ({size_kb:.0f} KB). Nothing written (--dry-run).")
        return 0
    args.out.write_text(html, encoding="utf-8", newline="\n")
    print(f"Wrote {args.out} ({size_kb:.0f} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
