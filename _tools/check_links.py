#!/usr/bin/env python3
"""Verify that relative backticked Reference paths in stage CONTEXT.md files resolve."""

from __future__ import annotations

import re
import sys
from pathlib import Path

BACKTICK = re.compile(r"`([^`\n]+)`")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    broken: list[str] = []
    for ctx in sorted(root.glob("[0-9][0-9]_*/CONTEXT.md")):
        in_inputs = False
        for line in ctx.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if stripped.startswith("## "):
                in_inputs = stripped.lower().startswith("## inputs")
                continue
            if not in_inputs or "reference" not in stripped.lower():
                continue
            for match in BACKTICK.findall(stripped):
                if match.startswith(("http://", "https://", "/")):
                    continue
                target = (ctx.parent / match).resolve()
                if not target.exists():
                    broken.append(f"{ctx.relative_to(root)} -> {match}")
    if broken:
        print("BROKEN REFERENCE LINKS:")
        for item in broken:
            print(f"  - {item}")
        return 1
    print("OK: all ICM Reference paths resolve.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
