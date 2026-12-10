#!/usr/bin/env python3
# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0
"""Add Apache-2.0 SPDX headers to source files that lack them."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "SPDX-License-Identifier: Apache-2.0"

PY_HEADER = (
    "# Copyright 2026 Facet contributors\n"
    "# SPDX-License-Identifier: Apache-2.0\n"
    "\n"
)

TS_HEADER = (
    "/**\n"
    " * Copyright 2026 Facet contributors\n"
    " * SPDX-License-Identifier: Apache-2.0\n"
    " */\n"
    "\n"
)

SKIP_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    ".next",
    "dist",
    "data",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
}


def should_skip(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)


def ensure_header(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    if MARKER in text[:400]:
        return False
    if path.suffix == ".py":
        if text.startswith("#!"):
            first, _, rest = text.partition("\n")
            new = first + "\n" + PY_HEADER + rest.lstrip("\n")
        elif text.startswith("from __future__"):
            # Keep future import first when present after shebang-less files? PEP says
            # future imports must be first after docstring/comments - header comments OK.
            new = PY_HEADER + text
        else:
            new = PY_HEADER + text
    elif path.suffix in {".ts", ".tsx"}:
        if text.startswith("'use client'") or text.startswith('"use client"'):
            first, _, rest = text.partition("\n")
            new = first + "\n" + TS_HEADER + rest.lstrip("\n")
        else:
            new = TS_HEADER + text
    else:
        return False
    path.write_text(new, encoding="utf-8")
    return True


def main() -> int:
    changed = 0
    roots = [
        ROOT / "core" / "src",
        ROOT / "gateway" / "src",
        ROOT / "server" / "src",
        ROOT / "ext" / "src",
        ROOT / "tests",
        ROOT / "scripts",
        ROOT / "apps" / "control-plane" / "app",
        ROOT / "apps" / "control-plane" / "components",
        ROOT / "apps" / "control-plane" / "lib",
        ROOT / "packages" / "ui" / "src",
    ]
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if should_skip(path) or not path.is_file():
                continue
            if path.suffix not in {".py", ".ts", ".tsx"}:
                continue
            if ensure_header(path):
                changed += 1
                print(path.relative_to(ROOT))
    print(f"Updated {changed} files", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
