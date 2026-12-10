#!/usr/bin/env python3
# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0
"""Export the Facet control-plane OpenAPI document to stdout or a file."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="Output path (default: stdout)",
    )
    args = parser.parse_args(argv)

    from facet_server.api.app import create_app

    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(Path(tmp), demo=False)
        spec = app.openapi()

    text = json.dumps(spec, indent=2) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"Wrote {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
