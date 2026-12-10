# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from dataclasses import dataclass

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{3,4}\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
CARD = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


@dataclass
class RedactionHit:
    kind: str
    sample: str


def redact_text(value: str) -> tuple[str, list[RedactionHit]]:
    hits: list[RedactionHit] = []
    out = value

    def sub(pattern: re.Pattern[str], kind: str, repl: str) -> None:
        nonlocal out
        for m in pattern.finditer(out):
            hits.append(RedactionHit(kind=kind, sample=m.group(0)[:8] + "…"))
        out = pattern.sub(repl, out)

    sub(EMAIL, "email", "[email]")
    sub(IBAN, "iban", "[iban]")
    sub(CARD, "card", "[card]")
    sub(PHONE, "phone", "[phone]")
    return out, hits


def redact_row(row: dict[str, object]) -> tuple[dict[str, object], list[RedactionHit]]:
    hits: list[RedactionHit] = []
    out: dict[str, object] = {}
    for k, v in row.items():
        if isinstance(v, str):
            nv, h = redact_text(v)
            out[k] = nv
            hits.extend(h)
        else:
            out[k] = v
    return out, hits
