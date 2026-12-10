# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Classify audit events into governance-friendly operation / decision kinds."""

from __future__ import annotations

import re
from typing import Any

_FROM_JOIN = re.compile(
    r"\b(?:from|join)\s+([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)?)",
    re.IGNORECASE,
)
_AGG = re.compile(
    r"\b(count|sum|avg|min|max|stddev|variance)\s*\(",
    re.IGNORECASE,
)
_GROUP_BY = re.compile(r"\bgroup\s+by\b", re.IGNORECASE)


def extract_tables(sql: str | None) -> list[str]:
    if not sql:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for m in _FROM_JOIN.finditer(sql):
        name = m.group(1).lower()
        if name in seen:
            continue
        seen.add(name)
        found.append(name)
    return found[:12]


def sql_operation(sql: str | None) -> str:
    text = (sql or "").lstrip().lower()
    for op in (
        "select",
        "with",
        "insert",
        "update",
        "delete",
        "create",
        "alter",
        "drop",
        "truncate",
        "grant",
        "revoke",
        "copy",
        "call",
        "do",
    ):
        if text.startswith(op):
            return "select" if op == "with" else op
    return "query"


def looks_like_aggregate(sql: str | None) -> bool:
    if not sql:
        return False
    return bool(_AGG.search(sql) or _GROUP_BY.search(sql))


def classify_access_kind(
    *,
    verdict: str | None,
    sql: str | None = None,
    access_kind: str | None = None,
) -> str:
    if access_kind:
        return access_kind
    v = (verdict or "").lower()
    if v == "reveal":
        return "reveal"
    op = sql_operation(sql)
    if op != "select":
        return "write" if op in {"insert", "update", "delete", "truncate"} else "schema"
    if looks_like_aggregate(sql):
        return "aggregate"
    return "row_access"


def classify_block_kind(
    *,
    verdict: str | None,
    reason: str | None = None,
    error: str | None = None,
    block_kind: str | None = None,
) -> str | None:
    if block_kind:
        return block_kind
    v = (verdict or "").lower()
    if v not in {"blocked", "deny", "denied"}:
        return None
    code = (error or "").upper()
    text = f"{error or ''} {reason or ''}".lower()
    if code in {"TABLE_DENIED", "NOT_EXPOSED", "JOIN_DEPTH"} or any(
        t in text
        for t in (
            "cannot query",
            "not exposed",
            "join blocked",
            "not shared",
            "groups cannot",
            "permission",
        )
    ):
        return "unauthorized_table"
    if code in {"AGGREGATE_ONLY"} or any(
        t in text
        for t in (
            "aggregate-only",
            "individual row",
            "individual records",
            "row projection",
            "select *",
            "min_aggregation",
            "group size",
            "k-anonym",
        )
    ):
        if any(
            t in text
            for t in (
                "individual",
                "row projection",
                "select *",
                "column values",
            )
        ):
            return "unauthorized_row"
        return "aggregation_policy"
    if code == "COST" or "cost" in text or "budget" in text:
        return "cost"
    if code in {"EXEC"} or "syntax" in text:
        return "execution"
    return "security_rule"


def decision_label(verdict: str | None) -> str:
    v = (verdict or "").lower()
    if v in {"allow", "allowed", "ok"}:
        return "Allowed"
    if v in {"blocked", "deny", "denied"}:
        return "Blocked"
    if v == "reveal":
        return "Reveal"
    return (verdict or "Event").title()


def operation_label(access_kind: str | None) -> str:
    return {
        "aggregate": "Aggregate",
        "row_access": "Row access",
        "reveal": "Reveal",
        "write": "Write",
        "schema": "Schema",
        "query": "Query",
    }.get(access_kind or "", (access_kind or "Query").replace("_", " ").title())


def security_summary(
    *,
    verdict: str | None,
    access_kind: str | None,
    block_kind: str | None,
    reason: str | None,
    row_count: int | None,
    column_policy: dict[str, Any] | None = None,
) -> str:
    v = (verdict or "").lower()
    if v == "reveal":
        return (
            "A masked value was revealed in the Facet UI only. "
            "The AI client never received the cleartext."
        )
    if v in {"blocked", "deny", "denied"}:
        if block_kind == "unauthorized_table":
            return reason or "Blocked: the principal cannot access one or more tables."
        if block_kind == "unauthorized_row":
            return (
                reason
                or "Blocked: individual record access is denied; use aggregation instead."
            )
        if block_kind == "aggregation_policy":
            return (
                reason
                or "Blocked by aggregation safeguards (group size, shape, or aggregate rules)."
            )
        return reason or "Blocked by Facet security evaluation."
    if access_kind == "aggregate":
        excluded = len((column_policy or {}).get("excluded") or [])
        masked = len((column_policy or {}).get("masked") or [])
        bits = [
            f"Aggregation query returned {row_count if row_count is not None else 0} row(s)."
        ]
        if excluded:
            bits.append(f"{excluded} column(s) excluded by policy.")
        if masked:
            bits.append(f"{masked} column(s) pseudonymized.")
        bits.append("Individual raw records were not exposed as a full dump.")
        return " ".join(bits)
    if access_kind == "row_access":
        excluded = len((column_policy or {}).get("excluded") or [])
        masked = len((column_policy or {}).get("masked") or [])
        bits = [
            f"Row-level query returned {row_count if row_count is not None else 0} row(s)."
        ]
        if excluded:
            bits.append(f"{excluded} column(s) excluded.")
        if masked:
            bits.append(f"{masked} column(s) masked.")
        return " ".join(bits)
    return reason or "Query evaluated by Facet."


def enrich_audit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize a stored audit event for governance UI (works on legacy rows too)."""
    out = dict(event)
    sql = out.get("original_sql") or out.get("rewritten_sql")
    tables = out.get("tables") or extract_tables(sql)
    if isinstance(tables, str):
        tables = [tables]
    access_kind = classify_access_kind(
        verdict=out.get("verdict"),
        sql=sql,
        access_kind=out.get("access_kind"),
    )
    block_kind = classify_block_kind(
        verdict=out.get("verdict"),
        reason=out.get("reason"),
        error=out.get("error"),
        block_kind=out.get("block_kind"),
    )
    column_policy = out.get("column_policy") or {
        "excluded": out.get("excluded_columns") or [],
        "masked": out.get("masked_columns") or [],
    }
    out["tables"] = list(tables)
    out["operation"] = out.get("operation") or sql_operation(sql)
    out["access_kind"] = access_kind
    out["block_kind"] = block_kind
    out["decision"] = decision_label(out.get("verdict"))
    out["operation_label"] = operation_label(access_kind)
    out["groups"] = list(out.get("groups") or [])
    out["roles"] = list(out.get("roles") or [])
    out["column_policy"] = column_policy
    out["security_summary"] = out.get("security_summary") or security_summary(
        verdict=out.get("verdict"),
        access_kind=access_kind,
        block_kind=block_kind,
        reason=out.get("reason"),
        row_count=out.get("row_count"),
        column_policy=column_policy,
    )
    return out
