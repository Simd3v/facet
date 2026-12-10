# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from typing import Any

from facet_core.policy.model import (
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    Sensitivity,
    TableAccessMode,
    TableExposure,
)

_SQL_TYPE_RE = re.compile(
    r"^(?:character varying|varchar|char|text|boolean|bool|integer|int|bigint|smallint|"
    r"numeric|decimal|real|double precision|float|money|uuid|json|jsonb|xml|"
    r"date|time(?:stamp)?(?: with(?:out)? time zone)?|bytea|byte|oid|name|"
    r"user-defined|array|tsvector|inet|cidr|macaddr|interval|"
    r"character|bit|varbit)(?:\s*\(.*\))?$",
    re.IGNORECASE,
)


def infer_sensitivity(column: str) -> Sensitivity:
    name = column.lower()
    if name in {"email", "phone", "mobile", "iban", "ssn", "address", "full_name", "name"}:
        return Sensitivity.PERSONAL
    if name in {
        "salary",
        "mrr",
        "revenue",
        "balance",
        "iban",
        "card_number",
        "card_last4",
        "last4",
        "pan",
        "cvv",
        "cvc",
    }:
        return Sensitivity.FINANCIAL
    if name in {"notes", "comment", "comments", "description_raw"}:
        return Sensitivity.UNTRUSTED
    return Sensitivity.INTERNAL


def column_sensitivity(col: ColumnRule) -> Sensitivity:
    if col.sensitivity != Sensitivity.INTERNAL:
        return col.sensitivity
    return infer_sensitivity(col.column)


def looks_like_sql_type(text: str | None) -> bool:
    if not text or not str(text).strip():
        return False
    return bool(_SQL_TYPE_RE.match(str(text).strip()))


def is_business_doc(text: str | None) -> bool:
    """True when text is a real business description (not empty / not a SQL type)."""
    if not text or not str(text).strip():
        return False
    return not looks_like_sql_type(text)


def business_label(exp: TableExposure) -> str:
    if exp.label and exp.label.strip():
        return exp.label.strip()
    # Soften technical name: customers -> Customers
    return exp.table.replace("_", " ").strip().title()


def coverage_score(exp: TableExposure) -> float:
    """Documentation quality in [0, 1]. SQL types never count as documentation."""
    cols = list(exp.columns or [])
    table_ok = 1.0 if is_business_doc(exp.description) else 0.0
    if not cols:
        return table_ok
    documented = sum(1 for c in cols if is_business_doc(c.description))
    col_score = documented / len(cols)
    # Table description is part of the score, not a free +15% boost that hides gaps.
    return round(0.35 * table_ok + 0.65 * col_score, 3)


def documentation_status(score: float) -> str:
    if score >= 0.85:
        return "complete"
    if score >= 0.45:
        return "partial"
    if score > 0:
        return "incomplete"
    return "missing"


def undocumented_columns(exp: TableExposure) -> list[str]:
    return [c.column for c in exp.columns if not is_business_doc(c.description)]


def attention_reason(exp: TableExposure, score: float, queries: int) -> str:
    missing_cols = undocumented_columns(exp)
    if not is_business_doc(exp.description) and missing_cols:
        if queries:
            return f"{queries} queries · business description missing · {len(missing_cols)} columns undocumented"
        return f"Business description missing · {len(missing_cols)} columns undocumented"
    if not is_business_doc(exp.description):
        if queries:
            return f"{queries} queries · business description missing"
        return "Business description missing"
    if missing_cols:
        if queries:
            return f"{queries} queries · {len(missing_cols)} columns undocumented"
        return f"{len(missing_cols)} columns undocumented"
    if score >= 0.85:
        return "Documentation looks solid"
    return "Documentation partial"


def needs_attention(bundle: ConfigBundle, query_counts: dict[str, int] | None = None) -> list[dict]:
    """Rank tables by queries × missing docs - never a blank page."""
    query_counts = query_counts or {}
    items = []
    for exp in bundle.workspace.exposures:
        if not exp.exposed:
            continue
        key = f"{exp.schema_name}.{exp.table}"
        score = coverage_score(exp)
        q = int(query_counts.get(key, 0) or 0)
        urgency = (1.0 - score) * (1 + q)
        status = documentation_status(score)
        items.append(
            {
                "table": key,
                "schema": exp.schema_name,
                "name": exp.table,
                "label": business_label(exp),
                "coverage": score,
                "queries": q,
                "urgency": urgency,
                "description": exp.description if is_business_doc(exp.description) else None,
                "status": status,
                "undocumented_columns": undocumented_columns(exp),
                "column_count": len(exp.columns),
                "reason": attention_reason(exp, score, q),
                "priority": (
                    "critical"
                    if urgency >= 20
                    else "high"
                    if urgency >= 8
                    else "medium"
                    if urgency >= 2
                    else "low"
                ),
            }
        )
    items.sort(key=lambda x: (-x["urgency"], x["table"]))
    return items


def catalog_table_detail(
    bundle: ConfigBundle, schema: str, table: str, *, queries: int = 0
) -> dict[str, Any] | None:
    for exp in bundle.workspace.exposures:
        if exp.schema_name == schema and exp.table == table:
            score = coverage_score(exp)
            return {
                "schema": schema,
                "table": table,
                "key": f"{schema}.{table}",
                "label": business_label(exp),
                "description": exp.description if is_business_doc(exp.description) else None,
                "raw_description": exp.description,
                "exposed": exp.exposed,
                "column_count": len(exp.columns),
                "queries": queries,
                "coverage": score,
                "status": documentation_status(score),
                "undocumented_columns": undocumented_columns(exp),
                "columns": [
                    {
                        "column": c.column,
                        "data_type": c.data_type
                        or (c.description if looks_like_sql_type(c.description) else None),
                        "description": c.description
                        if is_business_doc(c.description)
                        else None,
                        "synonyms": list(c.synonyms or []),
                        "sensitivity": c.sensitivity.value,
                        "untrusted": bool(c.untrusted),
                        "documented": is_business_doc(c.description),
                    }
                    for c in exp.columns
                ],
            }
    return None


def catalog_workspace(
    bundle: ConfigBundle, query_counts: dict[str, int] | None = None
) -> dict[str, Any]:
    query_counts = query_counts or {}
    attention = needs_attention(bundle, query_counts)
    tables = []
    for exp in bundle.workspace.exposures:
        if not exp.exposed:
            continue
        key = f"{exp.schema_name}.{exp.table}"
        detail = catalog_table_detail(
            bundle, exp.schema_name, exp.table, queries=int(query_counts.get(key, 0) or 0)
        )
        if detail:
            tables.append(detail)
    tables.sort(key=lambda t: (-(1 - t["coverage"]) * (1 + t["queries"]), t["key"]))
    avg = (
        round(sum(t["coverage"] for t in tables) / len(tables), 3) if tables else 0.0
    )
    queries_total = sum(int(query_counts.get(t["key"], 0) or 0) for t in tables)
    return {
        "summary": {
            "tables": len(tables),
            "documentation": avg,
            "queries": queries_total,
            "needs_work": sum(1 for t in tables if t["status"] != "complete"),
        },
        "tables": tables,
        "needs_attention": attention,
        "groups": [g.group for g in bundle.workspace.matrix.groups],
    }


def agent_preview_view(bundle: ConfigBundle, groups: list[str]) -> dict[str, Any]:
    """Human-readable + raw schema for a data group."""
    raw = agent_schema_view(bundle, groups)
    tables = []
    for item in raw:
        cols = []
        for c in item.get("columns") or []:
            cols.append(
                {
                    "column": c.get("name"),
                    "description": c.get("description")
                    if is_business_doc(c.get("description"))
                    else None,
                    "visibility": "masked" if c.get("masked") else "accessible",
                    "synonyms": c.get("synonyms") or [],
                    "untrusted": bool(c.get("untrusted")),
                }
            )
        mode = item.get("access_mode") or "full"
        tables.append(
            {
                "table": item.get("table"),
                "label": (item.get("table") or "").split(".")[-1].replace("_", " ").title(),
                "description": item.get("description")
                if is_business_doc(item.get("description"))
                else None,
                "access_mode": mode,
                "access_label": (
                    "Aggregation only"
                    if item.get("aggregate_only") or mode == TableAccessMode.AGGREGATE_ONLY.value
                    else "Full access"
                    if mode == TableAccessMode.FULL.value
                    else mode.replace("_", " ").title()
                ),
                "aggregate_only": bool(item.get("aggregate_only")),
                "columns": cols,
                "accessible_columns": sum(1 for c in cols if c["visibility"] == "accessible"),
                "masked_columns": sum(1 for c in cols if c["visibility"] == "masked"),
            }
        )
    return {
        "groups": groups,
        "tables": tables,
        "table_count": len(tables),
        "raw": raw,
    }


def agent_schema_view(
    bundle: ConfigBundle, groups: list[str], *, admin: bool = False
) -> list[dict]:
    """Compact schema the LLM receives for the caller's effective groups.

    ``admin`` is kept for callers but no longer unlocks the full catalog. Workspace
    admins must be granted tables via the workspace_admins matrix subject.
    """
    del admin  # retained for call-site compatibility; access is group-driven only
    out = []
    for exp in bundle.exposed_tables():
        key = f"{exp.schema_name}.{exp.table}"
        if not bundle.may_access_table(groups, exp.schema_name, exp.table):
            continue
        cols = []
        for col in exp.columns:
            access = bundle.resolve_column_access(
                groups, exp.schema_name, exp.table, col.column
            )
            if access == ColumnAccess.HIDDEN:
                continue
            desc = col.description if is_business_doc(col.description) else None
            cols.append(
                {
                    "name": col.column,
                    "description": desc,
                    "data_type": col.data_type
                    or (col.description if looks_like_sql_type(col.description) else None),
                    "masked": access == ColumnAccess.MASKED,
                    "untrusted": col.untrusted or col.sensitivity.value == "untrusted",
                    "synonyms": col.synonyms,
                }
            )
        mode = bundle.table_access_mode(groups, exp.schema_name, exp.table)
        access_mode = mode.value
        aggregate_only = mode == TableAccessMode.AGGREGATE_ONLY
        out.append(
            {
                "table": key,
                "label": business_label(exp),
                "description": exp.description if is_business_doc(exp.description) else None,
                "access_mode": access_mode,
                "aggregate_only": aggregate_only,
                "columns": cols,
            }
        )
    return out
