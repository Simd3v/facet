# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import dataclass

from facet_ext.interfaces import Principal

from facet_core.policy.model import ColumnAccess, ConfigBundle


@dataclass
class RewriteResult:
    sql: str
    hidden_columns: list[str]
    masked_columns: list[str]
    row_filters: list[str]
    notes: list[str]


def apply_row_filters(
    sql: str,
    bundle: ConfigBundle,
    principal: Principal,
    relations: list[str],
) -> RewriteResult:
    """Inject group row filters as comments + SET LOCAL hints for native mode.

    Native mode relies on Postgres RLS; we still record intended predicates for
    audit and gateway-only mode wrapping.
    """
    filters: list[str] = []
    notes: list[str] = []
    hidden: list[str] = []
    masked: list[str] = []

    is_admin = "admin" in (principal.roles or [])

    for rel in relations:
        if "." in rel:
            schema, table = rel.split(".", 1)
        else:
            schema, table = "public", rel
        # Workspace Admin (IAM) bypasses group matrix - same contract as the control plane.
        if not is_admin and not bundle.may_access_table(principal.groups, schema, table):
            notes.append(f"No access to {schema}.{table} for groups {principal.groups}")
            continue
        if not is_admin:
            for g in bundle.workspace.matrix.groups:
                if g.group not in principal.groups:
                    continue
                pred = g.row_filters.get(f"{schema}.{table}")
                if pred:
                    rendered = _render_attrs(pred, principal.attributes)
                    filters.append(f"/* facet:row_filter {schema}.{table}: {rendered} */")
                    notes.append(
                        f"Row filter for {g.group} on {schema}.{table}: {rendered}"
                    )

        for exp in bundle.workspace.exposures:
            if exp.schema_name != schema or exp.table != table or not exp.exposed:
                continue
            for col in exp.columns:
                if is_admin:
                    access = ColumnAccess.VISIBLE
                else:
                    access = bundle.resolve_column_access(
                        principal.groups, schema, table, col.column
                    )
                key = f"{schema}.{table}.{col.column}"
                if access == ColumnAccess.HIDDEN:
                    hidden.append(key)
                elif access == ColumnAccess.MASKED:
                    masked.append(key)

    prefix = "\n".join(filters)
    out = f"{prefix}\n{sql}" if prefix else sql
    return RewriteResult(
        sql=out,
        hidden_columns=hidden,
        masked_columns=masked,
        row_filters=filters,
        notes=notes,
    )


def _render_attrs(predicate: str, attrs: dict[str, str]) -> str:
    out = predicate
    for key, value in attrs.items():
        out = out.replace(f"{{user.{key}}}", _sql_literal(value))
    # Missing attribute → impossible predicate (fail closed for rows)
    if "{user." in out:
        return "false /* missing user attribute */"
    return out


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def mask_value(value: object, style: str | None = "hash", *, key: bytes | None = None) -> str:
    import hashlib
    import hmac

    raw = "" if value is None else str(value)
    style = style or "hash"
    if style == "redact":
        return "***"
    if style == "truncate":
        return raw[:2] + "…" if len(raw) > 2 else "***"
    if style == "fake":
        return "redacted@example.com" if "@" in raw else "REDACTED"
    material = key or b"facet-dev-key"
    digest = hmac.new(material, raw.encode(), hashlib.sha256).hexdigest()[:12]
    return f"tok_{digest}"
