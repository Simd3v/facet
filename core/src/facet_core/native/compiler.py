# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from facet_core.policy.model import (
    ColumnAccess,
    ConfigBundle,
    Sensitivity,
    TableAccessMode,
    coerce_table_access_mode,
)


def compile_native_sql(bundle: ConfigBundle, *, runtime_role: str = "facet_runtime") -> str:
    """Generate reviewable SQL that creates roles, grants, RLS for native enforcement."""
    ws = bundle.workspace
    lines: list[str] = [
        "-- Facet native enforcement objects (review before apply)",
        "-- Facet never writes your business data; it only creates roles, grants, and RLS policies.",
        "",
        f"DO $$ BEGIN CREATE ROLE {_qi(runtime_role)} LOGIN PASSWORD 'facet_runtime_dev'; "
        "EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
        "",
    ]

    groups = {g.group for g in ws.matrix.groups} or {"everyone"}
    for group in sorted(groups):
        role = _role_name(group)
        lines.append(
            f"DO $$ BEGIN CREATE ROLE {role} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
        )
        lines.append(f"GRANT {role} TO {_qi(runtime_role)};")

    # Workspace Admin data-plane role: BYPASSRLS so IAM admins see exposed tables even
    # with FORCE RLS and an empty data-group membership (groups [] on admin@…).
    lines.append("")
    lines.append(
        "DO $$ BEGIN CREATE ROLE facet_admin NOLOGIN BYPASSRLS; "
        "EXCEPTION WHEN duplicate_object THEN "
        "ALTER ROLE facet_admin WITH BYPASSRLS; END $$;"
    )
    lines.append(f"GRANT facet_admin TO {_qi(runtime_role)};")

    schemas = sorted(
        {
            *(ws.data_schemas or []),
            *(exp.schema_name for exp in ws.exposures),
        }
        or {"public"}
    )
    group_roles = ", ".join(_role_name(g) for g in sorted(groups))
    lines.append("")
    for schema in schemas:
        lines.append(f"GRANT USAGE ON SCHEMA {_qi(schema)} TO {group_roles};")
        lines.append(f"GRANT USAGE ON SCHEMA {_qi(schema)} TO {_qi(runtime_role)};")
        lines.append(f"GRANT USAGE ON SCHEMA {_qi(schema)} TO facet_admin;")
    lines.append("")

    for exp in ws.exposures:
        if not exp.exposed:
            # Explicitly revoke from runtime for unexposed tables
            fq = f"{_qi(exp.schema_name)}.{_qi(exp.table)}"
            lines.append(f"-- Unexposed {exp.schema_name}.{exp.table}")
            lines.append(f"REVOKE ALL ON {fq} FROM {_qi(runtime_role)};")
            for group in sorted(groups):
                lines.append(f"REVOKE ALL ON {fq} FROM {_role_name(group)};")
            lines.append("")
            continue

        fq = f"{_qi(exp.schema_name)}.{_qi(exp.table)}"
        lines.append(f"-- Table {exp.schema_name}.{exp.table}")
        lines.append(f"ALTER TABLE {fq} ENABLE ROW LEVEL SECURITY;")
        lines.append(f"ALTER TABLE {fq} FORCE ROW LEVEL SECURITY;")
        lines.append(f"REVOKE ALL ON {fq} FROM PUBLIC;")
        lines.append(f"GRANT SELECT ON {fq} TO facet_admin;")

        for g in ws.matrix.groups:
            key = f"{exp.schema_name}.{exp.table}"
            mode = coerce_table_access_mode(g.tables.get(key, TableAccessMode.DENIED))
            if mode == TableAccessMode.DENIED:
                continue
            role = _role_name(g.group)
            # Aggregate-only still needs SELECT grants so SET ROLE can run COUNT/SUM/AVG.
            # Row disclosure is blocked at the Facet gateway AST boundary, not by RLS alone.
            if mode == TableAccessMode.AGGREGATE_ONLY:
                lines.append(
                    f"-- aggregate_only for {g.group}: SELECT granted for aggregates; "
                    "gateway rejects row projection"
                )
                if not exp.columns:
                    lines.append(f"GRANT SELECT ON {fq} TO {role};")
                else:
                    cols = ", ".join(_qi(c.column) for c in exp.columns)
                    lines.append(f"GRANT SELECT ({cols}) ON {fq} TO {role};")
            else:
                visible_cols: list[str] = []
                for col in exp.columns:
                    access = g.columns.get(f"{key}.{col.column}", ColumnAccess.VISIBLE)
                    if col.sensitivity == Sensitivity.PERSONAL and access == ColumnAccess.VISIBLE:
                        # Personal defaults to masked for LLM, but DB still grants SELECT so gateway can mask
                        access = ColumnAccess.MASKED
                    if access != ColumnAccess.HIDDEN:
                        visible_cols.append(col.column)
                if not exp.columns:
                    lines.append(f"GRANT SELECT ON {fq} TO {role};")
                elif visible_cols:
                    cols = ", ".join(_qi(c) for c in visible_cols)
                    lines.append(f"GRANT SELECT ({cols}) ON {fq} TO {role};")

            pred = g.row_filters.get(key, "true")
            pred_sql = pred
            for token in ("region", "team_id", "tenant_id"):
                pred_sql = pred_sql.replace(
                    f"{{user.{token}}}",
                    f"nullif(current_setting('facet.{token}', true), '')",
                )
            # Missing attribute → no rows
            if "{user." in pred_sql:
                pred_sql = "false"
            # Compare with care when setting empty
            if "nullif(current_setting" in pred_sql:
                # region = nullif(...) fails closed when empty string/null
                pred_sql = pred_sql.replace(
                    "region = nullif(current_setting('facet.region', true), '')",
                    "(nullif(current_setting('facet.region', true), '') IS NOT NULL AND region = nullif(current_setting('facet.region', true), ''))",
                )
            pol = f"facet_{_safe(g.group)}_{_safe(exp.table)}"
            lines.append(f"DROP POLICY IF EXISTS {_qi(pol)} ON {fq};")
            lines.append(
                f"CREATE POLICY {_qi(pol)} ON {fq} FOR SELECT TO {role} USING ({pred_sql});"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def _role_name(group: str) -> str:
    return f"facet_g_{_safe(group)}"


def _safe(value: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in value.lower())


def _qi(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'
