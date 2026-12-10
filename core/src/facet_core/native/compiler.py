# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from facet_core.native.views import masked_view_name, quote_view_ident
from facet_core.policy.model import (
    ColumnAccess,
    ConfigBundle,
    Sensitivity,
    TableAccessMode,
    coerce_table_access_mode,
)


def compile_native_sql(bundle: ConfigBundle, *, runtime_role: str = "facet_runtime") -> str:
    """Generate reviewable SQL that creates roles, masked views, grants, RLS.

    Invariant: no role the AI runtime can become has clear SELECT on MASKED
    columns. Group roles read `facet_secure.m_<group>__<schema>__<table>` views
    that project `mask_text` for MASKED columns. The runtime login never gets
    SET on `facet_admin` (BYPASSRLS).
    """
    ws = bundle.workspace
    lines: list[str] = [
        "-- Facet native enforcement objects (review before apply)",
        "-- Facet never writes your business data; it only creates roles, views, grants, and RLS.",
        "",
        # The runtime role cannot sign in unless the install gives it a password
        # of its own (FACET_RUNTIME_DSN). Earlier versions created it with a fixed
        # password; clear that.
        f"DO $$ BEGIN CREATE ROLE {_qi(runtime_role)} NOLOGIN; "
        "EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
        f"DO $$ BEGIN ALTER ROLE {_qi(runtime_role)} NOLOGIN PASSWORD NULL; "
        "EXCEPTION WHEN insufficient_privilege THEN NULL; END $$;",
        # F5: BYPASSRLS needs superuser. CREATEROLE-only logins skip quietly.
        "DO $$ BEGIN "
        'CREATE ROLE "facet_admin" NOLOGIN BYPASSRLS; '
        "EXCEPTION WHEN duplicate_object THEN NULL; "
        "WHEN insufficient_privilege THEN NULL; "
        "END $$;",
        "",
    ]

    groups = {g.group for g in ws.matrix.groups} or {"everyone"}
    for group in sorted(groups):
        role = _role_name(group)
        lines.append(
            f"DO $$ BEGIN CREATE ROLE {role} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
        )
        # F1 (PG16+): CREATEROLE creators get ADMIN but not SET unless granted explicitly.
        lines.append(_grant_set_role(role, runtime_role))
        lines.append(_grant_set_role(role, current_user=True))
    # facet_admin is for the apply login / UI reveal only. Never grant SET to the AI runtime.
    lines.append(_grant_set_role("facet_admin", current_user=True, ignore_missing=True))
    lines.append(
        "DO $$ BEGIN "
        f"EXECUTE format('REVOKE %I FROM %I', 'facet_admin', {_sql_str(runtime_role)}); "
        "EXCEPTION WHEN undefined_object THEN NULL; "
        "WHEN insufficient_privilege THEN NULL; "
        "END $$;"
    )

    lines.append("CREATE SCHEMA IF NOT EXISTS facet_secure;")
    lines.append("REVOKE ALL ON SCHEMA facet_secure FROM PUBLIC;")
    # How each table was before Facet first changed it, so removing Facet can put
    # it back. Written once per table; later applies leave the first row alone.
    lines.append(
        "CREATE TABLE IF NOT EXISTS facet_secure.install_state ("
        "schema_name text NOT NULL, table_name text NOT NULL, "
        "had_rls boolean NOT NULL, had_force_rls boolean NOT NULL, "
        "public_privileges text[] NOT NULL, "
        "known boolean NOT NULL, "
        "recorded_at timestamptz NOT NULL DEFAULT now(), "
        "PRIMARY KEY (schema_name, table_name));"
    )
    lines.append("REVOKE ALL ON TABLE facet_secure.install_state FROM PUBLIC;")
    lines.append("GRANT USAGE ON SCHEMA facet_secure TO " + _qi(runtime_role) + ";")
    lines.append(
        "GRANT EXECUTE ON FUNCTION facet_secure.mask_text(text) TO " + _qi(runtime_role) + ";"
    )
    for group in sorted(groups):
        role = _role_name(group)
        lines.append(f"GRANT USAGE ON SCHEMA facet_secure TO {role};")
        lines.append(f"GRANT EXECUTE ON FUNCTION facet_secure.mask_text(text) TO {role};")
    lines.append("")

    schemas = sorted(
        {
            *(ws.data_schemas or []),
            *(exp.schema_name for exp in ws.exposures),
        }
        or {"public"}
    )
    group_roles = ", ".join(_role_name(g) for g in sorted(groups))
    # Roles Facet creates. Every other role is left as it was before Facet.
    facet_roles = [runtime_role, "facet_admin", *(_role_name(g).strip('"') for g in sorted(groups))]
    not_facet = "current_user NOT IN (" + ", ".join(_sql_str(r) for r in facet_roles) + ")"
    lines.append("")
    for schema in schemas:
        lines.append(f"GRANT USAGE ON SCHEMA {_qi(schema)} TO {group_roles};")
        lines.append(f"GRANT USAGE ON SCHEMA {_qi(schema)} TO {_qi(runtime_role)};")
    lines.append("")

    for exp in ws.exposures:
        if not exp.exposed:
            fq = f"{_qi(exp.schema_name)}.{_qi(exp.table)}"
            lines.append(f"-- Unexposed {exp.schema_name}.{exp.table}")
            lines.append(f"REVOKE ALL ON {fq} FROM {_qi(runtime_role)};")
            for group in sorted(groups):
                lines.append(f"REVOKE ALL ON {fq} FROM {_role_name(group)};")
                view = quote_view_ident(group, exp.schema_name, exp.table)
                lines.append(
                    "DO $$ BEGIN "
                    f"EXECUTE 'DROP VIEW IF EXISTS {view}'; "
                    "EXCEPTION WHEN insufficient_privilege THEN NULL; "
                    "END $$;"
                )
            lines.append("")
            continue

        fq = f"{_qi(exp.schema_name)}.{_qi(exp.table)}"
        lines.append(f"-- Table {exp.schema_name}.{exp.table}")
        # RLS only narrows Facet's own roles. The table owner keeps bypassing it
        # (no FORCE), and every other role passes through, so the customer's
        # applications read and write exactly as before. NO FORCE also repairs
        # tables forced by earlier versions.
        lines.append(_record_install_state(exp.schema_name, exp.table))
        lines.append(f"ALTER TABLE {fq} ENABLE ROW LEVEL SECURITY;")
        lines.append(f"ALTER TABLE {fq} NO FORCE ROW LEVEL SECURITY;")
        lines.append(f"REVOKE ALL ON {fq} FROM PUBLIC;")
        lines.append(f"REVOKE ALL ON {fq} FROM {_qi(runtime_role)};")
        for group in sorted(groups):
            lines.append(f"REVOKE ALL ON {fq} FROM {_role_name(group)};")
        owner_pol = f"facet_owner_{_safe(exp.schema_name)}_{_safe(exp.table)}"
        lines.append(f"DROP POLICY IF EXISTS {_qi(owner_pol)} ON {fq};")
        others_pol = f"facet_others_{_safe(exp.schema_name)}_{_safe(exp.table)}"
        lines.append(f"DROP POLICY IF EXISTS {_qi(others_pol)} ON {fq};")
        lines.append(
            f"CREATE POLICY {_qi(others_pol)} ON {fq} FOR ALL TO PUBLIC "
            f"USING ({not_facet}) WITH CHECK ({not_facet});"
        )

        from facet_core.catalog.service import column_sensitivity

        for g in ws.matrix.groups:
            key = f"{exp.schema_name}.{exp.table}"
            mode = coerce_table_access_mode(g.tables.get(key, TableAccessMode.DENIED))
            if mode == TableAccessMode.DENIED:
                view = quote_view_ident(g.group, exp.schema_name, exp.table)
                lines.append(
                    "DO $$ BEGIN "
                    f"EXECUTE 'DROP VIEW IF EXISTS {view}'; "
                    "EXCEPTION WHEN insufficient_privilege THEN NULL; "
                    "END $$;"
                )
                continue
            role = _role_name(g.group)
            projected: list[str] = []
            for col in exp.columns:
                access = g.columns.get(f"{key}.{col.column}", ColumnAccess.VISIBLE)
                if (
                    column_sensitivity(col) in {Sensitivity.PERSONAL, Sensitivity.FINANCIAL}
                    and access == ColumnAccess.VISIBLE
                    and f"{key}.{col.column}" not in g.columns
                ):
                    access = ColumnAccess.MASKED
                if access == ColumnAccess.HIDDEN:
                    continue
                col_q = _qi(col.column)
                if access == ColumnAccess.MASKED:
                    projected.append(
                        f"facet_secure.mask_text(({col_q})::pg_catalog.text) AS {col_q}"
                    )
                else:
                    projected.append(f"{col_q} AS {col_q}")

            view_name = masked_view_name(g.group, exp.schema_name, exp.table)
            view_fq = f"{_qi('facet_secure')}.{_qi(view_name)}"
            if not projected:
                lines.append(
                    f"-- {g.group}: no selectable columns on {exp.schema_name}.{exp.table}"
                )
                lines.append(
                    "DO $$ BEGIN "
                    f"EXECUTE 'DROP VIEW IF EXISTS {view_fq}'; "
                    "EXCEPTION WHEN insufficient_privilege THEN NULL; "
                    "END $$;"
                )
                continue

            pred = g.row_filters.get(key, "true")
            pred_sql = _render_row_predicate(pred)
            if mode == TableAccessMode.AGGREGATE_ONLY:
                lines.append(
                    f"-- aggregate_only for {g.group}: masked view granted; "
                    "gateway rejects row projection"
                )
            cols_sql = ",\n  ".join(projected)
            # CREATE OR REPLACE VIEW cannot drop columns (e.g. HIDDEN after MASKED).
            # Drop first so re-apply after column tightenings or row-filter edits succeeds.
            lines.append(
                "DO $$ BEGIN "
                f"EXECUTE 'DROP VIEW IF EXISTS {view_fq}'; "
                "EXCEPTION WHEN insufficient_privilege THEN NULL; "
                "END $$;"
            )
            lines.append(f"CREATE VIEW {view_fq}")
            lines.append("WITH (security_barrier=true) AS")
            lines.append(f"SELECT\n  {cols_sql}")
            lines.append(f"FROM {fq}")
            lines.append(f"WHERE ({pred_sql});")
            lines.append(f"REVOKE ALL ON {view_fq} FROM PUBLIC;")
            lines.append(f"GRANT SELECT ON {view_fq} TO {role};")

            # Keep RLS policies on the base table as defence in depth for any
            # residual grant. Views run as the view owner, so they do not use
            # these policies; the WHERE above carries the group filter.
            pol = f"facet_{_safe(g.group)}_{_safe(exp.table)}"
            lines.append(f"DROP POLICY IF EXISTS {_qi(pol)} ON {fq};")
            lines.append(
                f"CREATE POLICY {_qi(pol)} ON {fq} FOR SELECT TO {role} USING ({pred_sql});"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def _record_install_state(schema: str, table: str) -> str:
    """Remember RLS flags and PUBLIC privileges of a table before Facet changes them.

    ``known`` is false when Facet policies are already there: an earlier version
    changed the table without recording it, so its original state is lost.
    """
    s, t = _sql_str(schema), _sql_str(table)
    return (
        "INSERT INTO facet_secure.install_state "
        "(schema_name, table_name, had_rls, had_force_rls, public_privileges, known) "
        f"SELECT {s}, {t}, c.relrowsecurity, c.relforcerowsecurity, "
        "COALESCE((SELECT array_agg(a.privilege_type ORDER BY a.privilege_type) "
        "FROM aclexplode(c.relacl) a WHERE a.grantee = 0), '{}'::text[]), "
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policies p "
        f"WHERE p.schemaname = {s} AND p.tablename = {t} AND p.policyname LIKE 'facet\\_%') "
        "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE n.nspname = {s} AND c.relname = {t} "
        "ON CONFLICT (schema_name, table_name) DO NOTHING;"
    )


def _render_row_predicate(pred: str) -> str:
    pred_sql = pred
    for token in ("region", "team_id", "tenant_id"):
        pred_sql = pred_sql.replace(
            f"{{user.{token}}}",
            f"nullif(current_setting('facet.{token}', true), '')",
        )
    if "{user." in pred_sql:
        return "false"
    if "nullif(current_setting" in pred_sql:
        pred_sql = pred_sql.replace(
            "region = nullif(current_setting('facet.region', true), '')",
            "(nullif(current_setting('facet.region', true), '') IS NOT NULL "
            "AND region = nullif(current_setting('facet.region', true), ''))",
        )
    return pred_sql


def _role_name(group: str) -> str:
    return f"facet_g_{_safe(group)}"


def _safe(value: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in value.lower())


def _qi(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def _grant_set_role(
    role: str,
    grantee: str | None = None,
    *,
    current_user: bool = False,
    ignore_missing: bool = False,
) -> str:
    """Grant membership with SET privilege (required on Postgres 16+).

    Falls back to a plain GRANT when WITH SET is unsupported (PG < 16).
    """
    role_lit = _sql_str(role)
    if current_user:
        with_set = f"format('GRANT %I TO CURRENT_USER WITH SET TRUE, INHERIT FALSE', {role_lit})"
        plain = f"format('GRANT %I TO CURRENT_USER', {role_lit})"
    else:
        if not grantee:
            raise ValueError("grantee required unless current_user=True")
        grantee_lit = _sql_str(grantee)
        with_set = (
            f"format('GRANT %I TO %I WITH SET TRUE, INHERIT FALSE', {role_lit}, {grantee_lit})"
        )
        plain = f"format('GRANT %I TO %I', {role_lit}, {grantee_lit})"
    extra = "WHEN undefined_object THEN NULL; " if ignore_missing else ""
    return (
        "DO $$ BEGIN "
        f"EXECUTE {with_set}; "
        "EXCEPTION WHEN syntax_error OR feature_not_supported THEN "
        f"EXECUTE {plain}; "
        f"{extra}"
        "WHEN insufficient_privilege THEN NULL; "
        "END $$;"
    )


def _sql_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"
