# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from typing import Any

from facet_core.audit.classify import (
    classify_access_kind,
    classify_block_kind,
    security_summary,
    sql_operation,
)
from facet_core.policy.model import (
    ADMIN_DATA_GROUP,
    ColumnAccess,
    ConfigBundle,
    TableAccessMode,
)
from facet_core.sql.aggregate_guard import check_aggregate_only_sql, inject_min_group_size
from facet_core.sql.column_guard import check_column_references, null_bare_excluded_columns
from facet_core.sql.mask_rewrite import rewrite_masked_columns
from facet_core.sql.rewriter import apply_row_filters, mask_value
from facet_core.sql.star_expand import expand_select_star
from facet_core.sql.validator import validate_sql
from facet_core.sql.view_rewrite import active_data_group, rewrite_to_masked_views
from facet_ext.interfaces import AuditSink, Principal

from facet_gateway.pool.postgres import PostgresPool, QueryCostExceeded, role_for_group

# Reveal links are for the Facet UI only. AI / PAT clients must never receive them
# or be able to call GET /reveal (F8).
_UI_REVEAL_CLIENTS = frozenset({"", "local", "stdio", "playground"})


def _allows_reveal_links(principal: Principal) -> bool:
    client = str(getattr(principal, "client", None) or "").strip().lower()
    return client in _UI_REVEAL_CLIENTS



_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")


def _sql_literal(value: Any) -> str:
    """Render a filter value as a SQL string literal (standard_conforming_strings)."""
    if isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = str(value)
    return "'" + text.replace("'", "''") + "'"

class QueryEngine:
    """Six-layer enforcement pipeline (identity already bound on Principal)."""

    def __init__(
        self,
        bundle: ConfigBundle,
        *,
        audit: AuditSink | None = None,
        mask_key: bytes | None = None,
        demo_db: dict[str, list[dict[str, Any]]] | None = None,
        pg: PostgresPool | None = None,
        reveal_store: dict[str, Any] | None = None,
        require_database: bool = False,
    ) -> None:
        self._bundle = bundle
        # A server outside demo mode answers from a linked database or not at all.
        self.require_database = require_database
        self.audit = audit
        self.mask_key = mask_key or b"facet-dev-key"
        self.demo_db = demo_db or {}
        self._pg = pg
        self.reveal_store = reveal_store if reveal_store is not None else {}

    @property
    def bundle(self) -> ConfigBundle:
        # Prefer the bundle bound for the current request.
        try:
            from facet_server.request_context import active_bundle

            bound = active_bundle()
            if bound is not None:
                return bound
        except Exception:  # noqa: BLE001
            pass
        return self._bundle

    @bundle.setter
    def bundle(self, value: ConfigBundle) -> None:
        self._bundle = value
        try:
            from facet_server.request_context import set_active_bundle

            set_active_bundle(value)
        except Exception:  # noqa: BLE001
            pass

    @property
    def pg(self) -> PostgresPool | None:
        try:
            from facet_server.request_context import active_pg

            bound = active_pg()
            if bound is not None:
                return bound
        except Exception:  # noqa: BLE001
            pass
        return self._pg

    @pg.setter
    def pg(self, value: PostgresPool | None) -> None:
        self._pg = value
        try:
            from facet_server.request_context import set_active_pg

            set_active_pg(value)
        except Exception:  # noqa: BLE001
            pass

    async def list_tables(self, principal: Principal) -> list[dict[str, Any]]:
        from facet_core.catalog.service import agent_schema_view

        self._sync_admin_grants()
        groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
        return agent_schema_view(self.bundle, groups)

    async def describe_table(self, principal: Principal, table: str) -> dict[str, Any] | None:
        tables = await self.list_tables(principal)
        for t in tables:
            if t["table"] == table or t["table"].endswith(f".{table}"):
                return t
        return None

    async def run_query(
        self,
        principal: Principal,
        sql: str,
        *,
        intent: str | None = None,
    ) -> dict[str, Any]:
        self._sync_admin_grants()
        validation = validate_sql(sql)
        tables = list(validation.referenced_relations or [])
        if not validation.ok:
            await self._emit(
                self._audit_event(
                    principal,
                    sql,
                    sql,
                    "blocked",
                    validation.plain_reason,
                    intent,
                    0,
                    tables=tables,
                    error=validation.reason,
                )
            )
            return {
                "ok": False,
                "error": validation.reason,
                "message": validation.plain_reason,
                "intent": intent,
            }

        # Join / multi-table: every referenced relation must be allowed for this principal.
        # max_join_depth counts JOIN nodes in the AST (budget per group).
        join_depth = int(getattr(validation, "join_count", 0) or 0)
        if join_depth == 0:
            join_depth = max(0, len(validation.referenced_relations) - 1)
        max_joins = 4
        for g in self.bundle.workspace.matrix.groups:
            if g.group in principal.groups:
                max_joins = min(max_joins, int(g.budgets.get("max_join_depth", max_joins)))
        if join_depth > max_joins:
            msg = (
                f"This query has {join_depth} JOIN(s); your groups allow at most "
                f"{max_joins}. Simplify the query or ask an admin to raise max_join_depth."
            )
            await self._emit(
                self._audit_event(
                    principal, sql, sql, "blocked", msg, intent, 0, tables=tables, error="JOIN_DEPTH"
                )
            )
            return {"ok": False, "error": "JOIN_DEPTH", "message": msg}

        agg_only_tables: set[str] = set()
        min_group = 1
        for rel in validation.referenced_relations:
            schema, table = (rel.split(".", 1) + ["?"])[:2] if "." in rel else ("public", rel)
            # Must be exposed AND allowed for THIS principal's groups (not DB-intrinsic).
            exposed = any(
                e.exposed and e.schema_name == schema and e.table == table
                for e in self.bundle.workspace.exposures
            )
            if not exposed:
                msg = f"Table {schema}.{table} is not exposed. An admin must opt it in first."
                await self._emit(
                    self._audit_event(
                        principal,
                        sql,
                        sql,
                        "blocked",
                        msg,
                        intent,
                        0,
                        tables=tables,
                        error="NOT_EXPOSED",
                    )
                )
                return {"ok": False, "error": "NOT_EXPOSED", "message": msg}
            if not self._may_access(principal, schema, table):
                if len(validation.referenced_relations) > 1:
                    msg = (
                        f"Join blocked: your groups cannot query {schema}.{table}. "
                        "Every table in a JOIN must be shared with you under Data & Permissions."
                    )
                else:
                    msg = (
                        f"Your data groups cannot query {schema}.{table}. "
                        "Ask an admin to share it under Data & Permissions."
                    )
                await self._emit(
                    self._audit_event(
                        principal,
                        sql,
                        sql,
                        "blocked",
                        msg,
                        intent,
                        0,
                        tables=tables,
                        error="TABLE_DENIED",
                    )
                )
                return {"ok": False, "error": "TABLE_DENIED", "message": msg}

            mode = self._table_mode(principal, schema, table)
            if mode == TableAccessMode.AGGREGATE_ONLY:
                agg_only_tables.add(f"{schema}.{table}")
                min_group = max(min_group, self.bundle.min_group_size_for(schema, table))

        # Without Facet roles in Postgres, pseudonymized columns are replaced in the
        # result by name, so the guard keeps them to bare select-list references.
        gateway_masking = self.pg is not None and not self.bundle.workspace.native_roles_active()
        guard = check_column_references(
            sql,
            self.bundle,
            principal,
            validation.referenced_relations,
            masked_by_name=gateway_masking,
        )
        if not guard.ok:
            msg = guard.message or "This query could expose a restricted column."
            await self._emit(
                self._audit_event(
                    principal,
                    sql,
                    sql,
                    "blocked",
                    msg,
                    intent,
                    0,
                    tables=tables,
                    error=guard.reason or "COLUMN_GUARD",
                )
            )
            return {"ok": False, "error": guard.reason or "COLUMN_GUARD", "message": msg}

        governed = self._governed_without_native(principal, validation.referenced_relations)
        if governed:
            if self.bundle.workspace.native_roles_active():
                msg = (
                    f"{governed} has column or row rules, and you belong to several data "
                    "groups. Ask an admin to keep you in one data group to query it."
                )
            else:
                msg = (
                    f"{governed} has column or row rules, which need Postgres enforcement. "
                    "Ask an admin to install Facet roles (Connection > Apply rules)."
                )
            await self._emit(
                self._audit_event(
                    principal,
                    sql,
                    sql,
                    "blocked",
                    msg,
                    intent,
                    0,
                    tables=tables,
                    error="NATIVE_REQUIRED",
                )
            )
            return {"ok": False, "error": "NATIVE_REQUIRED", "message": msg}

        exec_sql = sql
        if agg_only_tables:
            guard = check_aggregate_only_sql(sql, aggregate_only_tables=agg_only_tables)
            if not guard.ok:
                msg = guard.plain_reason or "Aggregate-only restriction blocked this query."
                await self._emit(
                    self._audit_event(
                        principal,
                        sql,
                        sql,
                        "blocked",
                        msg,
                        intent,
                        0,
                        tables=tables,
                        error=guard.reason or "AGGREGATE_ONLY",
                        access_mode="aggregate_only",
                    )
                )
                return {"ok": False, "error": guard.reason or "AGGREGATE_ONLY", "message": msg}
            if min_group > 1:
                exec_sql = inject_min_group_size(
                    exec_sql,
                    min_group,
                    aggregate_only_tables=agg_only_tables,
                )

        rewrite = apply_row_filters(exec_sql, self.bundle, principal, validation.referenced_relations)
        access_mode = "aggregate_only" if agg_only_tables else "full"

        if not agg_only_tables:
            expanded, did_expand = expand_select_star(exec_sql, self.bundle, principal)
            if did_expand:
                exec_sql = expanded
                rewrite.sql = exec_sql
                rewrite.notes.append(
                    "Expanded SELECT * to columns allowed for your groups."
                )

        used_masked_views = False
        if self.bundle.workspace.native_roles_active():
            # The views have no excluded columns. Keep the name so post-processing
            # strips it and says why, as it does without Facet roles.
            exec_sql, nulled = null_bare_excluded_columns(
                exec_sql, self.bundle, principal, validation.referenced_relations
            )
            if nulled:
                rewrite.sql = exec_sql
            viewed_sql, did_view, view_err = rewrite_to_masked_views(
                exec_sql, self.bundle, principal
            )
            if view_err == "ALIAS_COLUMN_LIST":
                msg = (
                    "Renaming columns in the FROM clause is blocked on tables with "
                    "governed columns. Select the real column names instead."
                )
                await self._emit(
                    self._audit_event(
                        principal,
                        sql,
                        exec_sql,
                        "blocked",
                        msg,
                        intent,
                        0,
                        tables=tables,
                        error="ALIAS_COLUMN_LIST",
                        access_mode=access_mode,
                    )
                )
                return {"ok": False, "error": "ALIAS_COLUMN_LIST", "message": msg}
            if did_view:
                exec_sql = viewed_sql
                rewrite.sql = exec_sql
                rewrite.notes.append(
                    "Query runs against masked projection views; clear MASKED columns "
                    "are not granted to the AI role."
                )
                used_masked_views = True

        if not used_masked_views and not gateway_masking:
            masked_sql, did_mask = rewrite_masked_columns(exec_sql, self.bundle, principal)
            if did_mask:
                exec_sql = masked_sql
                rewrite.sql = exec_sql
                rewrite.notes.append(
                    "Masked columns are pseudonymized before expressions run."
                )
                if self.pg is not None:
                    try:
                        from facet_server.mask_support import (
                            ensure_mask_support,
                            mask_function_ready,
                        )

                        try:
                            await ensure_mask_support(self.pg.dsn)
                        except Exception:
                            if not await mask_function_ready(self.pg.dsn):
                                raise
                    except Exception:  # noqa: BLE001
                        msg = "Pseudonymization support is not installed on this database."
                        await self._emit(
                            self._audit_event(
                                principal,
                                sql,
                                exec_sql,
                                "blocked",
                                msg,
                                intent,
                                0,
                                tables=tables,
                                error="MASK_UNAVAILABLE",
                                access_mode=access_mode,
                            )
                        )
                        return {
                            "ok": False,
                            "error": "MASK_UNAVAILABLE",
                            "message": msg,
                        }

        if self.require_database and self.pg is None:
            # Without a database there is nothing to answer from: say so instead of
            # returning an empty result that reads like "no matching rows".
            msg = "No database is linked to this workspace. Ask an admin to connect one."
            await self._emit(
                self._audit_event(
                    principal, sql, exec_sql, "blocked", msg, intent, 0, tables=tables, error="NO_DATABASE"
                )
            )
            return {"ok": False, "error": "NO_DATABASE", "message": msg, "intent": intent}

        try:
            rows, meta = await self._execute(exec_sql, principal)
        except QueryCostExceeded as exc:
            msg = str(exc)
            await self._emit(
                self._audit_event(
                    principal,
                    sql,
                    rewrite.sql,
                    "blocked",
                    msg,
                    intent,
                    0,
                    tables=tables,
                    error="COST",
                    access_mode=access_mode,
                )
            )
            return {"ok": False, "error": "COST", "message": msg}
        except Exception as exc:  # noqa: BLE001
            msg = _friendly_db_error(exc)
            await self._emit(
                self._audit_event(
                    principal,
                    sql,
                    rewrite.sql,
                    "blocked",
                    msg,
                    intent,
                    0,
                    tables=tables,
                    error="EXEC",
                    access_mode=access_mode,
                )
            )
            return {"ok": False, "error": "EXEC", "message": msg}

        rows, column_effects = self._post_process(
            rows, principal, validation.referenced_relations
        )
        if agg_only_tables and "admin" not in (principal.roles or []) and min_group > 1:
            rows = _drop_small_groups(rows, min_group)
        column_policy = {
            "excluded": [e for e in column_effects if e.get("action") == "excluded"],
            "masked": [e for e in column_effects if e.get("action") == "masked"],
        }
        await self._emit(
            self._audit_event(
                principal,
                sql,
                rewrite.sql,
                "allow",
                None,
                intent,
                len(rows),
                tables=tables,
                column_policy=column_policy,
                access_mode=access_mode,
                min_group_size=min_group if agg_only_tables else None,
            )
        )
        policy_notes = [
            e["message"] for e in column_effects if e.get("message")
        ]
        return {
            "ok": True,
            "rows": rows,
            "row_count": len(rows),
            "rewritten_sql": exec_sql if exec_sql != sql else rewrite.sql,
            "notes": list(rewrite.notes)
            + policy_notes
            + (
                [f"min_aggregation_group_size={min_group}"]
                if agg_only_tables and min_group > 1
                else []
            ),
            "column_policy": column_policy,
            "intent": intent,
            "certified": False,
            "meta": meta,
        }

    async def fetch_rows(
        self,
        principal: Principal,
        table: str,
        filters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        filters = filters or {}
        schema, name = (table.split(".", 1) + [table])[:2] if "." in table else ("public", table)
        bad = [p for p in (schema, name, *map(str, filters)) if not _IDENT_RE.fullmatch(p)]
        if bad:
            return {
                "ok": False,
                "error": "INVALID_IDENTIFIER",
                "message": "Table and filter names must be plain identifiers.",
            }
        if not self._may_access(principal, schema, name):
            return {
                "ok": False,
                "error": "TABLE_DENIED",
                "message": f"Hidden because your groups cannot query {schema}.{name}.",
            }
        if (
            "admin" not in (principal.roles or [])
            and self._table_mode(principal, schema, name) == TableAccessMode.AGGREGATE_ONLY
        ):
            return {
                "ok": False,
                "error": "AGGREGATE_ONLY",
                "message": (
                    f"{schema}.{name} is aggregate-only. "
                    "Row fetch is blocked; use COUNT/SUM/AVG with GROUP BY."
                ),
            }
        clauses = [
            f'"{k}" IS NULL' if v is None else f'"{k}" = {_sql_literal(v)}'
            for k, v in filters.items()
        ]
        where = " AND ".join(clauses) if clauses else "true"
        sql = f'SELECT * FROM "{schema}"."{name}" WHERE {where} LIMIT 100'
        return await self.run_query(principal, sql, intent=f"fetch_rows {table}")

    async def _execute(
        self, sql: str, principal: Principal
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if self.pg is not None:
            groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
            # Native mode + successful apply: SET ROLE for RLS.
            # GRANT ... INHERIT FALSE means the runtime login has no table rights alone.
            # Do not SET ROLE facet_admin here: BYPASSRLS without table GRANTs still
            # denies SELECT. IAM admins use the workspace_admins matrix role instead.
            set_roles: list[str] | None = None
            if self.bundle.workspace.native_roles_active():
                if "admin" in (principal.roles or []) and ADMIN_DATA_GROUP in groups:
                    set_roles = [role_for_group(ADMIN_DATA_GROUP)]
                elif len(groups) == 1:
                    set_roles = [role_for_group(groups[0])]
            return await self.pg.fetch_read_only(
                sql,
                principal,
                statement_timeout_ms=self.bundle.workspace.statement_timeout_ms,
                plan_cost_ceiling=self.bundle.workspace.plan_cost_ceiling,
                group_roles=set_roles,
                bypass_rls=False,
            )
        return self._execute_demo(sql, principal), {}

    def _execute_demo(self, sql: str, principal: Principal) -> list[dict[str, Any]]:
        validation = validate_sql(sql, internal=True)
        rows: list[dict[str, Any]] = []
        for rel in validation.referenced_relations:
            key = rel.split(".")[-1]
            if key in self.demo_db:
                rows.extend(self.demo_db[key][:50])
        if principal.attributes.get("region"):
            region = principal.attributes["region"]
            rows = [r for r in rows if r.get("region") in (None, region)]
        return rows

    def _result_column_access(
        self, principal: Principal, relations: list[str], column: str
    ) -> tuple[ColumnAccess, str | None]:
        """Resolve access for a result column; ignore tables that do not own that column."""
        groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
        rank = {ColumnAccess.VISIBLE: 0, ColumnAccess.MASKED: 1, ColumnAccess.HIDDEN: 2}
        best: ColumnAccess | None = None
        source: str | None = None
        col_l = column.lower()
        for rel in relations:
            schema, table = (rel.split(".", 1) + ["x"])[:2] if "." in rel else ("public", rel)
            if not self.bundle.may_access_table(groups, schema, table):
                continue
            real_col: str | None = None
            for exp in self.bundle.workspace.exposures:
                if exp.schema_name != schema or exp.table != table:
                    continue
                for c in exp.columns:
                    if c.column == column or c.column.lower() == col_l:
                        real_col = c.column
                        break
                break
            if not real_col:
                continue
            access = self.bundle.resolve_column_access(groups, schema, table, real_col)
            if best is None or rank[access] > rank[best]:
                best = access
                source = f"{schema}.{table}"
        if best is None:
            # Output alias / aggregate - not a governed table column
            return ColumnAccess.VISIBLE, None
        return best, source

    def _post_process(
        self,
        rows: list[dict[str, Any]],
        principal: Principal,
        relations: list[str],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        out: list[dict[str, Any]] = []
        effects: dict[str, dict[str, Any]] = {}
        groups_label = ", ".join(principal.groups) or "(none)"

        allow_reveal = _allows_reveal_links(principal)
        for row in rows:
            # Mask from the original cell value (F9): never hash after generic
            # redact_text turned every email into the same "[email]" placeholder.
            original = {k: _jsonable(v) for k, v in row.items()}
            masked: dict[str, Any] = {}
            for k, v in original.items():
                if k.endswith("__reveal"):
                    continue
                access, source = self._result_column_access(principal, relations, k)
                if access == ColumnAccess.HIDDEN:
                    if k not in effects:
                        where = f" on {source}" if source else ""
                        effects[k] = {
                            "column": k,
                            "action": "excluded",
                            "table": source,
                            "message": (
                                f"Column `{k}` was excluded{where}: group(s) {groups_label} "
                                "cannot read this field (column access: exclude/hidden)."
                            ),
                        }
                    continue
                if access == ColumnAccess.MASKED:
                    already = _looks_like_mask_token(v)
                    token = v if already else mask_value(v, "hash", key=self.mask_key)
                    if allow_reveal:
                        entry: dict[str, Any] = {
                            "column": k,
                            "principal_id": principal.id,
                        }
                        if already:
                            pk = _row_primary_key(original)
                            if pk and source and "." in source:
                                schema, table = source.split(".", 1)
                                entry.update(
                                    {
                                        "fetch": True,
                                        "schema": schema,
                                        "table": table,
                                        "pk_column": pk[0],
                                        "pk_value": pk[1],
                                    }
                                )
                                self.reveal_store[str(token)] = entry
                                masked[f"{k}__reveal"] = f"/reveal?token={token}"
                        else:
                            entry["value"] = v
                            self.reveal_store[str(token)] = entry
                            masked[f"{k}__reveal"] = f"/reveal?token={token}"
                    masked[k] = token
                    if k not in effects:
                        where = f" on {source}" if source else ""
                        effects[k] = {
                            "column": k,
                            "action": "masked",
                            "table": source,
                            "message": (
                                f"Column `{k}` was pseudonymized{where}: group(s) {groups_label} "
                                "see a redacted value (column access: masked)."
                            ),
                        }
                else:
                    # Allow means the real value. Pattern redaction must not rewrite it.
                    for rel in relations:
                        schema, table = (
                            (rel.split(".", 1) + ["x"])[:2] if "." in rel else ("public", rel)
                        )
                        for exp in self.bundle.workspace.exposures:
                            if exp.schema_name != schema or exp.table != table:
                                continue
                            for col in exp.columns:
                                if col.column == k and col.untrusted and isinstance(v, str):
                                    v = f"<<UNTRUSTED_BEGIN>>{v}<<UNTRUSTED_END>>"
                    masked[k] = v
            out.append(masked)

        budget = 10_000
        for g in self.bundle.workspace.matrix.groups:
            if g.group in principal.groups:
                budget = min(budget, g.budgets.get("rows_per_query", budget))
        return out[:budget], list(effects.values())

    def _sync_admin_grants(self) -> None:
        if self.bundle.sync_admin_data_grants():
            save = getattr(self.audit, "save_bundle_now", None)
            if callable(save):
                save()

    def _may_access(self, principal: Principal, schema: str, table: str) -> bool:
        groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
        return self.bundle.may_access_table(groups, schema, table)

    def _governed_without_native(
        self, principal: Principal, relations: list[str]
    ) -> str | None:
        """Fail closed on tables the gateway cannot serve without the per-group views.

        Row filters always need the views. Pseudonymized columns need them only when
        Facet roles are installed and the member has no single group to read through;
        without Facet roles, check_column_references(masked_by_name=True) keeps them to
        bare select-list references and the result is pseudonymized by name. Excluded
        columns are never listed: the guard refuses other references and SELECT * is
        expanded without them. Aggregate-only tables are skipped: no row leaves them.
        Returns the first such table, or None.
        """
        if self.pg is None or "admin" in (principal.roles or []):
            return None
        if self.bundle.workspace.native_roles_active() and active_data_group(
            self.bundle, principal
        ):
            return None
        groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
        policies = [g for g in self.bundle.workspace.matrix.groups if g.group in groups]
        native = self.bundle.workspace.native_roles_active()
        for rel in relations:
            schema, table = rel.split(".", 1) if "." in rel else ("public", rel)
            key = f"{schema}.{table}".lower()
            if any(k.lower() == key for p in policies for k in p.row_filters):
                return f"{schema}.{table}"
            # Column rules do not apply to aggregate-only tables: only aggregates leave them.
            if self.bundle.table_access_mode(groups, schema, table) == TableAccessMode.AGGREGATE_ONLY:
                continue
            for exp in self.bundle.workspace.exposures:
                if exp.schema_name.lower() != schema.lower() or exp.table.lower() != table.lower():
                    continue
                columns = {c.column for c in exp.columns}
                columns |= {
                    k.split(".", 2)[2]
                    for p in policies
                    for k in p.columns
                    if k.lower().startswith(key + ".")
                }
                for col in columns:
                    access = self.bundle.resolve_column_access(groups, schema, table, col)
                    # Excluded columns are enforced by check_column_references and by
                    # the star expansion. Without Facet roles, so are pseudonymized ones
                    # (masked_by_name). With them, a member in several groups has no
                    # single view to read, so pseudonymized columns stay blocked.
                    if access == ColumnAccess.MASKED and native:
                        return f"{schema}.{table}"
        return None

    def _table_mode(self, principal: Principal, schema: str, table: str) -> TableAccessMode:
        groups = self.bundle.effective_groups_for(principal.groups, principal.roles)
        return self.bundle.table_access_mode(groups, schema, table)

    async def _emit(self, event: dict[str, Any]) -> None:
        if self.audit:
            await self.audit.emit(event)

    def _audit_event(
        self,
        principal: Principal,
        original: str,
        rewritten: str,
        verdict: str,
        reason: str | None,
        intent: str | None,
        rows: int,
        *,
        tables: list[str] | None = None,
        error: str | None = None,
        column_policy: dict[str, Any] | None = None,
        access_mode: str | None = None,
        min_group_size: int | None = None,
        access_kind: str | None = None,
    ) -> dict[str, Any]:
        kind = access_kind or classify_access_kind(verdict=verdict, sql=original)
        block = classify_block_kind(verdict=verdict, reason=reason, error=error)
        policy = column_policy or {"excluded": [], "masked": []}
        return {
            "workspace_id": self.bundle.workspace.workspace_id,
            "principal_id": principal.id,
            "principal_email": principal.email,
            "client": principal.client,
            "groups": list(principal.groups or []),
            "roles": list(principal.roles or []),
            "original_sql": original,
            "rewritten_sql": rewritten,
            "verdict": verdict,
            "reason": reason,
            "error": error,
            "intent": intent,
            "row_count": rows,
            "tables": list(tables or []),
            "operation": sql_operation(original),
            "access_kind": kind,
            "block_kind": block,
            "access_mode": access_mode,
            "min_group_size": min_group_size,
            "column_policy": policy,
            "security_summary": security_summary(
                verdict=verdict,
                access_kind=kind,
                block_kind=block,
                reason=reason,
                row_count=rows,
                column_policy=policy,
            ),
        }


def _looks_like_mask_token(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("tok_"):
        return False
    body = value[4:]
    return len(body) == 12 and all(ch in "0123456789abcdef" for ch in body.lower())


def _row_primary_key(row: dict[str, Any]) -> tuple[str, Any] | None:
    for key in ("id", "ID", "Id", "uuid", "UUID", "pk"):
        if key in row and row[key] is not None:
            return key, row[key]
    return None


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (bytes, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    if hasattr(value, "items") and hasattr(value, "keys"):
        # Composite values (asyncpg Record, json objects): convert field by field.
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in value]
    return value


def _drop_small_groups(rows: list[dict[str, Any]], minimum: int) -> list[dict[str, Any]]:
    """Belt-and-suspenders: drop result rows whose count-like column is below the threshold."""
    if minimum <= 1 or not rows:
        return rows
    count_keys = {
        k
        for row in rows
        for k in row
        if str(k).lower() in {"count", "n", "cnt", "c", "row_count"}
        or str(k).lower().startswith("count")
    }
    if not count_keys:
        return rows
    kept: list[dict[str, Any]] = []
    for row in rows:
        too_small = False
        for key in count_keys:
            val = row.get(key)
            if isinstance(val, (int, float)) and val < minimum:
                too_small = True
                break
        if not too_small:
            kept.append(row)
    return kept


def _friendly_db_error(exc: Exception) -> str:
    text = str(exc)
    if "permission denied" in text.lower():
        return "Permission denied by Postgres (column grant or RLS). The row or column is hidden for your groups."
    if "statement timeout" in text.lower():
        return "Query cancelled: statement timeout."
    # Strip potential value leaks from errors
    if "DETAIL:" in text:
        text = text.split("DETAIL:")[0].strip()
    return f"Database rejected the query: {text[:240]}"
