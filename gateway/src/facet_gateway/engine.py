# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any

from facet_core.audit.classify import (
    classify_access_kind,
    classify_block_kind,
    security_summary,
    sql_operation,
)
from facet_core.policy.model import ColumnAccess, ConfigBundle, TableAccessMode
from facet_core.privacy.redaction import redact_row
from facet_core.sql.aggregate_guard import check_aggregate_only_sql, inject_min_group_size
from facet_core.sql.rewriter import apply_row_filters, mask_value
from facet_core.sql.validator import validate_sql
from facet_ext.interfaces import AuditSink, Principal

from facet_gateway.pool.postgres import PostgresPool, QueryCostExceeded, role_for_group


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
    ) -> None:
        self.bundle = bundle
        self.audit = audit
        self.mask_key = mask_key or b"facet-dev-key"
        self.demo_db = demo_db or {}
        self.pg = pg
        self.reveal_store = reveal_store if reveal_store is not None else {}

    async def list_tables(self, principal: Principal) -> list[dict[str, Any]]:
        from facet_core.catalog.service import agent_schema_view

        # Admins see every exposed table; members are limited to their groups.
        if "admin" in (principal.roles or []):
            return agent_schema_view(self.bundle, principal.groups, admin=True)
        return agent_schema_view(self.bundle, principal.groups)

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
                msg = (
                    f"Join blocked: your groups cannot query {schema}.{table}. "
                    "Every table in a JOIN must be shared with you under Data & Permissions."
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

        exec_sql = sql
        if agg_only_tables and "admin" not in (principal.roles or []):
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
            if guard.needs_min_group_size and min_group > 1:
                exec_sql = inject_min_group_size(sql, min_group)

        rewrite = apply_row_filters(exec_sql, self.bundle, principal, validation.referenced_relations)
        access_mode = "aggregate_only" if agg_only_tables else "full"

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
            "rewritten_sql": rewrite.sql if exec_sql == sql else exec_sql,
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
        where = " AND ".join(f"{k} = '{v}'" for k, v in filters.items()) if filters else "true"
        sql = f'SELECT * FROM "{schema}"."{name}" WHERE {where} LIMIT 100'
        return await self.run_query(principal, sql, intent=f"fetch_rows {table}")

    async def _execute(
        self, sql: str, principal: Principal
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if self.pg is not None:
            is_admin = "admin" in (principal.roles or [])
            # Single group → SET ROLE to that group. Multiple groups → leave runtime role.
            # Workspace Admin bypasses RLS via facet_admin (matches Data & Permissions UI).
            if is_admin:
                set_roles = None
            elif len(principal.groups) == 1:
                set_roles = [role_for_group(principal.groups[0])]
            else:
                set_roles = None
            return await self.pg.fetch_read_only(
                sql,
                principal,
                statement_timeout_ms=self.bundle.workspace.statement_timeout_ms,
                plan_cost_ceiling=self.bundle.workspace.plan_cost_ceiling,
                group_roles=set_roles,
                bypass_rls=is_admin,
            )
        return self._execute_demo(sql, principal), {}

    def _execute_demo(self, sql: str, principal: Principal) -> list[dict[str, Any]]:
        validation = validate_sql(sql)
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
        if "admin" in (principal.roles or []):
            return ColumnAccess.VISIBLE, None
        rank = {ColumnAccess.VISIBLE: 0, ColumnAccess.MASKED: 1, ColumnAccess.HIDDEN: 2}
        best: ColumnAccess | None = None
        source: str | None = None
        for rel in relations:
            schema, table = (rel.split(".", 1) + ["x"])[:2] if "." in rel else ("public", rel)
            if not self.bundle.may_access_table(principal.groups, schema, table):
                continue
            owns = False
            for exp in self.bundle.workspace.exposures:
                if exp.schema_name != schema or exp.table != table:
                    continue
                owns = any(c.column == column for c in exp.columns)
                break
            if not owns:
                continue
            access = self.bundle.resolve_column_access(
                principal.groups, schema, table, column
            )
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

        for row in rows:
            cleaned, _ = redact_row({k: _jsonable(v) for k, v in row.items()})
            masked: dict[str, Any] = {}
            for k, v in cleaned.items():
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
                    token = mask_value(v, "hash", key=self.mask_key)
                    self.reveal_store[token] = {
                        "column": k,
                        "value": v,
                        "principal_id": principal.id,
                    }
                    masked[k] = token
                    masked[f"{k}__reveal"] = f"/reveal?token={token}"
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

    def _may_access(self, principal: Principal, schema: str, table: str) -> bool:
        if "admin" in (principal.roles or []):
            return True
        return self.bundle.may_access_table(principal.groups, schema, table)

    def _table_mode(self, principal: Principal, schema: str, table: str) -> TableAccessMode:
        if "admin" in (principal.roles or []):
            return TableAccessMode.FULL
        return self.bundle.table_access_mode(principal.groups, schema, table)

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


def _jsonable(value: Any) -> Any:
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (bytes, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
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
