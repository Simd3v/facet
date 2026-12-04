# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Sensitivity(str, Enum):
    INTERNAL = "internal"
    PERSONAL = "personal"
    FINANCIAL = "financial"
    HEALTH = "health"
    UNTRUSTED = "untrusted"


class ColumnAccess(str, Enum):
    VISIBLE = "visible"
    HIDDEN = "hidden"
    MASKED = "masked"


class AnalyticalCapability(str, Enum):
    """Fine-grained data-use capabilities (future policies compose these).

    TableAccessMode is today's coarse UI; map modes → capability sets so RH/medical/
    commercial rules can diverge without a second permission system.
    """

    READ_ROWS = "read_rows"
    AGGREGATE = "aggregate"
    COMPARE = "compare"
    IDENTIFY = "identify"


class TableAccessMode(str, Enum):
    """Per-group table capability (extensible toward finer analytical permissions)."""

    FULL = "full"
    AGGREGATE_ONLY = "aggregate_only"
    DENIED = "denied"


MODE_CAPABILITIES: dict[TableAccessMode, frozenset[AnalyticalCapability]] = {
    TableAccessMode.FULL: frozenset(
        {
            AnalyticalCapability.READ_ROWS,
            AnalyticalCapability.AGGREGATE,
            AnalyticalCapability.COMPARE,
            AnalyticalCapability.IDENTIFY,
        }
    ),
    TableAccessMode.AGGREGATE_ONLY: frozenset(
        {
            AnalyticalCapability.AGGREGATE,
            AnalyticalCapability.COMPARE,
        }
    ),
    TableAccessMode.DENIED: frozenset(),
}


def capabilities_for_mode(mode: TableAccessMode) -> frozenset[AnalyticalCapability]:
    return MODE_CAPABILITIES.get(coerce_table_access_mode(mode), frozenset())


def coerce_table_access_mode(value: Any) -> TableAccessMode:
    """Accept legacy bool shares and string modes."""
    if isinstance(value, TableAccessMode):
        return value
    if value is True:
        return TableAccessMode.FULL
    if value is False or value is None:
        return TableAccessMode.DENIED
    text = str(value).strip().lower()
    if text in {"full", "full_access", "read", "true", "1"}:
        return TableAccessMode.FULL
    if text in {"aggregate_only", "aggregate", "agg", "analytics"}:
        return TableAccessMode.AGGREGATE_ONLY
    if text in {"denied", "deny", "no_access", "none", "false", "0"}:
        return TableAccessMode.DENIED
    raise ValueError(f"Unknown table access mode: {value!r}")


class ColumnRule(BaseModel):
    column: str
    access: ColumnAccess = ColumnAccess.VISIBLE
    mask_style: str | None = None  # redact | hash | truncate | fake
    sensitivity: Sensitivity = Sensitivity.INTERNAL
    description: str | None = None  # business meaning only (not SQL type)
    data_type: str | None = None
    synonyms: list[str] = Field(default_factory=list)
    untrusted: bool = False


class TableExposure(BaseModel):
    schema_name: str = "public"
    table: str
    exposed: bool = False
    # Catalog hint (derived from group modes). Enforcement uses GroupPolicy modes.
    aggregate_only: bool = False
    min_group_size: int | None = None
    label: str | None = None  # business display name
    description: str | None = None
    columns: list[ColumnRule] = Field(default_factory=list)


class GroupPolicy(BaseModel):
    group: str
    # "schema.table" -> TableAccessMode (bool legacy coerced on load)
    tables: dict[str, TableAccessMode] = Field(default_factory=dict)
    columns: dict[str, ColumnAccess] = Field(default_factory=dict)  # "schema.table.col"
    # Admin ceiling / restore point. Editors may only tighten below these values;
    # "Reset to admin" copies these back into tables/columns.
    admin_tables: dict[str, TableAccessMode] = Field(default_factory=dict)
    admin_columns: dict[str, ColumnAccess] = Field(default_factory=dict)
    row_filters: dict[str, str] = Field(default_factory=dict)  # "schema.table" -> SQL predicate
    budgets: dict[str, int] = Field(
        default_factory=lambda: {
            "queries_per_minute": 60,
            "rows_per_query": 10_000,
            "rows_per_hour": 100_000,
            "max_join_depth": 4,
        }
    )
    allowed_clients: list[str] | None = None

    @field_validator("tables", "admin_tables", mode="before")
    @classmethod
    def _coerce_tables(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        return {str(k): coerce_table_access_mode(v) for k, v in value.items()}

    @field_validator("columns", "admin_columns", mode="before")
    @classmethod
    def _coerce_columns(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(v, ColumnAccess):
                out[str(k)] = v
            else:
                out[str(k)] = ColumnAccess(str(v))
        return out


class AccessMatrix(BaseModel):
    groups: list[GroupPolicy] = Field(default_factory=list)


class CertifiedQuery(BaseModel):
    id: str
    name: str
    description: str
    sql: str
    parameters: list[dict[str, Any]] = Field(default_factory=list)
    owner: str
    tables: list[str] = Field(default_factory=list)


class WorkspaceConfig(BaseModel):
    workspace_id: str = "default"
    name: str = "Default"
    enforcement_mode: str = "native"  # native | gateway_only
    # Business schemas Facet should grant USAGE on (not only public).
    data_schemas: list[str] = Field(default_factory=lambda: ["public"])
    exposures: list[TableExposure] = Field(default_factory=list)
    matrix: AccessMatrix = Field(default_factory=AccessMatrix)
    certified_queries: list[CertifiedQuery] = Field(default_factory=list)
    plan_cost_ceiling: float = 1_000_000.0
    statement_timeout_ms: int = 15_000
    # Last successful native policy apply (Unix seconds). None = never synced.
    last_native_sync_at: float | None = None
    # Suppress GROUP BY buckets smaller than this when aggregate_only applies.
    min_aggregation_group_size: int = 5
    # 2+ = admin ceilings no longer backfill from editor live edits.
    admin_baseline_version: int = 1


class ConfigBundle(BaseModel):
    version: int = 1
    workspace: WorkspaceConfig
    signature: str | None = None

    def exposed_tables(self) -> list[TableExposure]:
        return [t for t in self.workspace.exposures if t.exposed]

    def table_key(self, schema: str, table: str) -> str:
        return f"{schema}.{table}"

    def table_access_mode(self, groups: list[str], schema: str, table: str) -> TableAccessMode:
        """Most permissive mode across the principal's groups (FULL > AGGREGATE_ONLY > DENIED)."""
        key = f"{schema}.{table}"
        best = TableAccessMode.DENIED
        rank = {
            TableAccessMode.DENIED: 0,
            TableAccessMode.AGGREGATE_ONLY: 1,
            TableAccessMode.FULL: 2,
        }
        for g in self.workspace.matrix.groups:
            if g.group not in groups:
                continue
            mode = coerce_table_access_mode(g.tables.get(key, TableAccessMode.DENIED))
            if rank[mode] > rank[best]:
                best = mode
        return best

    def resolve_column_access(
        self, groups: list[str], schema: str, table: str, column: str
    ) -> ColumnAccess:
        """Most restrictive wins for masks; hidden beats masked beats visible."""
        key = f"{schema}.{table}.{column}"
        rank = {ColumnAccess.VISIBLE: 0, ColumnAccess.MASKED: 1, ColumnAccess.HIDDEN: 2}
        best = ColumnAccess.VISIBLE
        found = False
        for g in self.workspace.matrix.groups:
            if g.group not in groups:
                continue
            table_key = f"{schema}.{table}"
            mode = coerce_table_access_mode(g.tables.get(table_key, TableAccessMode.DENIED))
            if mode == TableAccessMode.DENIED:
                continue
            found = True
            access = g.columns.get(key, ColumnAccess.VISIBLE)
            # Personal sensitivity default: masked unless explicitly granted visible
            if access == ColumnAccess.VISIBLE:
                for exp in self.workspace.exposures:
                    if exp.schema_name == schema and exp.table == table:
                        for col in exp.columns:
                            if col.column == column and col.sensitivity == Sensitivity.PERSONAL:
                                access = ColumnAccess.MASKED
            if rank[access] > rank[best]:
                best = access
        if not found:
            return ColumnAccess.HIDDEN
        return best

    def may_access_table(self, groups: list[str], schema: str, table: str) -> bool:
        return self.table_access_mode(groups, schema, table) != TableAccessMode.DENIED

    def min_group_size_for(self, schema: str, table: str) -> int:
        for exp in self.workspace.exposures:
            if exp.schema_name == schema and exp.table == table and exp.min_group_size is not None:
                return max(1, int(exp.min_group_size))
        return max(1, int(self.workspace.min_aggregation_group_size or 5))
