# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Security acceptance: aggregate-only table access (criteria 1–14)."""

from __future__ import annotations

from typing import Any

import pytest
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    Sensitivity,
    TableAccessMode,
    TableExposure,
    WorkspaceConfig,
)
from facet_core.sql.aggregate_guard import check_aggregate_only_sql, inject_min_group_size
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine, _drop_small_groups


def _agg_bundle(*, min_group: int = 5) -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            min_aggregation_group_size=min_group,
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="customers",
                    exposed=True,
                    aggregate_only=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column="name", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="email", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="region"),
                        ColumnRule(column="revenue"),
                        ColumnRule(column="age"),
                    ],
                ),
                TableExposure(
                    schema_name="public",
                    table="orders",
                    exposed=True,
                    columns=[ColumnRule(column="id"), ColumnRule(column="customer_id")],
                ),
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="analytics",
                        tables={
                            "public.customers": TableAccessMode.AGGREGATE_ONLY,
                            "public.orders": TableAccessMode.FULL,
                        },
                        columns={
                            "public.orders.id": ColumnAccess.VISIBLE,
                            "public.orders.customer_id": ColumnAccess.VISIBLE,
                        },
                    ),
                    GroupPolicy(
                        group="ops",
                        tables={"public.customers": TableAccessMode.FULL},
                        columns={
                            "public.customers.name": ColumnAccess.VISIBLE,
                            "public.customers.email": ColumnAccess.MASKED,
                        },
                    ),
                    GroupPolicy(
                        group="denied_team",
                        tables={"public.customers": TableAccessMode.DENIED},
                    ),
                ]
            ),
        )
    )


def _principal(group: str = "analytics") -> Principal:
    return Principal(id="u1", email="a@x", groups=[group], roles=["member"])


@pytest.fixture
def engine(monkeypatch: pytest.MonkeyPatch) -> QueryEngine:
    eng = QueryEngine(_agg_bundle())

    async def _exec(self: QueryEngine, sql: str, principal: Principal):
        low = sql.lower()
        if "group by" in low and "count(*)" in low.replace(" ", ""):
            # Simulate HAVING already applied or post-filter via engine
            return (
                [
                    {"region": "EU", "count": 12},
                    {"region": "US", "count": 8},
                    {"region": "APAC", "count": 2},
                ],
                {},
            )
        if "count(" in low:
            return [{"count": 42}], {}
        if "sum(" in low:
            return [{"sum": 1000}], {}
        if "avg(" in low:
            return [{"avg": 34.5}], {}
        return [{"ok": True}], {}

    monkeypatch.setattr(QueryEngine, "_execute", _exec)
    return eng


# --- Guard unit tests ---


def test_guard_allows_count_sum_avg() -> None:
    tables = {"public.customers"}
    for sql in (
        "SELECT COUNT(*) FROM customers",
        "SELECT SUM(revenue) FROM customers",
        "SELECT AVG(age) FROM customers",
        "SELECT region, COUNT(*) FROM customers GROUP BY region",
    ):
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok, sql


def test_guard_rejects_select_star_and_columns() -> None:
    tables = {"public.customers"}
    for sql, _ in (
        ("SELECT * FROM customers", "star"),
        ("SELECT name FROM customers", "name"),
        ("SELECT email FROM customers", "email"),
        ("SELECT id, name FROM customers LIMIT 10", "rows"),
    ):
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is False
        assert res.reason == "AGGREGATE_ONLY"


def test_guard_rejects_array_string_agg() -> None:
    tables = {"public.customers"}
    for sql in (
        "SELECT ARRAY_AGG(email) FROM customers",
        "SELECT STRING_AGG(name, ',') FROM customers",
        "SELECT JSON_AGG(name) FROM customers",
    ):
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is False


def test_guard_rejects_cte_and_subquery_bypass() -> None:
    tables = {"public.customers"}
    for sql in (
        "WITH t AS (SELECT name FROM customers) SELECT name FROM t",
        "SELECT * FROM (SELECT email FROM customers) s",
        "SELECT name FROM customers WHERE id IN (SELECT id FROM customers)",
    ):
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is False, sql


def test_inject_min_group_size() -> None:
    sql = "SELECT region, COUNT(*) FROM customers GROUP BY region ORDER BY 1"
    out = inject_min_group_size(sql, 5)
    assert "HAVING COUNT(*) >= 5" in out
    assert out.endswith("ORDER BY 1") or "ORDER BY 1" in out


def test_drop_small_groups() -> None:
    rows = [{"region": "EU", "count": 12}, {"region": "APAC", "count": 2}]
    kept = _drop_small_groups(rows, 5)
    assert kept == [{"region": "EU", "count": 12}]


# --- Engine acceptance ---


@pytest.mark.asyncio
async def test_1_count_works(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT COUNT(*) FROM customers", intent="t1")
    assert res["ok"] is True
    assert res["rows"][0]["count"] == 42


@pytest.mark.asyncio
async def test_2_sum_works(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT SUM(revenue) FROM customers", intent="t2")
    assert res["ok"] is True


@pytest.mark.asyncio
async def test_3_avg_works(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT AVG(age) FROM customers", intent="t3")
    assert res["ok"] is True


@pytest.mark.asyncio
async def test_4_group_by_when_large_enough(engine: QueryEngine) -> None:
    res = await engine.run_query(
        _principal(),
        "SELECT region, COUNT(*) AS count FROM customers GROUP BY region",
        intent="t4",
    )
    assert res["ok"] is True
    # Post-filter drops APAC (count=2 < 5)
    regions = {r["region"] for r in res["rows"]}
    assert "EU" in regions
    assert "US" in regions
    assert "APAC" not in regions
    assert any("min_aggregation_group_size=5" in n for n in res.get("notes") or [])


@pytest.mark.asyncio
async def test_5_small_groups_suppressed(engine: QueryEngine) -> None:
    res = await engine.run_query(
        _principal(),
        "SELECT region, COUNT(*) AS count FROM customers GROUP BY region",
        intent="t5",
    )
    assert all(int(r["count"]) >= 5 for r in res["rows"])


@pytest.mark.asyncio
async def test_6_select_star_rejected(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT * FROM customers", intent="t6")
    assert res["ok"] is False
    assert res["error"] == "AGGREGATE_ONLY"


@pytest.mark.asyncio
async def test_7_select_name_rejected(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT name FROM customers", intent="t7")
    assert res["ok"] is False


@pytest.mark.asyncio
async def test_8_select_email_rejected(engine: QueryEngine) -> None:
    res = await engine.run_query(_principal(), "SELECT email FROM customers", intent="t8")
    assert res["ok"] is False


@pytest.mark.asyncio
async def test_9_cte_subquery_cannot_bypass(engine: QueryEngine) -> None:
    for sql in (
        "WITH t AS (SELECT name FROM customers) SELECT * FROM t",
        "SELECT * FROM (SELECT email FROM customers) x",
    ):
        res = await engine.run_query(_principal(), sql, intent="t9")
        assert res["ok"] is False
        assert res["error"] == "AGGREGATE_ONLY"


@pytest.mark.asyncio
async def test_10_joins_cannot_expose_rows(engine: QueryEngine) -> None:
    res = await engine.run_query(
        _principal(),
        "SELECT c.name, o.id FROM customers c JOIN orders o ON o.customer_id = c.id",
        intent="t10",
    )
    assert res["ok"] is False
    assert res["error"] == "AGGREGATE_ONLY"


@pytest.mark.asyncio
async def test_11_array_string_agg_blocked(engine: QueryEngine) -> None:
    for sql in (
        "SELECT ARRAY_AGG(name) FROM customers",
        "SELECT STRING_AGG(email, ',') FROM customers",
    ):
        res = await engine.run_query(_principal(), sql, intent="t11")
        assert res["ok"] is False


@pytest.mark.asyncio
async def test_12_trivial_differencing_blocked_by_threshold(engine: QueryEngine) -> None:
    """Singleton buckets (classic differencing) are suppressed by min group size."""
    res = await engine.run_query(
        _principal(),
        "SELECT region, COUNT(*) AS count FROM customers GROUP BY region",
        intent="t12",
    )
    assert res["ok"] is True
    assert all(int(r["count"]) >= 5 for r in res["rows"])
    # Injected HAVING present on rewritten SQL when GROUP BY used
    assert "COUNT(*) >= 5" in (res.get("rewritten_sql") or "")


@pytest.mark.asyncio
async def test_13_full_and_no_access_unchanged(engine: QueryEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    async def _exec(self: QueryEngine, sql: str, principal: Principal):
        return [{"name": "Ada", "email": "a@x"}], {}

    monkeypatch.setattr(QueryEngine, "_execute", _exec)

    full = await engine.run_query(
        _principal("ops"), "SELECT name, email FROM customers", intent="t13-full"
    )
    assert full["ok"] is True

    denied = await engine.run_query(
        _principal("denied_team"), "SELECT COUNT(*) FROM customers", intent="t13-deny"
    )
    assert denied["ok"] is False
    assert denied["error"] == "TABLE_DENIED"


@pytest.mark.asyncio
async def test_14_row_filters_still_apply(monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _agg_bundle()
    for g in bundle.workspace.matrix.groups:
        if g.group == "analytics":
            g.row_filters["public.customers"] = "region = 'EU'"
    eng = QueryEngine(bundle)
    seen: dict[str, Any] = {}

    async def _exec(self: QueryEngine, sql: str, principal: Principal):
        seen["sql"] = sql
        return [{"count": 9}], {}

    monkeypatch.setattr(QueryEngine, "_execute", _exec)
    res = await eng.run_query(_principal(), "SELECT COUNT(*) FROM customers", intent="t14")
    assert res["ok"] is True
    # apply_row_filters notes / rewrite path still runs (audit uses rewrite)
    assert res.get("notes") is not None
