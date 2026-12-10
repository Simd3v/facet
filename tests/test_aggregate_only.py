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
    compact = out.lower().replace(" ", "")
    assert "havingcount(*)>=5" in compact
    assert "orderby" in compact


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
    rewritten = (res.get("rewritten_sql") or "").lower().replace(" ", "")
    assert "count(distinct" in rewritten and ">=5" in rewritten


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


def test_guard_blocks_join_duplication_on_filters_and_union_all() -> None:
    tables = {"public.orders"}
    blocked = (
        "SELECT id, SUM(amount) / 5 FROM orders CROSS JOIN generate_series(1, 5) g GROUP BY id",
        "SELECT id, SUM(amount) / 5 FROM orders, generate_series(1, 5) g GROUP BY id",
        "SELECT id, SUM(amount) / 5 FROM orders CROSS JOIN (VALUES (1),(2),(3),(4),(5)) g(x) GROUP BY id",
        "SELECT SUM(o.amount) FROM orders o JOIN customers c ON o.id = 3",
        "SELECT SUM(o.amount) FROM orders o JOIN customers c ON o.customer_id = c.id AND o.id = 3",
        "SELECT SUM(o.amount) FROM orders o JOIN customers c ON o.customer_id = c.id OR o.id = 3",
        "SELECT SUM(amount) FROM orders UNION ALL SELECT SUM(amount) FROM orders",
        "SELECT id, SUM(amount) / 5 FROM (SELECT id, amount FROM orders UNION ALL SELECT id, amount FROM orders) u GROUP BY id",
        "WITH u AS (SELECT id, SUM(amount) s FROM orders GROUP BY id UNION ALL SELECT id, SUM(amount) s FROM orders GROUP BY id) SELECT id, SUM(s) FROM u GROUP BY id",
    )
    for sql in blocked:
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is False, sql
        assert res.reason == "AGGREGATE_ONLY"

    # Even a column equi-join is refused: duplicating rows through a join weights one row.
    join = check_aggregate_only_sql(
        "SELECT c.region, SUM(o.amount) FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY c.region",
        aggregate_only_tables=tables,
    )
    assert join.ok is False


def test_inject_min_group_size_counts_distinct_protected_rows() -> None:
    out = inject_min_group_size(
        "SELECT o.id, SUM(o.amount) / 5 FROM orders o CROSS JOIN customers c GROUP BY o.id",
        5,
        aggregate_only_tables={"public.orders"},
    )
    compact = out.lower().replace(" ", "")
    assert "count(distinct" in compact
    assert "cast(oaspg_catalog.text)" in compact
    assert ">=5" in compact

    cte_out = inject_min_group_size(
        "WITH t AS (SELECT id, SUM(amount) s FROM orders GROUP BY id) SELECT SUM(s) FROM t",
        5,
        aggregate_only_tables={"public.orders"},
    )
    assert cte_out.lower().count("count(distinct") == 1


def test_guard_blocks_computed_aggregate_arguments_and_group_by_exprs() -> None:
    tables = {"public.orders"}
    blocked = (
        "SELECT SUM(amount * (id = 3)::int) FROM orders",
        "SELECT SUM(amount * 100 * power(10::numeric, 8 * (id - 1))) FROM orders",
        "SELECT AVG(amount + id) FROM orders",
        "SELECT COUNT(NULLIF(id, 3)) FROM orders",
        "SELECT COUNT((id = 3)::int) FROM orders",
        "SELECT SUM(amount) FROM orders GROUP BY (id = 3)",
        "SELECT SUM(amount) FROM orders GROUP BY CASE WHEN id = 3 THEN 1 ELSE 0 END",
    )
    for sql in blocked:
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is False, sql
        assert res.reason == "AGGREGATE_ONLY"

    allowed = (
        "SELECT COUNT(*) FROM orders",
        "SELECT COUNT(1) FROM orders",
        "SELECT COUNT(id) FROM orders",
        "SELECT SUM(amount) FROM orders",
        "SELECT AVG(amount) FROM orders",
        "SELECT status, COUNT(*), SUM(amount) FROM orders GROUP BY status",
    )
    for sql in allowed:
        res = check_aggregate_only_sql(sql, aggregate_only_tables=tables)
        assert res.ok is True, sql


CANONICAL_BLOCKED = (
    "SELECT sum(l.x) FROM orders o CROSS JOIN LATERAL (SELECT o.amount * (o.id = 3)::int AS x) l",
    "SELECT sum(amount * (id = 3)::int) FROM orders",
    "SELECT sum(o.amount) FROM orders o, generate_series(1, 1000) g WHERE o.customer_id = 2",
    "WITH x AS (SELECT * FROM orders) SELECT sum(amount) FROM x",
    "SELECT (SELECT sum(amount) FROM orders) AS s FROM customers",
    "SELECT count(*) FROM customers WHERE EXISTS (SELECT 1 FROM orders WHERE amount > 900)",
    "SELECT sum(amount) FILTER (WHERE id = 3) FROM orders",
    "SELECT sum(CASE WHEN id = 3 THEN amount ELSE 0 END) FROM orders",
    "SELECT amount FROM orders",
    "SELECT * FROM orders",
    "SELECT count(*) FROM orders WHERE amount > 989",
    "SELECT sum(amount) FROM orders WHERE id <> 3",
    "SELECT max(amount) FROM orders",
    "SELECT string_agg(status, ',') FROM orders",
    "SELECT sum(amount) OVER () FROM orders",
    "SELECT sum(amount) FROM orders UNION ALL SELECT 1",
    "SELECT sum(amount) FROM (SELECT * FROM orders) t",
    "SELECT sum(amount) FROM ONLY orders",
    "SELECT sum(x) FROM orders AS o(x)",
    "SELECT status, sum(amount) FROM orders GROUP BY status HAVING sum(amount * (id = 3)::int) > 0",
    "SELECT status, sum(amount) FROM orders GROUP BY status HAVING status = 'paid'",
    "SELECT status, sum(amount) FROM orders GROUP BY status ORDER BY max(id)",
    "SELECT status, sum(amount) FROM orders GROUP BY status ORDER BY id",
    "SELECT status, sum(amount) FROM orders GROUP BY ROLLUP(status)",
    "SELECT status, sum(amount) FROM orders GROUP BY lower(status)",
    "SELECT status, sum(amount) FROM orders GROUP BY 2",
    "SELECT sum(amount) FROM orders LIMIT (SELECT 1)",
    "SELECT DISTINCT status FROM orders",
    "SELECT status, sum(amount) FROM orders WHERE lower(status) = 'paid' GROUP BY status",
    "SELECT status, sum(amount) FROM orders WHERE status = (SELECT 'paid') GROUP BY status",
    "SELECT status, sum(amount) FROM orders WHERE amount IS NULL GROUP BY status",
    "SELECT status, sum(amount) FROM orders WHERE status ~ 'p' GROUP BY status",
    "SELECT sum(pg_catalog.int4(amount)) FROM orders",
    "SELECT round(amount) FROM orders",
    "SELECT sum(amount) || 'x' FROM orders",
    "SELECT sum(DISTINCT amount) FROM orders",
    "SELECT sum(amount ORDER BY id) FROM orders",
    "SELECT sum(*) FROM orders",
    "SELECT sum(amount, id) FROM orders",
    "SELECT o.status FROM orders o",
    "SELECT sum(other.amount) FROM orders o",
    "SELECT count(*) FROM customers c JOIN orders o ON o.customer_id = c.id",
    "SELECT sum(amount) FROM orders FOR UPDATE",
    "SELECT 1 FROM orders",
)

CANONICAL_ALLOWED = (
    "SELECT sum(amount) FROM orders",
    "SELECT count(*) FROM orders;",
    "SELECT status, count(*), sum(amount), avg(amount) FROM orders GROUP BY status",
    "SELECT o.status, round(avg(o.amount), 2) AS a FROM public.orders o GROUP BY o.status "
    "ORDER BY 2 DESC LIMIT 10 OFFSET 0",
    "SELECT status, sum(amount)::numeric / nullif(count(*), 0) AS mean FROM orders "
    "WHERE status IN ('paid', 'refunded') GROUP BY 1 HAVING count(*) > 1 ORDER BY status",
    "SELECT status, coalesce(sum(amount), 0) AS a FROM orders WHERE status LIKE 'p%' "
    "AND status IS NOT NULL OR status BETWEEN 'a' AND 'b' GROUP BY status ORDER BY a",
    "SELECT count(DISTINCT customer_id) FROM orders",
    "SELECT public.orders.status, count(1) FROM public.orders GROUP BY public.orders.status",
    "SELECT status FROM orders GROUP BY status",
    "SELECT count(*) FROM customers",
)


@pytest.mark.parametrize("sql", CANONICAL_BLOCKED)
def test_canonical_shape_blocks(sql: str) -> None:
    res = check_aggregate_only_sql(sql, aggregate_only_tables={"public.orders"})
    assert res.ok is False, sql
    assert res.reason == "AGGREGATE_ONLY"
    assert res.plain_reason


@pytest.mark.parametrize("sql", CANONICAL_ALLOWED)
def test_canonical_shape_allows(sql: str) -> None:
    res = check_aggregate_only_sql(sql, aggregate_only_tables={"public.orders"})
    assert res.ok is True, f"{sql}: {res.plain_reason}"


def test_guard_rejects_parse_errors_and_non_selects() -> None:
    tables = {"public.orders"}
    assert check_aggregate_only_sql("", aggregate_only_tables=tables).reason == "EMPTY"
    assert check_aggregate_only_sql("SELEC", aggregate_only_tables=tables).reason == "PARSE_ERROR"
    assert (
        check_aggregate_only_sql("SELECT 1; SELECT 2", aggregate_only_tables=tables).reason
        == "MULTI_STATEMENT"
    )
    assert (
        check_aggregate_only_sql("DELETE FROM orders", aggregate_only_tables=tables).reason
        == "NOT_SELECT"
    )
    assert check_aggregate_only_sql("SELECT 1", aggregate_only_tables=set()).ok is True
