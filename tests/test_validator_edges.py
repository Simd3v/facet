# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from facet_core.sql.aggregate_guard import check_aggregate_only_sql
from facet_core.sql.validator import validate_sql


def test_validator_rejects_writes_and_dangerous_functions() -> None:
    assert validate_sql("").ok is False
    assert validate_sql("SELECT 1; SELECT 2").ok is False
    assert validate_sql("DELETE FROM customers").ok is False
    assert validate_sql("INSERT INTO customers(id) VALUES (1)").ok is False
    assert validate_sql("UPDATE customers SET name='x'").ok is False
    assert validate_sql("SELECT pg_sleep(1)").ok is False
    assert validate_sql("SELECT current_setting('facet.region')").ok is False
    assert validate_sql("SET role facet_admin").ok is False
    assert validate_sql("BEGIN").ok is False
    ok = validate_sql("SELECT id FROM customers WHERE region = 'eu'")
    assert ok.ok is True


def test_aggregate_guard_basic_paths() -> None:
    tables = {"public.customers"}
    star = check_aggregate_only_sql(
        "SELECT * FROM customers",
        aggregate_only_tables=tables,
    )
    assert star.ok is False

    good = check_aggregate_only_sql(
        "SELECT region, COUNT(*) FROM customers GROUP BY region",
        aggregate_only_tables=tables,
    )
    assert good.ok is True

    forbidden = check_aggregate_only_sql(
        "SELECT region, string_agg(name, ',') FROM customers GROUP BY region",
        aggregate_only_tables=tables,
    )
    assert forbidden.ok is False

    empty = check_aggregate_only_sql("", aggregate_only_tables=tables)
    assert empty.ok is False


def test_mask_text_is_only_allowed_for_facet_rewritten_sql() -> None:
    sql = "SELECT facet_secure.mask_text(name) FROM customers"
    assert validate_sql(sql).ok is False
    internal = validate_sql(sql, internal=True)
    assert internal.ok is True
    assert internal.referenced_relations == ["public.customers"]
