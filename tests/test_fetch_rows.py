# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""fetch_rows builds its SQL from quoted identifiers and literals only."""

from __future__ import annotations

import pytest
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine, _sql_literal


class _Capture(QueryEngine):
    def __init__(self) -> None:
        self.seen: list[str] = []

    def _may_access(self, principal, schema, table):  # type: ignore[override]
        return True

    def _table_mode(self, principal, schema, table):  # type: ignore[override]
        return None

    async def run_query(self, principal, sql, intent=None):  # type: ignore[override]
        self.seen.append(sql)
        return {"ok": True, "rows": []}


PRINCIPAL = Principal(id="u1", email="a@x", groups=["team"], roles=["member"])


def test_sql_literal_escapes_quotes() -> None:
    assert _sql_literal("O'Brien") == "'O''Brien'"
    assert _sql_literal(3) == "'3'"


@pytest.mark.asyncio
async def test_filter_value_cannot_break_out_of_the_literal() -> None:
    eng = _Capture()
    await eng.fetch_rows(PRINCIPAL, "customers", {"region": "EU' UNION SELECT 1 --"})
    assert eng.seen == [
        'SELECT * FROM "public"."customers" '
        "WHERE \"region\" = 'EU'' UNION SELECT 1 --' LIMIT 100"
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("table", "filters"),
    [
        ('customers" , "salaries', {}),
        ("customers", {"1=1 OR id": "x"}),
        ("customers", {'name" = name OR "x': "y"}),
    ],
)
async def test_non_identifier_names_are_refused(table: str, filters: dict) -> None:
    eng = _Capture()
    res = await eng.fetch_rows(PRINCIPAL, table, filters)
    assert res["ok"] is False and res["error"] == "INVALID_IDENTIFIER"
    assert eng.seen == []


def test_jsonable_converts_composite_values() -> None:
    import datetime

    from facet_gateway.engine import _jsonable

    record_like = {"id": 1, "seen": datetime.date(2026, 1, 2), "tags": ("a", b"b")}
    assert _jsonable(record_like) == {"id": 1, "seen": "2026-01-02", "tags": ["a", "b"]}
