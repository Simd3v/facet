# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Complex SQL: every joined table must be allowed; join depth is budgeted."""

from __future__ import annotations

import pytest
from facet_core.policy.model import (
    AccessMatrix,
    ConfigBundle,
    GroupPolicy,
    TableExposure,
    WorkspaceConfig,
)
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine


def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            exposures=[
                TableExposure(schema_name="public", table="customers", exposed=True, columns=[]),
                TableExposure(schema_name="public", table="shipments", exposed=True, columns=[]),
                TableExposure(schema_name="public", table="employees", exposed=True, columns=[]),
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="ops",
                        tables={"public.customers": True, "public.shipments": True},
                        columns={},
                        budgets={"max_join_depth": 1, "rows_per_query": 100},
                    )
                ]
            ),
        )
    )


@pytest.mark.asyncio
async def test_join_allowed_when_both_tables_shared() -> None:
    engine = QueryEngine(_bundle(), demo_db={"customers": [{"id": 1}], "shipments": [{"id": 1}]})
    principal = Principal(id="u1", email="ops@x", groups=["ops"], roles=["member"])
    res = await engine.run_query(
        principal,
        "SELECT c.id FROM customers c JOIN shipments s ON s.customer_id = c.id",
        intent="join-ok",
    )
    assert res["ok"] is True


@pytest.mark.asyncio
async def test_join_blocked_when_one_table_not_shared() -> None:
    engine = QueryEngine(_bundle(), demo_db={})
    principal = Principal(id="u1", email="ops@x", groups=["ops"], roles=["member"])
    res = await engine.run_query(
        principal,
        "SELECT c.id FROM customers c JOIN employees e ON e.id = c.id",
        intent="join-denied",
    )
    assert res["ok"] is False
    assert res["error"] == "TABLE_DENIED"
    assert "employees" in res["message"]


@pytest.mark.asyncio
async def test_join_depth_budget() -> None:
    from facet_core.sql.validator import validate_sql

    parsed = validate_sql(
        "SELECT c.id FROM customers c "
        "JOIN shipments s ON s.customer_id = c.id "
        "JOIN customers c2 ON c2.id = c.id"
    )
    assert parsed.ok
    assert parsed.join_count >= 2

    engine = QueryEngine(_bundle(), demo_db={"customers": [{"id": 1}], "shipments": [{"id": 1}]})
    principal = Principal(id="u1", email="ops@x", groups=["ops"], roles=["member"])
    # 2 JOINs => depth 2 > budget 1
    res = await engine.run_query(
        principal,
        "SELECT c.id FROM customers c "
        "JOIN shipments s ON s.customer_id = c.id "
        "JOIN customers c2 ON c2.id = c.id",
        intent="join-depth",
    )
    assert res["ok"] is False
    assert res["error"] == "JOIN_DEPTH"
