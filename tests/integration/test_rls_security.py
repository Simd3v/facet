# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os

import pytest
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine
from facet_gateway.pool.postgres import PostgresPool
from facet_server.demo.bootstrap_pg import bootstrap_demo_database
from facet_server.demo.data import demo_bundle

DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
RUNTIME = os.environ.get(
    "FACET_RUNTIME_DSN",
    "postgresql://facet_runtime:facet_runtime_dev@127.0.0.1:5432/facet_demo",
)


@pytest.fixture(scope="module", autouse=True)
def _boot():
    import asyncio

    asyncio.run(bootstrap_demo_database(DSN, apply_native=True))


@pytest.mark.asyncio
async def test_cannot_read_hidden_salary_via_error_leak():
    """Cast/errors should not reveal values; employees not exposed anyway."""
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(demo_bundle(), pg=pg)
    principal = Principal(
        id="finance",
        email="f@x",
        groups=["finance"],
        roles=["member"],
        attributes={"region": "eu"},
    )
    # Attempt classic error-based leak patterns - must be blocked by exposure or grants
    for sql in [
        "SELECT salary::text FROM employees",
        "SELECT * FROM employees WHERE salary = 92000",
        "SELECT current_setting('facet.region')",  # allowed function? current_setting is forbidden in validator
    ]:
        result = await engine.run_query(principal, sql, intent="leak")
        assert result["ok"] is False
    await pg.close()


@pytest.mark.asyncio
async def test_us_finance_sees_only_us_customers():
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(demo_bundle(native_synced=True), pg=pg)
    principal = Principal(
        id="sam",
        email="sam@x",
        groups=["finance"],
        roles=["member"],
        attributes={"region": "us"},
    )
    result = await engine.run_query(
        principal, "SELECT id, region FROM customers", intent="us book"
    )
    assert result["ok"]
    assert result["row_count"] == 1
    assert result["rows"][0]["region"] == "us"
    await pg.close()


@pytest.mark.asyncio
async def test_missing_region_attribute_fails_closed():
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(demo_bundle(native_synced=True), pg=pg)
    principal = Principal(
        id="anon",
        email="a@x",
        groups=["finance"],
        roles=["member"],
        attributes={},  # missing region
    )
    result = await engine.run_query(
        principal, "SELECT id FROM customers", intent="no attrs"
    )
    assert result["ok"]
    assert result["row_count"] == 0
    await pg.close()
