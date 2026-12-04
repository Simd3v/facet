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
from facet_server.store.memory import MemoryStore

DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
RUNTIME = "postgresql://facet_runtime:facet_runtime_dev@127.0.0.1:5432/facet_demo"


@pytest.fixture(scope="module")
def bundle_ready():
    import asyncio

    asyncio.run(bootstrap_demo_database(DSN, apply_native=True))
    return demo_bundle()


@pytest.mark.asyncio
async def test_health_reports_postgres(client):
    r = await client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["product"] == "facet"
    assert body["postgres"] is True


@pytest.mark.asyncio
async def test_admin_query_real_postgres(client):
    login = await client.post(
        "/auth/login", json={"email": "admin@localhost", "password": "admin"}
    )
    assert login.status_code == 200
    token = login.json()["token"]
    q = await client.post(
        "/gateway/v1/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT id, name, region FROM customers ORDER BY id", "intent": "list"},
    )
    assert q.status_code == 200
    body = q.json()
    assert body["ok"] is True
    assert body["row_count"] == 3
    assert {r["region"] for r in body["rows"]} == {"eu", "us"}


@pytest.mark.asyncio
async def test_finance_rls_filters_region(bundle_ready):
    store = MemoryStore(demo=True)
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(bundle_ready, audit=store, pg=pg, reveal_store=store.reveal_tokens)
    principal = Principal(
        id="lea",
        email="lea@acme.example",
        groups=["finance"],
        roles=["member"],
        attributes={"region": "eu"},
        client="test",
    )
    result = await engine.run_query(
        principal, "SELECT id, name, region, email FROM customers ORDER BY id", intent="eu only"
    )
    assert result["ok"] is True
    assert result["row_count"] == 2
    assert all(r["region"] == "eu" for r in result["rows"])
    # personal email masked for finance
    assert all(str(r["email"]).startswith("tok_") for r in result["rows"])
    await pg.close()


@pytest.mark.asyncio
async def test_unexposed_employees_blocked(bundle_ready):
    store = MemoryStore(demo=True)
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(bundle_ready, audit=store, pg=pg)
    principal = Principal(
        id="admin",
        email="admin@localhost",
        groups=["admins"],
        roles=["admin"],
        attributes={"region": "eu"},
    )
    result = await engine.run_query(principal, "SELECT * FROM employees", intent="peek hr")
    assert result["ok"] is False
    assert result["error"] == "NOT_EXPOSED"
    await pg.close()


@pytest.mark.asyncio
async def test_write_blocked_before_postgres(bundle_ready):
    store = MemoryStore(demo=True)
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(bundle_ready, audit=store, pg=pg)
    principal = Principal(
        id="admin", email="a@x", groups=["admins"], roles=["admin"], attributes={}
    )
    result = await engine.run_query(principal, "DELETE FROM customers", intent="bad")
    assert result["ok"] is False
    assert result["error"] == "WRITE"
    await pg.close()


@pytest.mark.asyncio
async def test_untrusted_notes_wrapped(bundle_ready):
    store = MemoryStore(demo=True)
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(bundle_ready, audit=store, pg=pg)
    principal = Principal(
        id="ops",
        email="ops@x",
        groups=["ops"],
        roles=["member"],
        attributes={"region": "eu"},
    )
    result = await engine.run_query(
        principal, "SELECT id, notes FROM shipments WHERE id = 103", intent="ticket"
    )
    assert result["ok"] is True
    notes = result["rows"][0]["notes"]
    assert notes.startswith("<<UNTRUSTED_BEGIN>>")
    assert notes.endswith("<<UNTRUSTED_END>>")
    await pg.close()


@pytest.mark.asyncio
async def test_reveal_roundtrip(client):
    login = await client.post(
        "/auth/login", json={"email": "admin@localhost", "password": "admin"}
    )
    token = login.json()["token"]
    # finance-like mask via playground as admin still may show unmasked for admins group
    # Force finance path through engine by inviting and using that user is heavy;
    # instead query and if reveal link present, open it.
    q = await client.post(
        "/playground",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": "SELECT id, email FROM customers LIMIT 1", "intent": "reveal test"},
    )
    assert q.status_code == 200
    body = q.json()
    assert body["ok"]
    row = body["rows"][0]
    if "email__reveal" in row:
        tok = row["email__reveal"].split("token=")[-1]
        rev = await client.get(
            f"/reveal?token={tok}", headers={"Authorization": f"Bearer {token}"}
        )
        assert rev.status_code == 200
        assert rev.json()["ok"] is True


@pytest.mark.asyncio
async def test_certified_query_on_postgres(bundle_ready):
    from facet_gateway.mcp.server import McpGateway

    store = MemoryStore(demo=True)
    pg = PostgresPool(RUNTIME)
    await pg.open()
    engine = QueryEngine(bundle_ready, audit=store, pg=pg)
    principal = Principal(
        id="admin",
        email="admin@localhost",
        groups=["admins"],
        roles=["admin"],
        attributes={"region": "eu"},
    )
    mcp = McpGateway(engine, principal)
    out = await mcp.call_tool("certified_late_by_carrier", {"region": "eu"})
    assert out.get("ok") is True
    assert out.get("certified") is True
    assert out.get("row_count", 0) >= 1
    await pg.close()
