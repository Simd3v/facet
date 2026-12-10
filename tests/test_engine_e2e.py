# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_gateway.engine import QueryEngine
from facet_server.demo.data import DEMO_ROWS, demo_bundle
from facet_server.store.memory import MemoryStore


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore(demo=True)


@pytest.mark.asyncio
async def test_run_query_masks_personal_email(store: MemoryStore) -> None:
    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    # finance group masks email via sensitivity defaults.
    principal.roles = ["member"]
    principal.groups = ["finance"]
    principal.attributes = {"region": "eu"}
    result = await engine.run_query(
        principal, "SELECT id, email, name FROM customers", intent="list customers"
    )
    assert result["ok"]
    assert result["row_count"] > 0
    # emails should be masked tokens for finance
    for row in result["rows"]:
        if "email" in row:
            assert str(row["email"]).startswith("tok_") or row["email"] == "***"
    policy = result.get("column_policy") or {}
    masked_cols = {e["column"] for e in policy.get("masked") or []}
    assert "email" in masked_cols


@pytest.mark.asyncio
async def test_run_query_reports_excluded_columns(store: MemoryStore) -> None:
    from facet_core.policy.model import ColumnAccess, GroupPolicy

    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    # Add analysts with name excluded on customers
    store.bundle.workspace.matrix.groups.append(
        GroupPolicy(
            group="analysts",
            tables={"public.customers": True},
            columns={"public.customers.name": ColumnAccess.HIDDEN},
        )
    )
    principal = store.principal_from_user("admin")
    assert principal
    principal.roles = ["member"]
    principal.groups = ["analysts"]
    result = await engine.run_query(
        principal, "SELECT id, name, region FROM customers", intent="analyst peek"
    )
    assert result["ok"]
    assert result["row_count"] > 0
    for row in result["rows"]:
        assert "name" not in row
        assert "region" in row
    excluded = (result.get("column_policy") or {}).get("excluded") or []
    assert any(e["column"] == "name" for e in excluded)
    assert any("excluded" in (n or "") for n in (result.get("notes") or []))


@pytest.mark.asyncio
async def test_blocked_write_is_audited(store: MemoryStore) -> None:
    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    result = await engine.run_query(principal, "DELETE FROM customers", intent="bad")
    assert not result["ok"]
    assert store.audit_log
    assert store.audit_log[-1]["verdict"] == "blocked"


@pytest.mark.asyncio
async def test_unexposed_employees_denied(store: MemoryStore) -> None:
    engine = QueryEngine(demo_bundle(), audit=store, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    # employees not exposed by default - still in bundle exposures with exposed=False
    # admins matrix allows table but exposure gate: may_access uses matrix only;
    # list_tables filters exposed. Direct query on unexposed should still check matrix.
    # Opt-in: deny if not exposed - enforce in engine via exposed_tables
    result = await engine.list_tables(principal)
    names = {t["table"] for t in result}
    assert "public.employees" not in names


@pytest.mark.asyncio
async def test_certified_tool_badge() -> None:
    from facet_gateway.mcp.server import McpGateway
    from facet_server.store.memory import MemoryStore

    store = MemoryStore(demo=True)
    engine = QueryEngine(store.bundle, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    mcp = McpGateway(engine, principal)
    tools = {t["name"] for t in mcp.list_tools()}
    assert "certified_late_by_carrier" in tools
    out = await mcp.call_tool("certified_late_by_carrier", {"region": "eu"})
    assert out.get("certified") is True
    assert out.get("certified_by") == "admin"


@pytest.mark.asyncio
async def test_excluded_column_cannot_leave_under_an_alias(store: MemoryStore) -> None:
    from facet_core.policy.model import ColumnAccess, GroupPolicy

    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    store.bundle.workspace.matrix.groups.append(
        GroupPolicy(
            group="analysts",
            tables={"public.customers": True},
            columns={"public.customers.name": ColumnAccess.HIDDEN},
        )
    )
    principal = store.principal_from_user("admin")
    assert principal
    principal.roles = ["member"]
    principal.groups = ["analysts"]
    for sql in (
        "SELECT name AS n FROM customers",
        "SELECT upper(name) FROM customers",
        "SELECT c::text FROM customers c",
        "SELECT id FROM customers WHERE name = 'x'",
    ):
        result = await engine.run_query(principal, sql)
        assert not result["ok"], sql


@pytest.mark.asyncio
async def test_without_a_database_queries_say_so() -> None:
    from facet_core.policy.model import ConfigBundle, WorkspaceConfig
    from facet_ext.interfaces import Principal

    engine = QueryEngine(ConfigBundle(workspace=WorkspaceConfig()), require_database=True)
    out = await engine.run_query(
        Principal(id="u", email="u@x", groups=["team"], roles=["member"]), "SELECT 1 AS x"
    )
    assert out["ok"] is False and out["error"] == "NO_DATABASE"
