# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""SELECT * must expand to granted columns; admin AI sees shared tables."""

from __future__ import annotations

import pytest
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    Sensitivity,
    TableExposure,
    WorkspaceConfig,
)
from facet_core.sql.star_expand import expand_select_star
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine
from facet_server.api.app import create_app
from facet_server.demo.data import DEMO_ROWS
from facet_server.store.memory import MemoryStore
from httpx import ASGITransport, AsyncClient


def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="customers",
                    exposed=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column="name", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="email", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="card_last4", sensitivity=Sensitivity.FINANCIAL),
                    ],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="team",
                        tables={"public.customers": True},
                        columns={
                            "public.customers.email": ColumnAccess.MASKED,
                            "public.customers.card_last4": ColumnAccess.HIDDEN,
                        },
                    )
                ]
            ),
        )
    )


def test_expand_select_star_omits_hidden_columns() -> None:
    principal = Principal(id="m", groups=["team"], roles=["member"])
    sql, changed = expand_select_star("SELECT * FROM customers ORDER BY id", _bundle(), principal)
    assert changed is True
    assert "card_last4" not in sql
    assert "id" in sql.lower()
    assert "email" in sql.lower()


def test_expand_leaves_count_star() -> None:
    principal = Principal(id="m", groups=["team"], roles=["member"])
    sql, changed = expand_select_star("SELECT COUNT(*) FROM customers", _bundle(), principal)
    assert changed is False
    assert "COUNT(*)" in sql.upper().replace(" ", "")


@pytest.mark.asyncio
async def test_select_star_runs_after_hidden_column() -> None:
    store = MemoryStore(demo=True)
    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    principal.roles = ["member"]
    principal.groups = ["finance"]
    result = await engine.run_query(principal, "SELECT * FROM customers", intent="star")
    assert result["ok"] is True
    assert result["row_count"] > 0
    assert "id" in result["rows"][0]


@pytest.mark.asyncio
async def test_admin_ai_masks_personal_by_default() -> None:
    from facet_server.demo.data import DEMO_ROWS, demo_bundle

    store = MemoryStore(demo=True)
    engine = QueryEngine(demo_bundle(), audit=store, demo_db=DEMO_ROWS)
    principal = store.principal_from_user("admin")
    assert principal
    principal.client = "claude-code"
    result = await engine.run_query(
        principal, "SELECT id, name, email FROM customers", intent="admin peek"
    )
    assert result["ok"] is True
    assert result["rows"]
    assert str(result["rows"][0]["email"]).startswith("tok_")
    assert str(result["rows"][0]["name"]).startswith("tok_")


@pytest.mark.asyncio
async def test_allow_email_returns_real_value() -> None:
    from facet_core.policy.model import ColumnAccess

    store = MemoryStore(demo=True)
    engine = QueryEngine(store.bundle, audit=store, demo_db=DEMO_ROWS)
    for group in store.bundle.workspace.matrix.groups:
        if group.group == "ops":
            group.columns["public.customers.email"] = ColumnAccess.VISIBLE
            group.tables["public.customers"] = True
    principal = store.principal_from_user("admin")
    assert principal
    principal.roles = ["member"]
    principal.groups = ["ops"]
    principal.client = "claude-code"
    result = await engine.run_query(
        principal, "SELECT email FROM customers", intent="allowed email"
    )
    assert result["ok"] is True
    emails = {row["email"] for row in result["rows"]}
    assert "buyer@acme.example" in emails
    assert all(not str(v).startswith("[email]") for v in emails)


@pytest.mark.asyncio
async def test_admin_list_tables_after_group_share(tmp_path) -> None:
    app = create_app(tmp_path, demo=False)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        created = await client.post("/access/groups", headers=headers, json={"name": "team"})
        assert created.status_code == 200
        # Non-demo catalog starts empty; seed one exposed candidate via expose append path.
        share = await client.post(
            "/tables/expose",
            headers=headers,
            json={
                "schema_name": "public",
                "table": "customers",
                "exposed": True,
                "group": "team",
            },
        )
        assert share.status_code == 200
        me = await client.get("/me", headers=headers)
        assert me.status_code == 200
        assert "public.customers" in me.json()["access_summary"]["tables"]
        tables = await client.get("/tables?group=team", headers=headers)
        row = next(t for t in tables.json()["tables"] if t["table"] == "customers")
        assert row["shared"] is True
        assert row["exposed"] is True
        admin_tables = await client.get("/tables", headers=headers)
        admin_row = next(t for t in admin_tables.json()["tables"] if t["table"] == "customers")
        assert admin_row["shared"] is True
        assert admin_row["in_catalog"] is True

        onboard = await client.put(
            "/onboarding",
            headers=headers,
            json={"step": 2, "rules_applied": True},
        )
        assert onboard.status_code == 200
        assert onboard.json()["step"] == 2
        assert onboard.json()["rules_applied"] is True
        got = await client.get("/onboarding", headers=headers)
        assert got.json()["step"] == 2
