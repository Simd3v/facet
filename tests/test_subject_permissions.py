# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Permissions are per group/subject, not intrinsic to the database."""

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, demo=True)


@pytest.mark.asyncio
async def test_share_with_ops_not_finance(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        subjects = await client.get("/access/subjects", headers=headers)
        assert subjects.status_code == 200
        names = {g["id"] for g in subjects.json()["groups"]}
        # Demo bundle seeds example data groups; workspace_admins is a reserved UI subject.
        assert {"ops", "finance"} <= names
        assert "everyone" not in names
        assert "workspace_admins" not in names

        tables = await client.get("/tables?group=ops", headers=headers)
        assert tables.status_code == 200
        rows = tables.json()["tables"]
        assert rows
        # employees starts unshared with data groups in the demo bundle
        target = next(t for t in rows if t["table"] == "employees")

        before_ops = await client.get("/tables?group=ops", headers=headers)
        before_finance = await client.get("/tables?group=finance", headers=headers)
        assert next(t for t in before_ops.json()["tables"] if t["table"] == "employees")["shared"] is False
        assert (
            next(t for t in before_finance.json()["tables"] if t["table"] == "employees")["shared"]
            is False
        )

        share = await client.post(
            "/tables/expose",
            headers=headers,
            json={
                "schema_name": target["schema_name"],
                "table": target["table"],
                "exposed": True,
                "group": "ops",
            },
        )
        assert share.status_code == 200
        assert share.json()["group"] == "ops"

        ops_view = await client.get("/tables?group=ops", headers=headers)
        finance_view = await client.get("/tables?group=finance", headers=headers)
        ops_emp = next(t for t in ops_view.json()["tables"] if t["table"] == "employees")
        finance_emp = next(t for t in finance_view.json()["tables"] if t["table"] == "employees")
        assert ops_emp["shared"] is True
        assert finance_emp["shared"] is False

        col = next(c["column"] for c in ops_emp["columns"] if c["column"] == "salary")
        mask = await client.post(
            "/tables/column-access",
            headers=headers,
            json={
                "schema_name": target["schema_name"],
                "table": target["table"],
                "column": col,
                "access": "hidden",
                "group": "ops",
            },
        )
        assert mask.status_code == 200
        assert mask.json()["group"] == "ops"

        ops_after = await client.get("/tables?group=ops", headers=headers)
        salary = next(
            c
            for c in next(t for t in ops_after.json()["tables"] if t["table"] == "employees")[
                "columns"
            ]
            if c["column"] == "salary"
        )
        assert salary["access"] == "hidden"

        # finance still has no share; setting columns for finance without share fails
        denied = await client.post(
            "/tables/column-access",
            headers=headers,
            json={
                "schema_name": target["schema_name"],
                "table": target["table"],
                "column": col,
                "access": "visible",
                "group": "finance",
            },
        )
        assert denied.status_code == 400
