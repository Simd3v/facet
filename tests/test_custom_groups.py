# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Admins create groups; nothing is predefined on a fresh install."""

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    # Non-demo so matrix starts empty (no ops/finance seed).
    return create_app(tmp_path, demo=False)


@pytest.mark.asyncio
async def test_create_group_appears_in_subjects_and_permissions(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        empty = await client.get("/access/subjects", headers=headers)
        assert empty.status_code == 200
        assert empty.json()["groups"] == []

        created = await client.post(
            "/access/groups", headers=headers, json={"name": "EMEA Sales"}
        )
        assert created.status_code == 200
        assert created.json()["group"] == "emea_sales"

        subjects = await client.get("/access/subjects", headers=headers)
        assert {g["id"] for g in subjects.json()["groups"]} == {"emea_sales"}

        # Sharing without creating the group fails
        denied = await client.post(
            "/tables/expose",
            headers=headers,
            json={
                "schema_name": "public",
                "table": "customers",
                "exposed": True,
                "group": "unknown_team",
            },
        )
        assert denied.status_code == 400

        invite = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "alex@example.com", "roles": ["member"], "groups": ["emea_sales"]},
        )
        assert invite.status_code == 200
        assert invite.json()["groups"] == ["emea_sales"]
