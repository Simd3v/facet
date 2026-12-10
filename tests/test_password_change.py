# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, demo=False)


@pytest.mark.asyncio
async def test_invite_requires_password_change_before_using_api(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        admin = login.json()["token"]
        headers = {"Authorization": f"Bearer {admin}"}

        group = await client.post("/access/groups", headers=headers, json={"name": "ops"})
        assert group.status_code == 200

        invited = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "newhire@localhost", "roles": ["member"], "groups": ["ops"]},
        )
        assert invited.status_code == 200, invited.text
        temp = invited.json()["temporary_password"]
        assert invited.json()["must_change_password"] is True

        member_login = await client.post(
            "/auth/login", json={"email": "newhire@localhost", "password": temp}
        )
        assert member_login.status_code == 200
        assert member_login.json()["must_change_password"] is True
        member = member_login.json()["token"]
        member_headers = {"Authorization": f"Bearer {member}"}

        blocked = await client.get("/tables", headers=member_headers)
        assert blocked.status_code == 403
        assert blocked.json()["code"] == "password_change_required"

        me = await client.get("/me", headers=member_headers)
        assert me.status_code == 200
        assert me.json()["must_change_password"] is True

        changed = await client.post(
            "/auth/change-password",
            headers=member_headers,
            json={"current_password": temp, "new_password": "secure-pass-1"},
        )
        assert changed.status_code == 200, changed.text
        fresh = changed.json().get("token")
        assert fresh
        stale = await client.get("/tables", headers=member_headers)
        assert stale.status_code == 401
        member_headers = {"Authorization": f"Bearer {fresh}"}

        ok = await client.get("/tables", headers=member_headers)
        assert ok.status_code == 200
        me2 = await client.get("/me", headers=member_headers)
        assert me2.json()["must_change_password"] is False


@pytest.mark.asyncio
async def test_invite_does_not_overwrite_existing_user(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        admin = login.json()["token"]
        headers = {"Authorization": f"Bearer {admin}"}
        await client.post("/access/groups", headers=headers, json={"name": "ops"})

        first = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "alex@localhost", "roles": ["member"], "groups": ["ops"]},
        )
        assert first.status_code == 200, first.text
        dup = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "alex@localhost", "roles": ["member"], "groups": ["ops"]},
        )
        assert dup.status_code == 409

        # Same local-part different domain must not clobber the first account id blindly.
        second = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "alex@example.com", "roles": ["member"], "groups": ["ops"]},
        )
        assert second.status_code == 200, second.text
        assert second.json()["user_id"] != first.json()["user_id"]


@pytest.mark.asyncio
async def test_admin_reset_password_forces_change(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        admin = login.json()["token"]
        headers = {"Authorization": f"Bearer {admin}"}
        await client.post("/access/groups", headers=headers, json={"name": "ops"})
        invited = await client.post(
            "/people/invite",
            headers=headers,
            json={"email": "resetme@localhost", "roles": ["member"], "groups": ["ops"]},
        )
        uid = invited.json()["user_id"]
        temp = invited.json()["temporary_password"]
        member_login = await client.post(
            "/auth/login", json={"email": "resetme@localhost", "password": temp}
        )
        member = member_login.json()["token"]
        await client.post(
            "/auth/change-password",
            headers={"Authorization": f"Bearer {member}"},
            json={"current_password": temp, "new_password": "stable-password-1"},
        )

        reset = await client.post(
            f"/people/{uid}/reset-password",
            headers=headers,
        )
        assert reset.status_code == 200, reset.text
        new_temp = reset.json()["temporary_password"]
        assert new_temp != temp

        old = await client.post(
            "/auth/login",
            json={"email": "resetme@localhost", "password": "stable-password-1"},
        )
        assert old.status_code == 401

        again = await client.post(
            "/auth/login", json={"email": "resetme@localhost", "password": new_temp}
        )
        assert again.status_code == 200
        assert again.json()["must_change_password"] is True
