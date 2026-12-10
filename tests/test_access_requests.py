# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, demo=True)


async def _login(client: AsyncClient, email: str, password: str) -> str:
    r = await client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["token"]


async def _ensure_group(client: AsyncClient, admin_token: str, name: str = "analysts") -> str:
    headers = {"Authorization": f"Bearer {admin_token}"}
    created = await client.post("/access/groups", headers=headers, json={"name": name})
    if created.status_code == 200:
        return created.json()["group"]
    # Already exists
    subjects = await client.get("/access/subjects", headers=headers)
    assert subjects.status_code == 200
    ids = {g["id"] for g in subjects.json()["groups"]}
    assert name in ids or name.replace(" ", "_").lower() in ids
    return name


async def _invite_member(client: AsyncClient, admin_token: str, email: str) -> str:
    """Invite a member and complete the required password change. Returns final password."""
    group = await _ensure_group(client, admin_token, "analysts")
    r = await client.post(
        "/people/invite",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"email": email, "roles": ["member"], "groups": [group]},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    temp = body["temporary_password"]
    assert temp
    assert temp != "changeme"
    login = await client.post("/auth/login", json={"email": email, "password": temp})
    assert login.status_code == 200, login.text
    assert login.json()["must_change_password"] is True
    token = login.json()["token"]
    final = f"ready-{email.split('@')[0]}-pass1"
    changed = await client.post(
        "/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": temp, "new_password": final},
    )
    assert changed.status_code == 200, changed.text
    return final


@pytest.mark.asyncio
async def test_member_raises_request_notifies_reviewers(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "requester@localhost")
        member_token = await _login(client, "requester@localhost", temp)

        created = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member_token}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "products",
                "requested_table_mode": "aggregate_only",
                "reason": "Need aggregates for Q1",
            },
        )
        assert created.status_code == 200, created.text
        req_id = created.json()["request"]["id"]

        pending = await client.get(
            "/access-requests?status=pending",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert pending.status_code == 200
        assert pending.json()["count"] >= 1
        assert any(r["id"] == req_id for r in pending.json()["requests"])

        member_pending = await client.get(
            "/access-requests?status=pending",
            headers={"Authorization": f"Bearer {member_token}"},
        )
        assert member_pending.status_code == 200
        assert all(r["requester_email"] == "requester@localhost" for r in member_pending.json()["requests"])

        notifs = await client.get(
            "/notifications",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert notifs.status_code == 200
        assert notifs.json()["unread_count"] >= 1
        assert any(n["kind"] == "access_request_raised" for n in notifs.json()["notifications"])


@pytest.mark.asyncio
async def test_member_cannot_decide_request(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "member2@localhost")
        member_token = await _login(client, "member2@localhost", temp)

        created = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member_token}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "customers",
                "requested_table_mode": "full",
                "reason": "Need full access",
            },
        )
        assert created.status_code == 200, created.text
        req_id = created.json()["request"]["id"]

        denied = await client.post(
            f"/access-requests/{req_id}/decide",
            headers={"Authorization": f"Bearer {member_token}"},
            json={"status": "approved"},
        )
        assert denied.status_code == 403


@pytest.mark.asyncio
async def test_admin_approve_notifies_requester(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "member3@localhost")
        member_token = await _login(client, "member3@localhost", temp)

        created = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member_token}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "shipments",
                "requested_table_mode": "full",
                "reason": "Shipping ops",
            },
        )
        req_id = created.json()["request"]["id"]

        decided = await client.post(
            f"/access-requests/{req_id}/decide",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": "approved", "decision_note": "ok for Q1"},
        )
        assert decided.status_code == 200, decided.text
        assert decided.json()["request"]["status"] == "approved"

        notifs = await client.get(
            "/notifications",
            headers={"Authorization": f"Bearer {member_token}"},
        )
        assert notifs.status_code == 200
        assert any(n["kind"] == "access_request_decided" for n in notifs.json()["notifications"])


@pytest.mark.asyncio
async def test_notifications_are_user_scoped(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp_a = await _invite_member(client, admin_token, "alice@localhost")
        temp_b = await _invite_member(client, admin_token, "bob@localhost")
        alice = await _login(client, "alice@localhost", temp_a)
        bob = await _login(client, "bob@localhost", temp_b)

        await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {alice}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "employees",
                "requested_table_mode": "full",
                "reason": "HR report",
            },
        )

        bob_notifs = await client.get(
            "/notifications",
            headers={"Authorization": f"Bearer {bob}"},
        )
        assert bob_notifs.status_code == 200
        assert bob_notifs.json()["unread_count"] == 0
        assert bob_notifs.json()["notifications"] == []


@pytest.mark.asyncio
async def test_duplicate_pending_returns_409(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "dup@localhost")
        member = await _login(client, "dup@localhost", temp)
        payload = {
            "group": "analysts",
            "schema_name": "public",
            "table": "invoices",
            "requested_table_mode": "full",
            "reason": "dup",
        }
        first = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member}"},
            json=payload,
        )
        assert first.status_code == 200, first.text
        second = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member}"},
            json=payload,
        )
        assert second.status_code == 409


@pytest.mark.asyncio
async def test_foreign_group_forbidden_for_member(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        await _ensure_group(client, admin_token, "finance")
        temp = await _invite_member(client, admin_token, "nogroupjump@localhost")
        member = await _login(client, "nogroupjump@localhost", temp)
        r = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member}"},
            json={
                "group": "finance",
                "schema_name": "public",
                "table": "customers",
                "requested_table_mode": "full",
                "reason": "wrong group",
            },
        )
        assert r.status_code == 403


@pytest.mark.asyncio
async def test_decide_unknown_and_invalid_and_repeat(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "edge@localhost")
        member = await _login(client, "edge@localhost", temp)
        created = await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "orders_missing",
                "requested_table_mode": "full",
                "reason": "edge",
            },
        )
        assert created.status_code == 200, created.text
        req_id = created.json()["request"]["id"]

        unknown = await client.post(
            "/access-requests/does-not-exist/decide",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": "approved"},
        )
        assert unknown.status_code == 404

        bad = await client.post(
            f"/access-requests/{req_id}/decide",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": "maybe"},
        )
        assert bad.status_code == 400

        denied = await client.post(
            f"/access-requests/{req_id}/decide",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": "denied"},
        )
        assert denied.status_code == 200, denied.text

        again = await client.post(
            f"/access-requests/{req_id}/decide",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"status": "approved"},
        )
        assert again.status_code == 400


@pytest.mark.asyncio
async def test_notification_read_and_cross_user_404(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        admin_token = await _login(client, "admin@example.com", "admin")
        temp = await _invite_member(client, admin_token, "notifyme@localhost")
        member = await _login(client, "notifyme@localhost", temp)
        await client.post(
            "/access-requests",
            headers={"Authorization": f"Bearer {member}"},
            json={
                "group": "analysts",
                "schema_name": "public",
                "table": "products",
                "column": "price",
                "requested_column_access": "visible",
                "reason": "col",
            },
        )
        admin_notifs = await client.get(
            "/notifications",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert admin_notifs.status_code == 200
        unread = [n for n in admin_notifs.json()["notifications"] if not n.get("read")]
        assert unread
        notif_id = unread[0]["id"]

        cross = await client.post(
            f"/notifications/{notif_id}/read",
            headers={"Authorization": f"Bearer {member}"},
        )
        assert cross.status_code == 404

        marked = await client.post(
            f"/notifications/{notif_id}/read",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert marked.status_code == 200

        cleared = await client.post(
            "/notifications/read-all",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert cleared.status_code == 200
        after = await client.get(
            "/notifications",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert after.json()["unread_count"] == 0
