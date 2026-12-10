# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""People list and revoke their own AI tokens, and only their own."""

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_people_revoke_their_own_tokens_only(tmp_path) -> None:
    app = create_app(tmp_path, demo=False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        admin = (
            await client.post("/auth/login", json={"email": "admin@example.com", "password": "admin"})
        ).json()["token"]
        store, auth = app.state.store, app.state.auth
        store.users["u_mia"] = {
            "id": "u_mia",
            "email": "mia@example.com",
            "display_name": "Mia",
            "password_hash": "",
            "groups": [],
            "roles": ["member"],
            "attributes": {},
        }
        mia = auth.issue_session(store.principal_from_user("u_mia"))
        lost = auth.issue_pat(store.principal_from_user("u_mia"), client="cursor")
        kept = auth.issue_pat(store.principal_from_user("u_mia"), client="claude-code")
        admin_pat = (await client.post("/auth/pat", headers=_bearer(admin))).json()["token"]

        listed = (await client.get("/me/connections", headers=_bearer(mia))).json()["connections"]
        assert sorted(c["client"] for c in listed) == ["claude-code", "cursor"]
        assert all(set(c) == {"id", "client", "created_at"} for c in listed)
        lost_id = next(c["id"] for c in listed if c["client"] == "cursor")

        # Someone else's token looks unknown.
        admin_ids = [
            c["id"] for c in (await client.get("/me/connections", headers=_bearer(admin))).json()["connections"]
        ]
        assert admin_ids and lost_id not in admin_ids
        denied = await client.delete(f"/me/connections/{admin_ids[0]}", headers=_bearer(mia))
        assert denied.status_code == 404
        assert await auth.resolve_session(admin_pat) is not None

        gone = await client.delete(f"/me/connections/{lost_id}", headers=_bearer(mia))
        assert gone.status_code == 200
        assert await auth.resolve_session(lost) is None
        assert await auth.resolve_session(kept) is not None
        again = await client.delete(f"/me/connections/{lost_id}", headers=_bearer(mia))
        assert again.status_code == 404


@pytest.mark.asyncio
async def test_my_connections_need_a_sign_in(tmp_path) -> None:
    app = create_app(tmp_path, demo=False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/me/connections")).status_code == 401
        assert (await client.delete("/me/connections/x")).status_code == 401
