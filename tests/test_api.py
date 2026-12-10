# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, demo=True)


@pytest.mark.asyncio
async def test_health_and_login(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
        assert r.status_code == 200
        assert r.json()["product"] == "facet"

        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        assert login.status_code == 200, login.text
        token = login.json()["token"]

        me = await client.get("/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert "tables" in me.json()["access_summary"]

        tables = await client.get("/tables", headers={"Authorization": f"Bearer {token}"})
        assert tables.status_code == 200
        assert any(t["likely_personal"] for t in tables.json()["tables"])

        setup = await client.get(
            "/connections/setup-sql", headers={"Authorization": f"Bearer {token}"}
        )
        assert setup.status_code == 200, setup.text
        sql = setup.json()["sql"]

        unauth = await client.get("/me")
        assert unauth.status_code == 401
        assert "CREATE ROLE" in sql or "CREATE ROLE" in sql.replace("\n", " ")
        assert "facet_secure" in sql
        assert "ROW LEVEL SECURITY" in sql or "POLICY" in sql or "GRANT" in sql

        audit = await client.get("/audit", headers={"Authorization": f"Bearer {token}"})
        assert audit.status_code == 200

        connect = await client.post(
            "/connect",
            headers={"Authorization": f"Bearer {token}"},
            json={"client": "claude-code"},
        )
        assert connect.status_code == 200
        payload = connect.json()
        assert "Consent" in payload["consent"] or "consent" in payload
        snippet = payload["snippet"]
        facet_mcp = snippet["mcpServers"]["facet"]
        assert facet_mcp["type"] == "http"
        assert facet_mcp["url"].endswith("/gateway/mcp")
        assert "Authorization" in facet_mcp["headers"]
        assert "prompt" in payload
        assert "--scope user" in payload["prompt"]
        assert "list_tables" in payload["prompt"]
        assert "Bearer" not in payload["prompt"]
        assert "pat_" not in payload["prompt"]
        assert facet_mcp["headers"]["Authorization"].startswith("Bearer pat_")
        watch_id = payload["watch_id"]
        pat = payload["token"]
        assert pat not in payload["prompt"]
        auth_pat = {"Authorization": f"Bearer {pat}"}

        status = await client.get(
            f"/connect/status?watch_id={watch_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert status.status_code == 200
        assert status.json()["seen"] is False

        init = await client.post(
            "/gateway/mcp",
            headers=auth_pat,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            },
        )
        assert init.status_code == 200
        assert init.json()["result"]["serverInfo"]["name"] == "facet"

        notified = await client.post(
            "/gateway/mcp",
            headers=auth_pat,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notified.status_code == 202

        listed = await client.post(
            "/gateway/mcp",
            headers=auth_pat,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert listed.status_code == 200
        tool_names = {t["name"] for t in listed.json()["result"]["tools"]}
        assert "list_tables" in tool_names

        called = await client.post(
            "/gateway/mcp",
            headers=auth_pat,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_tables", "arguments": {}},
            },
        )
        assert called.status_code == 200
        call_result = called.json()["result"]
        assert call_result["content"][0]["type"] == "text"
        assert "customers" in call_result["content"][0]["text"]

        status2 = await client.get(
            f"/connect/status?watch_id={watch_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert status2.status_code == 200
        assert status2.json()["seen"] is True

        # Legacy REST shim still works.
        tools = await client.get("/gateway/mcp/tools", headers=auth_pat)
        assert tools.status_code == 200
        assert "tools" in tools.json()

        q = await client.post(
            "/gateway/v1/query",
            headers={"Authorization": f"Bearer {token}"},
            json={"sql": "SELECT id FROM customers", "intent": "test"},
        )
        assert q.status_code == 200
        assert q.json()["ok"] is True
