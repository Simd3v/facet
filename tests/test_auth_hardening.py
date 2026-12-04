# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_server.api.app import _cors_origins, create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path):
    return create_app(tmp_path, demo=True)


@pytest.mark.asyncio
async def test_protected_routes_require_auth(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for path in (
            "/me",
            "/tables",
            "/audit",
            "/people",
            "/notifications",
            "/access-requests",
            "/connections/setup-sql",
        ):
            r = await client.get(path)
            assert r.status_code == 401, path


@pytest.mark.asyncio
async def test_gateway_requires_auth(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post(
            "/gateway/mcp",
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
        assert r.status_code == 401


def test_cors_defaults_are_localhost(monkeypatch) -> None:
    monkeypatch.delenv("FACET_CORS_ORIGINS", raising=False)
    origins = _cors_origins()
    assert "http://127.0.0.1:3000" in origins
    assert "*" not in origins


def test_cors_star_opt_in(monkeypatch) -> None:
    monkeypatch.setenv("FACET_CORS_ORIGINS", "*")
    assert _cors_origins() == ["*"]
