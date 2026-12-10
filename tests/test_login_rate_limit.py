# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest
from facet_server.api import app as app_module
from facet_server.api.app import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("FACET_LOGIN_MAX_ATTEMPTS", "5")
    monkeypatch.setenv("FACET_LOGIN_WINDOW_SEC", "60")
    app_module._LOGIN_ATTEMPTS.clear()
    return create_app(tmp_path, demo=False)


@pytest.mark.asyncio
async def test_login_rate_limit_returns_429(app) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        codes = []
        for _ in range(6):
            r = await client.post(
                "/auth/login",
                json={"email": "admin@example.com", "password": "nope"},
            )
            codes.append(r.status_code)
        assert codes.count(401) >= 1
        assert 429 in codes
