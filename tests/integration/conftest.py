# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os

import pytest
import pytest_asyncio
from facet_server.api.app import create_app
from facet_server.demo.bootstrap_pg import bootstrap_demo_database
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("FACET_SECRET", "test-facet-secret-32chars-ok")
DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
RUNTIME_DSN = os.environ.get(
    "FACET_RUNTIME_DSN",
    "postgresql://facet_runtime:facet_runtime_dev@127.0.0.1:5432/facet_demo",
)


@pytest.fixture(scope="session")
def pg_ready() -> str:
    os.environ["FACET_DSN"] = DSN
    os.environ["FACET_RUNTIME_DSN"] = RUNTIME_DSN
    import asyncio

    asyncio.run(bootstrap_demo_database(DSN, apply_native=True))
    return DSN


@pytest_asyncio.fixture
async def client(pg_ready, tmp_path):
    app = create_app(tmp_path, dsn=pg_ready, demo=True)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Trigger lifespan via first request middleware fallback
        yield ac
