# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""The runtime role signs in only with the password the install chose."""

from __future__ import annotations

import os
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from facet_core.native.compiler import compile_native_sql
from facet_server.demo.data import demo_bundle
from facet_server.native_apply import enable_runtime_login

DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
DB = "facet_runtime_login"


def _db(user: str | None = None, password: str | None = None) -> str:
    parts = urlsplit(DSN)
    auth = parts.netloc.rsplit("@", 1)[0] if user is None else f"{user}:{password}"
    return urlunsplit((parts.scheme, f"{auth}@{parts.hostname}:{parts.port or 5432}", f"/{DB}", "", ""))


@pytest.mark.asyncio
async def test_runtime_login_follows_the_install():
    su = await asyncpg.connect(DSN)
    try:
        await su.execute(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
        await su.execute(f'CREATE DATABASE "{DB}"')
        had_role = await su.fetchval("SELECT 1 FROM pg_roles WHERE rolname = 'facet_runtime'")
        before = await su.fetchval("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'facet_runtime'")
    finally:
        await su.close()
    conn = await asyncpg.connect(_db())
    try:
        # Only the role statements: the rest needs the demo tables.
        role_sql = "\n".join(
            line for line in compile_native_sql(demo_bundle()).splitlines() if '"facet_runtime"' in line and "ROLE" in line
        )
        await conn.execute(role_sql)
        assert await conn.fetchval("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'facet_runtime'") is False
        with pytest.raises(asyncpg.InvalidAuthorizationSpecificationError):
            await asyncpg.connect(_db("facet_runtime", "facet_runtime_dev"))

        assert await enable_runtime_login(conn, "chosen-by-the-install")
        own = await asyncpg.connect(_db("facet_runtime", "chosen-by-the-install"))
        await own.close()
    finally:
        await conn.close()

    su = await asyncpg.connect(DSN)
    try:
        await su.execute(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
        # Other integration tests log in as facet_runtime with the demo password.
        if had_role and before:
            await su.execute("ALTER ROLE facet_runtime LOGIN PASSWORD 'facet_runtime_dev'")
    finally:
        await su.close()
