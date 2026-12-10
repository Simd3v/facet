# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Installing Facet roles must not change what the database's own roles can do.

The other integration tests link as a superuser, which bypasses row-level security
entirely. Here the tables belong to a plain login with CREATEROLE, as in a real
database, and a second application role reads them.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    TableAccessMode,
    TableExposure,
    WorkspaceConfig,
)
from facet_server.native_apply import apply_native_policies

DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
OWNER, OWNER_PW = "nat_owner", "nat_owner_pw"
APP, APP_PW = "nat_app", "nat_app_pw"
# A database of its own: the other tests install Facet objects as the superuser.
DB = "facet_native_customer_roles"


def _as(user: str, password: str, database: str = DB) -> str:
    parts = urlsplit(DSN)
    netloc = f"{user}:{password}@{parts.hostname}:{parts.port or 5432}"
    return urlunsplit((parts.scheme, netloc, f"/{database}", parts.query, parts.fragment))



def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            data_schemas=["natshop"],
            exposures=[
                TableExposure(
                    schema_name="natshop",
                    table="orders",
                    exposed=True,
                    columns=[ColumnRule(column="id"), ColumnRule(column="region"), ColumnRule(column="amount")],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="natteam",
                        tables={"natshop.orders": TableAccessMode.FULL},
                        columns={"natshop.orders.amount": ColumnAccess.HIDDEN},
                    )
                ]
            ),
        )
    )


async def _reset(su: asyncpg.Connection) -> None:
    """su is connected to the default database; drops the test database and roles."""
    await su.execute(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
    for role in ("facet_g_natteam", OWNER, APP):
        if await su.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
            await su.execute(f'DROP ROLE "{role}"')


@pytest.mark.asyncio
async def test_installing_facet_roles_leaves_customer_roles_alone():
    su = await asyncpg.connect(DSN)
    try:
        await _reset(su)
        await su.execute(f"CREATE ROLE {OWNER} LOGIN CREATEROLE PASSWORD '{OWNER_PW}'")
        await su.execute(f"CREATE ROLE {APP} LOGIN PASSWORD '{APP_PW}'")
        await su.execute(f'CREATE DATABASE "{DB}" OWNER {OWNER}')
    finally:
        await su.close()
    owner = await asyncpg.connect(_as(OWNER, OWNER_PW))
    try:
        await owner.execute("CREATE SCHEMA natshop")
    finally:
        await owner.close()

    owner = await asyncpg.connect(_as(OWNER, OWNER_PW))
    try:
        await owner.execute(
            "CREATE TABLE natshop.orders (id int PRIMARY KEY, region text NOT NULL, amount int NOT NULL);"
            "INSERT INTO natshop.orders VALUES (1, 'eu', 10), (2, 'us', 20), (3, 'eu', 30);"
            f"GRANT USAGE ON SCHEMA natshop TO {APP};"
            f"GRANT SELECT, INSERT, UPDATE ON natshop.orders TO {APP};"
        )
    finally:
        await owner.close()

    result = await apply_native_policies(_as(OWNER, OWNER_PW), _bundle())
    assert result["native_applied"] is True

    owner = await asyncpg.connect(_as(OWNER, OWNER_PW))
    try:
        # The owner's application still writes and sees every row.
        await owner.execute("INSERT INTO natshop.orders VALUES (4, 'us', 40)")
        assert await owner.execute("UPDATE natshop.orders SET amount = 11 WHERE id = 1") == "UPDATE 1"
        assert await owner.fetchval("SELECT count(*) FROM natshop.orders") == 4

        # A Facet group role reads the masked view only, never the base table.
        await owner.execute('SET ROLE "facet_g_natteam"')
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await owner.fetch("SELECT * FROM natshop.orders")
        rows = await owner.fetch('SELECT * FROM facet_secure."m_natteam__natshop__orders"')
        assert len(rows) == 4
        assert "amount" not in rows[0]  # asyncpg records test field names
        await owner.execute("RESET ROLE")
    finally:
        await owner.close()

    app = await asyncpg.connect(_as(APP, APP_PW))
    try:
        # Another application role keeps its rows and its writes.
        assert await app.fetchval("SELECT count(*) FROM natshop.orders") == 4
        assert await app.execute("UPDATE natshop.orders SET amount = 21 WHERE id = 2") == "UPDATE 1"
        await app.execute("INSERT INTO natshop.orders VALUES (5, 'eu', 50)")
    finally:
        await app.close()

    su = await asyncpg.connect(DSN)
    try:
        await _reset(su)
    finally:
        await su.close()
