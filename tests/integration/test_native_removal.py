# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Removing Facet puts a database back as it was before Facet's rules were applied."""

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
from facet_server.native_apply import apply_native_policies, remove_native_objects

DSN = os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
OWNER, OWNER_PW = "rm_owner", "rm_owner_pw"
APP, APP_PW = "rm_app", "rm_app_pw"
DB = "facet_native_removal"


def _as(user: str, password: str, database: str = DB) -> str:
    parts = urlsplit(DSN)
    netloc = f"{user}:{password}@{parts.hostname}:{parts.port or 5432}"
    return urlunsplit((parts.scheme, netloc, f"/{database}", parts.query, parts.fragment))


def _bundle() -> ConfigBundle:
    cols = [ColumnRule(column="id"), ColumnRule(column="region"), ColumnRule(column="amount")]
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            data_schemas=["rmshop"],
            exposures=[
                TableExposure(schema_name="rmshop", table="orders", exposed=True, columns=cols),
                TableExposure(schema_name="rmshop", table="notes", exposed=True, columns=cols),
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="rmteam",
                        tables={"rmshop.orders": TableAccessMode.FULL, "rmshop.notes": TableAccessMode.FULL},
                        columns={"rmshop.orders.amount": ColumnAccess.HIDDEN},
                        row_filters={"rmshop.notes": "region = 'eu'"},
                    )
                ]
            ),
        )
    )


async def _reset(su: asyncpg.Connection) -> None:
    await su.execute(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
    for role in ("facet_g_rmteam", OWNER, APP):
        if await su.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
            await su.execute(f'DROP ROLE "{role}"')


async def _table_state(conn: asyncpg.Connection, table: str) -> tuple:
    return tuple(
        await conn.fetchrow(
            "SELECT c.relrowsecurity, c.relforcerowsecurity, "
            "COALESCE((SELECT array_agg(a.privilege_type ORDER BY a.privilege_type) "
            "FROM aclexplode(c.relacl) a WHERE a.grantee = 0), '{}') "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'rmshop' AND c.relname = $1",
            table,
        )
    )


@pytest.mark.asyncio
async def test_removal_restores_the_database():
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
        await owner.execute(
            "CREATE SCHEMA rmshop;"
            "CREATE TABLE rmshop.orders (id int PRIMARY KEY, region text NOT NULL, amount int NOT NULL);"
            "INSERT INTO rmshop.orders VALUES (1, 'eu', 10), (2, 'us', 20);"
            "CREATE TABLE rmshop.notes (id int PRIMARY KEY, region text NOT NULL, amount int NOT NULL);"
            "INSERT INTO rmshop.notes VALUES (1, 'eu', 1), (2, 'us', 2);"
            # The customer's own setup: a PUBLIC grant, and their own row-level security.
            "GRANT USAGE ON SCHEMA rmshop TO PUBLIC;"
            "GRANT SELECT ON rmshop.orders TO PUBLIC;"
            "ALTER TABLE rmshop.notes ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE rmshop.notes FORCE ROW LEVEL SECURITY;"
            "CREATE POLICY customer_all ON rmshop.notes FOR ALL TO PUBLIC USING (true) WITH CHECK (true);"
            f"GRANT SELECT, INSERT ON rmshop.notes TO {APP};"
        )
        before = {t: await _table_state(owner, t) for t in ("orders", "notes")}
    finally:
        await owner.close()

    await apply_native_policies(_as(OWNER, OWNER_PW), _bundle())
    # A second apply must not overwrite what was recorded first.
    await apply_native_policies(_as(OWNER, OWNER_PW), _bundle())

    owner = await asyncpg.connect(_as(OWNER, OWNER_PW))
    try:
        assert await _table_state(owner, "orders") != before["orders"]  # PUBLIC revoked, RLS on
        assert await owner.fetchval("SELECT to_regnamespace('facet_secure') IS NOT NULL")
    finally:
        await owner.close()

    report = await remove_native_objects(_as(OWNER, OWNER_PW))
    assert report["ok"] is True
    assert sorted(report["tables_restored"]) == ["rmshop.notes", "rmshop.orders"]
    assert report["tables_unknown"] == []
    assert "facet_g_rmteam" in report["roles_dropped"]

    owner = await asyncpg.connect(_as(OWNER, OWNER_PW))
    try:
        for table in ("orders", "notes"):
            assert await _table_state(owner, table) == before[table], table
        policies = [
            r["policyname"] for r in await owner.fetch("SELECT policyname FROM pg_policies WHERE schemaname = 'rmshop'")
        ]
        assert policies == ["customer_all"]
        assert await owner.fetchval("SELECT to_regnamespace('facet_secure') IS NULL")
        assert await owner.fetchval("SELECT count(*) FROM rmshop.orders") == 2
        assert await owner.fetchval("SELECT count(*) FROM rmshop.notes") == 2
    finally:
        await owner.close()
    app = await asyncpg.connect(_as(APP, APP_PW))
    try:
        # PUBLIC can read orders again, as before Facet.
        assert await app.fetchval("SELECT count(*) FROM rmshop.orders") == 2
        await app.execute("INSERT INTO rmshop.notes VALUES (3, 'eu', 3)")
    finally:
        await app.close()
    su = await asyncpg.connect(DSN)
    try:
        assert not await su.fetchval("SELECT 1 FROM pg_roles WHERE rolname = 'facet_g_rmteam'")
        await _reset(su)
    finally:
        await su.close()


@pytest.mark.asyncio
async def test_removal_without_facet_is_harmless():
    su = await asyncpg.connect(DSN)
    try:
        await _reset(su)
        await su.execute(f"CREATE ROLE {OWNER} LOGIN CREATEROLE PASSWORD '{OWNER_PW}'")
        await su.execute(f'CREATE DATABASE "{DB}" OWNER {OWNER}')
    finally:
        await su.close()
    report = await remove_native_objects(_as(OWNER, OWNER_PW))
    assert report["policies_dropped"] == 0 and report["tables_restored"] == []
    su = await asyncpg.connect(DSN)
    try:
        await _reset(su)
    finally:
        await su.close()
