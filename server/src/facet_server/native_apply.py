# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import logging
import os
import time

import asyncpg
from facet_core.native.compiler import compile_native_sql
from facet_core.policy.model import ConfigBundle

logger = logging.getLogger("facet.native_apply")


def policy_counts(bundle: ConfigBundle) -> dict[str, int]:
    ws = bundle.workspace
    shared = 0
    for g in ws.matrix.groups:
        shared += sum(1 for allowed in g.tables.values() if allowed)
    return {
        "tables_in_catalog": len(ws.exposures),
        "shared_table_grants": shared,
        "groups": len(ws.matrix.groups),
        "policies_applied": len(ws.exposures) + shared,
    }


def prune_missing_exposures(bundle: ConfigBundle, existing: set[tuple[str, str]]) -> list[str]:
    """Drop catalog entries for tables that no longer exist in Postgres."""
    removed: list[str] = []
    keep = []
    for exp in bundle.workspace.exposures:
        key = (exp.schema_name, exp.table)
        if key in existing:
            keep.append(exp)
        else:
            removed.append(f"{exp.schema_name}.{exp.table}")
    if not removed:
        return []
    bundle.workspace.exposures = keep
    for group in bundle.workspace.matrix.groups:
        for dead in removed:
            group.tables.pop(dead, None)
            for col_key in list(group.columns):
                if col_key.startswith(f"{dead}."):
                    group.columns.pop(col_key, None)
            group.row_filters.pop(dead, None)
    return removed


async def list_existing_tables(dsn: str, schemas: list[str] | None = None) -> set[tuple[str, str]]:
    conn = await asyncpg.connect(dsn)
    try:
        if schemas:
            rows = await conn.fetch(
                """
                SELECT table_schema, table_name
                FROM information_schema.tables
                WHERE table_type = 'BASE TABLE'
                  AND table_schema = ANY($1::text[])
                """,
                schemas,
            )
        else:
            rows = await conn.fetch(
                """
                SELECT table_schema, table_name
                FROM information_schema.tables
                WHERE table_type = 'BASE TABLE'
                  AND table_schema NOT IN ('pg_catalog', 'information_schema')
                """
            )
        return {(str(r["table_schema"]), str(r["table_name"])) for r in rows}
    finally:
        await conn.close()


async def apply_native_policies(dsn: str, bundle: ConfigBundle) -> dict:
    """Apply Facet native roles/RLS SQL for the current policy bundle (no demo seeding).

    Missing catalog tables are pruned first so a stale exposure cannot 500 the control plane.
    """
    schemas = sorted(
        {
            *(bundle.workspace.data_schemas or []),
            *(exp.schema_name for exp in bundle.workspace.exposures),
        }
        or {"public"}
    )
    existing = await list_existing_tables(dsn, schemas)
    removed = prune_missing_exposures(bundle, existing)
    if removed:
        logger.warning("Pruned missing tables from catalog before native apply: %s", ", ".join(removed))

    from facet_server.mask_support import ensure_mask_support

    await ensure_mask_support(dsn)
    sql = compile_native_sql(bundle)
    conn = await asyncpg.connect(dsn)
    try:
        await conn.execute(sql)
        await enable_runtime_login(conn)
        bundle.workspace.enforcement_mode = "native"
        bundle.workspace.last_native_sync_at = time.time()
        counts = policy_counts(bundle)
        return {
            "ok": True,
            "native_applied": True,
            "enforcement_mode": "native",
            "last_sync_at": bundle.workspace.last_native_sync_at,
            "pruned_missing_tables": removed,
            **counts,
        }
    finally:
        await conn.close()


def _runtime_login_password(role: str = "facet_runtime") -> str | None:
    """The password FACET_RUNTIME_DSN gives the runtime role, if it names that role."""
    from urllib.parse import unquote, urlsplit

    raw = os.environ.get("FACET_RUNTIME_DSN", "").strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if unquote(parts.username or "") != role or not parts.password:
        return None
    return unquote(parts.password)


async def enable_runtime_login(
    conn: asyncpg.Connection, password: str | None = None, role: str = "facet_runtime"
) -> bool:
    """Let the runtime role sign in with the install's own password, never a default.

    Without FACET_RUNTIME_DSN the role stays NOLOGIN and queries use the linked login.
    The password goes through ``format(%L)`` and is not part of the reviewable SQL.
    """
    password = password or _runtime_login_password(role)
    if not password:
        return False
    statement = await conn.fetchval(
        "SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)", role, password
    )
    try:
        await conn.execute(statement)
    except asyncpg.InsufficientPrivilegeError:
        # Another login created the role: it keeps the password that login gave it.
        logger.warning("Could not set the %s password: this login does not administer the role", role)
        return False
    return True


def enable_gateway_only(bundle: ConfigBundle) -> dict:
    """Run without Postgres facet_g_* roles. Gateway still enforces exposures and masks."""
    bundle.workspace.enforcement_mode = "gateway_only"
    return {
        "ok": True,
        "native_applied": False,
        "enforcement_mode": "gateway_only",
        "message": (
            "Facet will enforce access in the gateway only. "
            "Install Postgres roles with a CREATEROLE login when you can, "
            "so masked views and SET ROLE protect the database itself."
        ),
    }


async def apply_native_policies_best_effort(dsn: str, bundle: ConfigBundle) -> dict:
    """Apply native policies without failing the caller (policy UI must stay usable)."""
    try:
        return await apply_native_policies(dsn, bundle)
    except Exception as exc:
        logger.exception("Native policy apply failed")
        return {
            "ok": False,
            "native_applied": False,
            "error": str(exc),
        }


_TABLE_PRIVILEGES = {
    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN",
}
_FACET_ROLE_FILTER = "(rolname LIKE 'facet\\_g\\_%' OR rolname IN ('facet_runtime', 'facet_admin'))"


async def remove_native_objects(dsn: str) -> dict:
    """Take Facet out of a database: policies, views, helper schema, grants and roles.

    Tables get back the row-level security flags and PUBLIC privileges they had
    before Facet first changed them (``facet_secure.install_state``). Tables
    changed by a Facet version that did not record that are left with row-level
    security on when other policies remain, and are reported, since their
    original PUBLIC privileges are unknown. Roles still used by another database
    on the same server are kept and reported. Business data is never touched.
    """
    conn = await asyncpg.connect(dsn)
    report: dict = {
        "ok": True,
        "policies_dropped": 0,
        "tables_restored": [],
        "tables_unknown": [],
        "roles_dropped": [],
        "roles_kept": [],
    }
    try:
        async with conn.transaction():
            states: dict[tuple[str, str], asyncpg.Record] = {}
            if await conn.fetchval("SELECT to_regclass('facet_secure.install_state') IS NOT NULL"):
                for row in await conn.fetch("SELECT * FROM facet_secure.install_state"):
                    states[(row["schema_name"], row["table_name"])] = row

            policies = await conn.fetch(
                "SELECT schemaname, tablename, policyname FROM pg_catalog.pg_policies "
                "WHERE policyname LIKE 'facet\\_%'"
            )
            touched = {(p["schemaname"], p["tablename"]) for p in policies} | set(states)
            for p in policies:
                await conn.execute(
                    f"DROP POLICY IF EXISTS {_qi(p['policyname'])} "
                    f"ON {_qi(p['schemaname'])}.{_qi(p['tablename'])}"
                )
            report["policies_dropped"] = len(policies)

            for schema, table in sorted(touched):
                exists = await conn.fetchval(
                    "SELECT to_regclass($1) IS NOT NULL", f"{_qi(schema)}.{_qi(table)}"
                )
                if not exists:
                    continue
                fq = f"{_qi(schema)}.{_qi(table)}"
                state = states.get((schema, table))
                if state is not None and state["known"]:
                    rls = "ENABLE" if state["had_rls"] else "DISABLE"
                    force = "FORCE" if state["had_force_rls"] else "NO FORCE"
                    await conn.execute(f"ALTER TABLE {fq} {rls} ROW LEVEL SECURITY")
                    await conn.execute(f"ALTER TABLE {fq} {force} ROW LEVEL SECURITY")
                    privileges = [p for p in state["public_privileges"] if p in _TABLE_PRIVILEGES]
                    if privileges:
                        await conn.execute(f"GRANT {', '.join(privileges)} ON {fq} TO PUBLIC")
                    report["tables_restored"].append(f"{schema}.{table}")
                else:
                    others = await conn.fetchval(
                        "SELECT count(*) FROM pg_catalog.pg_policies "
                        "WHERE schemaname = $1 AND tablename = $2",
                        schema,
                        table,
                    )
                    if not others:
                        await conn.execute(f"ALTER TABLE {fq} DISABLE ROW LEVEL SECURITY")
                    report["tables_unknown"].append(f"{schema}.{table}")

            await conn.execute("DROP SCHEMA IF EXISTS facet_secure CASCADE")

            roles = [
                r["rolname"]
                for r in await conn.fetch(
                    f"SELECT rolname FROM pg_catalog.pg_roles WHERE {_FACET_ROLE_FILTER} ORDER BY rolname"
                )
            ]
            for role in roles:
                await _revoke_everything_here(conn, role)

        # Roles live in the whole server: drop each on its own, keep those another
        # database still uses.
        for role in roles:
            try:
                async with conn.transaction():
                    await conn.execute(f"DROP ROLE IF EXISTS {_qi(role)}")
                report["roles_dropped"].append(role)
            except asyncpg.PostgresError:
                report["roles_kept"].append(role)
        return report
    finally:
        await conn.close()


async def _revoke_everything_here(conn: asyncpg.Connection, role: str) -> None:
    """Revoke what ``role`` was granted in this database (tables, views, schemas, functions)."""
    rq = _qi(role)
    rels = await conn.fetch(
        "SELECT n.nspname, c.relname FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "CROSS JOIN LATERAL aclexplode(c.relacl) a "
        "WHERE a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1) "
        "GROUP BY 1, 2",
        role,
    )
    for r in rels:
        await conn.execute(f"REVOKE ALL ON {_qi(r['nspname'])}.{_qi(r['relname'])} FROM {rq}")
    schemas = await conn.fetch(
        "SELECT n.nspname FROM pg_catalog.pg_namespace n "
        "CROSS JOIN LATERAL aclexplode(n.nspacl) a "
        "WHERE a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1) "
        "GROUP BY 1",
        role,
    )
    for r in schemas:
        await conn.execute(f"REVOKE ALL ON SCHEMA {_qi(r['nspname'])} FROM {rq}")


def _qi(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'
