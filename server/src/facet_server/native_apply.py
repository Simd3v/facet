# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import logging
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
