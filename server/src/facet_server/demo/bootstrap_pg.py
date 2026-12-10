# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path

import asyncpg
from facet_core.native.compiler import compile_native_sql

from facet_server.demo.data import demo_bundle

SCHEMA_SQL = (Path(__file__).parent / "schema.sql").read_text()


async def bootstrap_demo_database(dsn: str, *, apply_native: bool = True) -> dict:
    """Create demo tables, seed rows, optionally apply native Facet policies."""
    conn = await asyncpg.connect(dsn)
    try:
        await conn.execute(SCHEMA_SQL)
        bundle = demo_bundle()
        # Expose employees for admin-native tests optionally remains False per deny-by-default
        native_sql = compile_native_sql(bundle)
        if apply_native:
            from facet_server.mask_support import ensure_mask_support

            await ensure_mask_support(dsn, demo=True)
            await conn.execute(native_sql)
            from facet_server.native_apply import _runtime_login_password, enable_runtime_login

            # Demo data only: the runtime falls back to this password when
            # FACET_RUNTIME_DSN is unset (see runtime.py).
            await enable_runtime_login(conn, _runtime_login_password() or "facet_runtime_dev")
        return {
            "ok": True,
            "tables": ["customers", "shipments", "employees"],
            "native_applied": apply_native,
            "native_sql": native_sql,
        }
    finally:
        await conn.close()


def default_demo_dsn() -> str:
    import os

    return os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo")
