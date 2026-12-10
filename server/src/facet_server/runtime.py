# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from facet_gateway.engine import QueryEngine
from facet_gateway.pool.postgres import PostgresPool

from facet_server.auth.local import LocalAuthProvider
from facet_server.store.app_db import AppStore


@dataclass
class Runtime:
    store: AppStore
    auth: LocalAuthProvider
    engine: QueryEngine
    dsn: str | None = None
    pg: PostgresPool | None = None

    async def close_all_pools(self) -> None:
        pool = self.pg
        self.pg = None
        self.dsn = None
        if pool is not None:
            try:
                await pool.close()
            except Exception:  # noqa: BLE001
                pass


async def build_runtime(
    data_dir: Path | None = None,
    *,
    dsn: str | None = None,
    demo: bool = False,
    use_memory_fallback: bool = True,
    database_url: str | None = None,
) -> Runtime:
    store = AppStore(data_dir, demo=demo, database_url=database_url)
    from facet_server.secret import load_facet_secret

    secret = load_facet_secret(demo=demo)
    auth = LocalAuthProvider(store, secret=secret)
    boot_dsn = dsn or os.environ.get("FACET_DSN") or store.get_business_dsn()
    if demo and not boot_dsn:
        from facet_server.demo.bootstrap_pg import default_demo_dsn

        boot_dsn = default_demo_dsn()
    pg: PostgresPool | None = None
    reveal: dict = store.reveal_tokens

    if boot_dsn:
        try:
            if demo:
                import time

                from facet_server.demo.bootstrap_pg import bootstrap_demo_database

                await bootstrap_demo_database(boot_dsn, apply_native=True)
                # Bootstrap applies native SQL out-of-band; stamp the in-memory
                # bundle so SET ROLE runs (required with GRANT ... INHERIT FALSE).
                if store.bundle.workspace.enforcement_mode == "native":
                    store.bundle.workspace.last_native_sync_at = time.time()
            runtime_dsn = os.environ.get("FACET_RUNTIME_DSN") or boot_dsn
            # Demo-only fallback when FACET_RUNTIME_DSN is unset and DSN has no userinfo.
            if (
                demo
                and runtime_dsn == boot_dsn
                and "facet_runtime" not in boot_dsn
                and boot_dsn.startswith("postgresql://")
                and "@" not in boot_dsn.split("://", 1)[1]
            ):
                rest = boot_dsn.split("://", 1)[1]
                runtime_dsn = f"postgresql://facet_runtime:facet_runtime_dev@{rest}"
            pg = PostgresPool(runtime_dsn)
            await pg.open()
            async with pg.pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
        except Exception as exc:
            if not use_memory_fallback:
                raise
            print(f"[facet] Business Postgres unavailable ({exc}); gateway uses demo/memory rows")
            pg = None
            boot_dsn = None

    if store.bundle.ensure_admin_data_group() or store.bundle.sync_admin_data_grants():
        save = getattr(store, "save_bundle_now", None)
        if callable(save):
            save()

    # F10: derive the mask key from FACET_SECRET so tokens differ per install.
    mask_key = hashlib.sha256(f"facet-mask-v1:{secret}".encode()).digest()
    engine = QueryEngine(
        store.bundle,
        audit=store,
        mask_key=mask_key,
        demo_db=(store.demo_rows if pg is None and demo else None) or None,
        pg=pg,
        reveal_store=reveal,
        require_database=not demo,
    )
    return Runtime(store=store, auth=auth, engine=engine, dsn=boot_dsn, pg=pg)
