# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from facet_ext.loader import instantiate_plugins
from facet_gateway.engine import QueryEngine
from facet_gateway.pool.postgres import PostgresPool

from facet_server.auth.local import LocalAuthProvider
from facet_server.edition import edition
from facet_server.store.app_db import AppStore


@dataclass
class Runtime:
    store: AppStore
    auth: LocalAuthProvider
    engine: QueryEngine
    pg: PostgresPool | None
    dsn: str | None
    plugins: dict[str, Any] = field(default_factory=dict)


async def build_runtime(
    data_dir: Path | None = None,
    *,
    dsn: str | None = None,
    demo: bool = False,
    use_memory_fallback: bool = True,
) -> Runtime:
    store = AppStore(data_dir, demo=demo)
    secret = (os.environ.get("FACET_SECRET") or "facet-dev-secret").strip()
    weak_secrets = {
        "",
        "facet-dev-secret",
        "change-me",
        "changeme",
        "secret",
        "password",
        "admin",
    }
    if (secret.lower() in weak_secrets or len(secret) < 16) and not demo:
        print(
            "[facet] WARNING: FACET_SECRET is missing or weak. "
            "Set a strong random FACET_SECRET (16+ chars) before any shared deploy.",
            flush=True,
        )
    auth = LocalAuthProvider(store, secret=secret)
    # Precedence: explicit arg → env override → DSN linked/saved from the UI.
    dsn = dsn or os.environ.get("FACET_DSN") or store.get_business_dsn()
    if demo and not dsn:
        from facet_server.demo.bootstrap_pg import default_demo_dsn

        dsn = default_demo_dsn()
    pg: PostgresPool | None = None
    reveal: dict = store.reveal_tokens

    if dsn:
        try:
            if demo:
                from facet_server.demo.bootstrap_pg import bootstrap_demo_database

                await bootstrap_demo_database(dsn, apply_native=True)
            runtime_dsn = os.environ.get("FACET_RUNTIME_DSN") or dsn
            # Demo-only fallback when FACET_RUNTIME_DSN is unset and DSN has no userinfo.
            if (
                demo
                and runtime_dsn == dsn
                and "facet_runtime" not in dsn
                and dsn.startswith("postgresql://")
                and "@" not in dsn.split("://", 1)[1]
            ):
                rest = dsn.split("://", 1)[1]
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

    # Cloud (and only Cloud) registers entry points under facet.plugins.
    # OSS runs fine with an empty map; core logic never imports facet_cloud.
    plugins = instantiate_plugins()
    if plugins:
        print(f"[facet] edition={edition()} plugins={sorted(plugins)}", flush=True)

    engine = QueryEngine(
        store.bundle,
        audit=store,
        demo_db=(store.demo_rows if pg is None and demo else None) or None,
        pg=pg,
        reveal_store=reveal,
    )
    return Runtime(store=store, auth=auth, engine=engine, pg=pg, dsn=dsn, plugins=plugins)
