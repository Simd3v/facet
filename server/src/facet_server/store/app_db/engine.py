# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine


def resolve_app_database_url(data_dir: Path | None = None) -> str:
    """Return SQLAlchemy URL for the Facet application database.

    - If FACET_APP_DSN is set to a postgres URL, use it (converted for SQLAlchemy).
    - Otherwise default to SQLite under FACET_DATA_DIR / data_dir / ./data.
    """
    explicit = (os.environ.get("FACET_APP_DSN") or "").strip()
    if explicit:
        if explicit.startswith("postgres://"):
            return "postgresql+psycopg://" + explicit[len("postgres://") :]
        if explicit.startswith("postgresql://") and "+psycopg" not in explicit and "+asyncpg" not in explicit:
            return "postgresql+psycopg://" + explicit[len("postgresql://") :]
        if explicit.startswith("postgresql+asyncpg://"):
            return "postgresql+psycopg://" + explicit[len("postgresql+asyncpg://") :]
        return explicit

    # Explicit data_dir (tests / programmatic) wins over env so callers can isolate state.
    root = Path(
        (str(data_dir) if data_dir else None)
        or os.environ.get("FACET_DATA_DIR")
        or os.environ.get("FACET_DATA")
        or "data"
    )
    root.mkdir(parents=True, exist_ok=True)
    db_path = (root / "facet.db").resolve()
    return f"sqlite:///{db_path}"


def create_app_engine(url: str) -> Engine:
    connect_args = {}
    if url.startswith("sqlite:"):
        connect_args["check_same_thread"] = False
    return create_engine(url, future=True, connect_args=connect_args)
