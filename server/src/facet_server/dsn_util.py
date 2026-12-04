# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from urllib.parse import urlparse, urlunparse


def redact_dsn(dsn: str | None) -> str | None:
    """Return a display-safe Postgres URL with the password stripped."""
    if not dsn:
        return None
    try:
        parsed = urlparse(dsn)
        if not parsed.scheme:
            return dsn
        if parsed.password is None:
            return dsn
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        user = parsed.username or ""
        netloc = f"{user}:***@{host}" if user else f"***@{host}"
        return urlunparse(
            (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
        )
    except Exception:  # noqa: BLE001
        return dsn


def dsn_parts(dsn: str | None) -> dict[str, str | None]:
    """Extract host / database / user for connection status UI (no password)."""
    if not dsn:
        return {"host": None, "database": None, "user": None, "port": None}
    try:
        parsed = urlparse(dsn)
        db = (parsed.path or "").lstrip("/") or None
        return {
            "host": parsed.hostname,
            "database": db,
            "user": parsed.username,
            "port": str(parsed.port) if parsed.port else None,
        }
    except Exception:  # noqa: BLE001
        return {"host": None, "database": None, "user": None, "port": None}
