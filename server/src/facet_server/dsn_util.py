# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from urllib.parse import parse_qs, urlparse, urlunparse

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}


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


def host_is_local(host: str | None) -> bool:
    return (host or "").strip().lower().rstrip(".") in _LOCAL_HOSTS


def sslmode_of(dsn: str | None) -> str:
    if not dsn:
        return ""
    try:
        values = parse_qs(urlparse(dsn).query)
    except Exception:  # noqa: BLE001
        return ""
    return (values.get("sslmode") or [""])[0].strip().lower()


def tls_label(dsn: str | None) -> str:
    """verified, encrypted, local, or off. No password is included."""
    if not dsn:
        return "off"
    host = dsn_parts(dsn)["host"]
    if host_is_local(host):
        return "local"
    mode = sslmode_of(dsn)
    if mode == "verify-full":
        return "verified"
    if mode in {"require", "verify-ca"}:
        return "encrypted"
    return "off"


def assert_remote_link(dsn: str) -> None:
    """A database that is not on this machine needs TLS and a real key.

    Prefer sslmode=verify-full. sslmode=require (or verify-ca) is accepted when
    the server certificate cannot be verified yet; local hosts may omit TLS.
    """
    if host_is_local(dsn_parts(dsn)["host"]):
        return
    mode = sslmode_of(dsn)
    if mode not in {"verify-full", "verify-ca", "require"}:
        raise ValueError(
            "A remote database requires TLS (sslmode=require or verify-full). "
            "A local database can omit it."
        )
    from facet_server.credentials import key_strength

    if key_strength() != "strong":
        raise ValueError(
            "Set FACET_SECRET to at least 16 random characters before saving a remote database login."
        )
