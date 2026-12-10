# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Install the Postgres mask function used to pseudonymize columns before expressions."""

from __future__ import annotations

import hashlib
import os

import asyncpg

from facet_server.secret import load_facet_secret

_MASK_SQL = """
CREATE SCHEMA IF NOT EXISTS facet_secure;
REVOKE ALL ON SCHEMA facet_secure FROM PUBLIC;
CREATE TABLE IF NOT EXISTS facet_secure.secrets (
  k text PRIMARY KEY,
  v text NOT NULL
);
REVOKE ALL ON TABLE facet_secure.secrets FROM PUBLIC;
CREATE OR REPLACE FUNCTION facet_secure.mask_text(val text)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, facet_secure
AS $$
DECLARE
  secret text;
BEGIN
  IF val IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT s.v INTO secret FROM facet_secure.secrets s WHERE s.k = 'mask_key';
  IF secret IS NULL OR secret = '' THEN
    RAISE EXCEPTION 'facet mask key is not installed';
  END IF;
  RETURN 'tok_' || substr(encode(sha256(convert_to(secret || val, 'UTF8')), 'hex'), 1, 12);
END;
$$;
REVOKE ALL ON FUNCTION facet_secure.mask_text(text) FROM PUBLIC;
"""


def mask_key_hex(*, demo: bool = False) -> str:
    secret = load_facet_secret(demo=demo)
    return hashlib.sha256(f"facet-mask-v1:{secret}".encode()).hexdigest()


async def mask_function_ready(dsn: str) -> bool:
    conn = await asyncpg.connect(dsn)
    try:
        found = await conn.fetchval("SELECT to_regprocedure('facet_secure.mask_text(text)')")
        return found is not None
    finally:
        await conn.close()


async def ensure_mask_support(dsn: str, *, demo: bool = False) -> None:
    key = mask_key_hex(demo=demo)
    conn = await asyncpg.connect(dsn)
    try:
        await conn.execute(_MASK_SQL)
        await conn.execute(
            """
            INSERT INTO facet_secure.secrets (k, v) VALUES ('mask_key', $1)
            ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v
            """,
            key,
        )
    finally:
        await conn.close()


def owner_dsn_for_mask() -> str | None:
    return (os.environ.get("FACET_DSN") or "").strip() or None
