# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from typing import Any

import asyncpg
from facet_ext.interfaces import Principal

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class PostgresPool:
    """Connection pool for the data-plane gateway."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._pool: asyncpg.Pool | None = None

    async def open(self, *, min_size: int = 1, max_size: int = 10) -> None:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(self.dsn, min_size=min_size, max_size=max_size)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    @property
    def pool(self) -> asyncpg.Pool:
        if self._pool is None:
            raise RuntimeError("Postgres pool not opened")
        return self._pool

    async def execute_script(self, sql: str) -> None:
        await self.open()
        async with self.pool.acquire() as conn:
            await conn.execute(sql)

    async def fetch_read_only(
        self,
        sql: str,
        principal: Principal,
        *,
        statement_timeout_ms: int = 15_000,
        plan_cost_ceiling: float | None = 1_000_000.0,
        group_roles: list[str] | None = None,
        bypass_rls: bool = False,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Run a single read query under READ ONLY + attribute GUCs + optional SET ROLE."""
        await self.open()
        meta: dict[str, Any] = {}
        async with self.pool.acquire() as conn, conn.transaction(readonly=True):
            await conn.execute(f"SET LOCAL statement_timeout = '{int(statement_timeout_ms)}ms'")
            for key, value in principal.attributes.items():
                if not _IDENT.match(key):
                    continue
                await conn.execute(
                    "SELECT set_config($1, $2, true)",
                    f"facet.{key}",
                    value,
                )
            # Workspace Admin: use facet_admin (BYPASSRLS) so FORCE RLS does not hide
            # exposed tables when the IAM admin is not in a data group.
            if bypass_rls:
                try:
                    await conn.execute("SET LOCAL ROLE facet_admin")
                    meta["role"] = "facet_admin"
                except Exception:  # noqa: BLE001
                    # Older DBs before native re-apply - best-effort.
                    try:
                        await conn.execute("SET LOCAL row_security = off")
                        meta["role"] = "row_security_off"
                    except Exception:  # noqa: BLE001
                        meta["role"] = "bypass_failed"
            # Prefer a single group role when exactly one; otherwise rely on membership OR policies
            elif group_roles and len(group_roles) == 1 and _IDENT.match(group_roles[0]):
                await conn.execute(f"SET LOCAL ROLE {group_roles[0]}")
                meta["role"] = group_roles[0]

            if plan_cost_ceiling is not None:
                plan = await conn.fetch("EXPLAIN (FORMAT JSON) " + sql)
                raw = plan[0][0] if plan else None
                cost = _extract_total_cost(raw)
                meta["plan_cost"] = cost
                if cost is not None and cost > plan_cost_ceiling:
                    raise QueryCostExceeded(
                        f"Plan cost {cost} exceeds ceiling {plan_cost_ceiling}"
                    )

            rows = await conn.fetch(sql)
            return [dict(r) for r in rows], meta


class QueryCostExceeded(Exception):
    pass


def _extract_total_cost(plan_json: Any) -> float | None:
    try:
        if isinstance(plan_json, str):
            import json

            plan_json = json.loads(plan_json)
        node = plan_json[0]["Plan"] if isinstance(plan_json, list) else plan_json["Plan"]
        return float(node.get("Total Cost"))
    except Exception:  # noqa: BLE001
        return None


def role_for_group(group: str) -> str:
    safe = "".join(ch if ch.isalnum() else "_" for ch in group.lower())
    return f"facet_g_{safe}"
