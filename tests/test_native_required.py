# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Tables with column or row rules are only served through per-group Postgres views."""

from __future__ import annotations

import pytest
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    TableAccessMode,
    TableExposure,
    WorkspaceConfig,
)
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine


def _bundle(
    *,
    native: bool,
    row_filter: bool = False,
    masked: bool = False,
    hidden: bool = False,
    aggregate: bool = False,
) -> ConfigBundle:
    def policy(name: str) -> GroupPolicy:
        columns: dict[str, ColumnAccess] = {}
        if masked:
            columns["public.customers.status"] = ColumnAccess.MASKED
        if hidden:
            columns["public.customers.status"] = ColumnAccess.HIDDEN
        mode = TableAccessMode.AGGREGATE_ONLY if aggregate else TableAccessMode.FULL
        return GroupPolicy(
            group=name,
            tables={"public.customers": mode, "public.plain": TableAccessMode.FULL},
            columns=columns,
            row_filters={"public.customers": "region = 'EU'"} if row_filter else {},
        )

    return ConfigBundle(
        workspace=WorkspaceConfig(
            enforcement_mode="native" if native else "gateway_only",
            last_native_sync_at=1.0 if native else None,
            exposures=[
                TableExposure(
                    table="customers",
                    exposed=True,
                    columns=[ColumnRule(column="id"), ColumnRule(column="status")],
                ),
                TableExposure(table="plain", exposed=True, columns=[ColumnRule(column="id")]),
            ],
            matrix=AccessMatrix(groups=[policy("team"), policy("sales")]),
        )
    )


@pytest.fixture(autouse=True)
def _connected_database(monkeypatch: pytest.MonkeyPatch) -> None:
    # Pretend a real database is linked, without touching the process-wide active pool.
    monkeypatch.setattr(QueryEngine, "pg", property(lambda self: object()))


def _engine(bundle: ConfigBundle) -> QueryEngine:
    return QueryEngine(bundle)


MEMBER = Principal(id="u1", email="m@x", groups=["team"], roles=["member"])
TWO_GROUPS = Principal(id="u2", email="t@x", groups=["team", "sales"], roles=["member"])
ADMIN = Principal(id="a", email="a@x", groups=["team"], roles=["admin"])


def test_gateway_only_refuses_row_filtered_tables() -> None:
    eng = _engine(_bundle(native=False, row_filter=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) == "public.customers"
    assert eng._governed_without_native(MEMBER, ["public.plain"]) is None
    assert eng._governed_without_native(ADMIN, ["public.customers"]) is None


def test_gateway_only_serves_pseudonymized_columns_itself() -> None:
    eng = _engine(_bundle(native=False, masked=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) is None
    assert eng._governed_without_native(TWO_GROUPS, ["public.customers"]) is None


class _RecordingPool:
    """Stands in for the database: returns clear values and keeps the SQL it ran."""

    dsn = "postgresql://unused"

    def __init__(self) -> None:
        self.sql: list[str] = []

    async def fetch_read_only(self, sql: str, principal: Principal, **_: object):
        self.sql.append(sql)
        return [{"id": 1, "status": "gold"}, {"id": 2, "status": "silver"}], {}


@pytest.mark.asyncio
async def test_gateway_only_pseudonymizes_bare_columns_and_refuses_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = _RecordingPool()
    monkeypatch.setattr(QueryEngine, "pg", property(lambda self: pool))
    eng = _engine(_bundle(native=False, masked=True))

    out = await eng.run_query(MEMBER, "SELECT id, status FROM customers")
    assert out["ok"], out
    assert [r["status"][:4] for r in out["rows"]] == ["tok_", "tok_"]
    assert "gold" not in str(out["rows"])
    # No database function is needed: the read-only login cannot install one.
    assert all("mask_text" not in sql for sql in pool.sql)

    for sql in (
        "SELECT status AS s FROM customers",
        "SELECT upper(status) FROM customers",
        "SELECT id FROM customers WHERE status = 'gold'",
        "SELECT id FROM customers ORDER BY status",
        "SELECT status, count(*) FROM customers GROUP BY status",
        "SELECT c.id FROM customers c JOIN plain p ON p.id::text = c.status",
    ):
        refused = await eng.run_query(MEMBER, sql)
        assert refused["ok"] is False, sql
        assert refused["error"] == "MASKED_COLUMN", (sql, refused)


def test_native_mode_needs_a_single_active_group() -> None:
    eng = _engine(_bundle(native=True, masked=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) is None
    assert eng._governed_without_native(TWO_GROUPS, ["public.customers"]) == "public.customers"


def test_unrestricted_tables_stay_available_in_gateway_only_mode() -> None:
    eng = _engine(_bundle(native=False))
    assert eng._governed_without_native(MEMBER, ["public.customers", "public.plain"]) is None


def test_excluded_columns_alone_do_not_need_native_views() -> None:
    eng = _engine(_bundle(native=False, hidden=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) is None


def test_aggregate_only_tables_ignore_column_rules() -> None:
    eng = _engine(_bundle(native=False, masked=True, aggregate=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) is None
    eng = _engine(_bundle(native=False, row_filter=True, aggregate=True))
    assert eng._governed_without_native(MEMBER, ["public.customers"]) == "public.customers"
