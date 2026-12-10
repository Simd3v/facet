# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Regressions for role escape, expression masking, PAT scope, and secret refusal."""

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
from facet_core.sql.aggregate_guard import check_aggregate_only_sql, inject_min_group_size
from facet_core.sql.mask_rewrite import rewrite_masked_columns
from facet_core.sql.validator import validate_sql
from facet_ext.interfaces import Principal
from facet_server.api.app import create_app
from facet_server.secret import load_facet_secret, secret_is_weak
from httpx import ASGITransport, AsyncClient


def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="customers",
                    exposed=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column="name"),
                        ColumnRule(column="email"),
                    ],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="team",
                        tables={"public.customers": TableAccessMode.FULL},
                        columns={
                            "public.customers.name": ColumnAccess.MASKED,
                            "public.customers.email": ColumnAccess.MASKED,
                        },
                    )
                ]
            ),
        )
    )


def _member() -> Principal:
    return Principal(id="m1", email="m@example.com", groups=["team"], roles=["member"])


def test_qualified_session_functions_are_blocked() -> None:
    for sql in (
        "SELECT pg_catalog.set_config('role', 'postgres', true)",
        'SELECT "set_config"(\'facet.region\', \'US\', true)',
        "SELECT pg_catalog.current_setting('facet.region', true)",
        "SELECT query_to_xml('select 1', true, true, '')",
        "SELECT ts_stat('select 1')",
        "SELECT pg_catalog.ts_stat('select to_tsvector(''simple'', set_config(''role'',''x'',true))')",
    ):
        result = validate_sql(sql)
        assert result.ok is False
        assert result.reason == "FORBIDDEN_FUNCTION"


def test_mask_rewrite_wraps_bare_and_expression_columns() -> None:
    bare, changed = rewrite_masked_columns(
        "SELECT id, name, email FROM customers", _bundle(), _member()
    )
    assert changed is True
    assert bare.lower().count("facet_secure.mask_text") >= 2

    wrapped, changed = rewrite_masked_columns(
        "SELECT lower(name) AS x FROM customers", _bundle(), _member()
    )
    assert changed is True
    assert "facet_secure.mask_text" in wrapped
    assert "lower(name)" not in wrapped.lower().replace(" ", "")

    nested, changed = rewrite_masked_columns(
        "SELECT row_to_json(t) AS j FROM (SELECT id, name, email FROM customers) t",
        _bundle(),
        _member(),
    )
    assert changed is True
    assert nested.lower().count("facet_secure.mask_text") >= 2


def test_aggregate_only_rejects_min_max_and_guards_small_filters() -> None:
    tables = {"public.orders"}
    assert check_aggregate_only_sql("SELECT max(amount) FROM orders", aggregate_only_tables=tables).ok is False
    assert check_aggregate_only_sql(
        "SELECT sum(amount) FILTER (WHERE id = 3) FROM orders",
        aggregate_only_tables=tables,
    ).ok is False
    assert check_aggregate_only_sql(
        "SELECT avg(CASE WHEN id = 3 THEN amount END) FROM orders",
        aggregate_only_tables=tables,
    ).ok is False
    assert check_aggregate_only_sql(
        "SELECT sum(amount) FROM orders WHERE id <> 3",
        aggregate_only_tables=tables,
    ).ok is False
    guarded = inject_min_group_size("SELECT sum(amount) FROM orders WHERE id = 3 /* limit */", 5)
    assert "having" in guarded.lower()
    assert "count(*)>=5" in guarded.lower().replace(" ", "")
    assert "/*" not in guarded


def test_weak_secrets_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    assert secret_is_weak("")
    assert secret_is_weak("facet-dev-secret")
    assert secret_is_weak("replace-with-openssl-rand-hex-32")
    monkeypatch.delenv("FACET_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="FACET_SECRET"):
        load_facet_secret(demo=False)
    monkeypatch.setenv("FACET_SECRET", "replace-with-openssl-rand-hex-32")
    with pytest.raises(RuntimeError, match="FACET_SECRET"):
        load_facet_secret(demo=False)


@pytest.mark.asyncio
async def test_admin_pat_cannot_use_control_plane(tmp_path) -> None:
    app = create_app(tmp_path, demo=False)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/auth/login", json={"email": "admin@example.com", "password": "admin"}
        )
        session = login.json()["token"]
        pat = (
            await client.post("/auth/pat", headers={"Authorization": f"Bearer {session}"})
        ).json()["token"]
        denied = await client.get("/people", headers={"Authorization": f"Bearer {pat}"})
        assert denied.status_code == 403
        allowed = await client.get("/people", headers={"Authorization": f"Bearer {session}"})
        assert allowed.status_code == 200
        exported = await client.get(
            "/export.yaml", headers={"Authorization": f"Bearer {session}"}
        )
        assert exported.status_code == 200
        assert "yaml" in exported.json()
