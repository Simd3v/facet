# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Native masked views and relation rewrite."""

from __future__ import annotations

from facet_core.native.compiler import compile_native_sql
from facet_core.native.views import masked_view_fq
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
from facet_core.sql.view_rewrite import rewrite_to_masked_views
from facet_ext.interfaces import Principal


def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            enforcement_mode="native",
            last_native_sync_at=1.0,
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
                        row_filters={"public.customers": "region = {user.region}"},
                    )
                ]
            ),
        )
    )


def test_view_rewrite_replaces_base_table() -> None:
    sql, changed, err = rewrite_to_masked_views(
        "SELECT name, email FROM customers",
        _bundle(),
        Principal(id="m1", email="m@example.com", groups=["team"], roles=["member"]),
    )
    assert err is None
    assert changed is True
    assert masked_view_fq("team", "public", "customers") in sql.replace('"', "")
    assert "public.customers" not in sql.lower().replace('"', "")


def test_view_rewrite_rejects_column_alias_list() -> None:
    sql, changed, err = rewrite_to_masked_views(
        "SELECT n, e FROM customers AS t(i, n, e)",
        _bundle(),
        Principal(id="m1", email="m@example.com", groups=["team"], roles=["member"]),
    )
    assert changed is False
    assert err == "ALIAS_COLUMN_LIST"
    assert sql.startswith("SELECT")


def test_compiler_bakes_row_filter_into_view() -> None:
    sql = compile_native_sql(_bundle())
    assert "nullif(current_setting('facet.region'" in sql
    assert "m_team__public__customers" in sql
