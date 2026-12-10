# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Native SQL must grant SET ROLE (PG16), mask via views, and omit hidden columns."""

from __future__ import annotations

from facet_core.native.compiler import compile_native_sql
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    Sensitivity,
    TableAccessMode,
    TableExposure,
    WorkspaceConfig,
)


def test_compiler_emits_masked_views_and_no_runtime_admin_set() -> None:
    bundle = ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="customers",
                    exposed=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column="email", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="card_last4"),
                    ],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="team",
                        tables={"public.customers": TableAccessMode.FULL},
                        columns={
                            "public.customers.email": ColumnAccess.MASKED,
                            "public.customers.card_last4": ColumnAccess.HIDDEN,
                        },
                    )
                ]
            ),
        )
    )
    sql = compile_native_sql(bundle)
    assert "facet_admin" in sql
    assert "insufficient_privilege" in sql
    assert "undefined_object" in sql
    assert "WITH SET TRUE" in sql
    assert "CURRENT_USER" in sql
    assert "m_team__public__customers" in sql
    assert "security_barrier=true" in sql
    assert "facet_secure.mask_text" in sql
    assert "GRANT SELECT ON" in sql and "facet_secure" in sql
    assert 'GRANT SELECT ("id", "email")' not in sql
    assert "card_last4" not in sql.split("CREATE VIEW")[1].split(";")[0]
    assert "DROP VIEW IF EXISTS" in sql
    assert "REVOKE ALL ON" in sql
    assert "REVOKE %I FROM %I', 'facet_admin', 'facet_runtime'" in sql or (
        "REVOKE" in sql and "facet_admin" in sql and "facet_runtime" in sql
    )
    # Runtime must not receive SET on facet_admin.
    assert "GRANT %I TO %I WITH SET TRUE, INHERIT FALSE', 'facet_admin', 'facet_runtime'" not in sql
