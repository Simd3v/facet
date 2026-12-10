# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    TableExposure,
    WorkspaceConfig,
)
from facet_core.sql.rewriter import apply_row_filters
from facet_ext.interfaces import Principal
from hypothesis import given, settings
from hypothesis import strategies as st


def _bundle(hidden: str = "salary") -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="t",
            exposures=[
                TableExposure(
                    table="employees",
                    exposed=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column=hidden),
                        ColumnRule(column="region"),
                    ],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="finance",
                        tables={"public.employees": True},
                        columns={f"public.employees.{hidden}": ColumnAccess.HIDDEN},
                    )
                ]
            ),
        )
    )


@given(st.sampled_from(["salary", "ssn", "phone"]))
@settings(max_examples=20)
def test_hidden_column_never_visible_in_agent_schema(col: str) -> None:
    from facet_core.catalog.service import agent_schema_view

    bundle = _bundle(col)
    view = agent_schema_view(bundle, ["finance"])
    names = {c["name"] for t in view for c in t["columns"]}
    assert col not in names


def test_missing_attribute_fails_closed_for_rows() -> None:
    bundle = _bundle()
    bundle.workspace.matrix.groups[0].row_filters = {
        "public.employees": "region = {user.region}"
    }
    principal = Principal(id="u", groups=["finance"], attributes={})
    result = apply_row_filters(
        "SELECT id FROM public.employees",
        bundle,
        principal,
        ["public.employees"],
    )
    assert any("missing user attribute" in f or "false" in f for f in result.row_filters)


def test_non_member_cannot_access_table() -> None:
    bundle = _bundle()
    assert not bundle.may_access_table(["ops"], "public", "employees")
    assert bundle.may_access_table(["finance"], "public", "employees")
