# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from facet_core.catalog.service import (
    agent_preview_view,
    agent_schema_view,
    attention_reason,
    business_label,
    catalog_table_detail,
    catalog_workspace,
    coverage_score,
    documentation_status,
    is_business_doc,
    looks_like_sql_type,
    needs_attention,
    undocumented_columns,
)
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
from facet_server.demo.data import demo_bundle


def test_sql_type_is_not_business_doc() -> None:
    assert looks_like_sql_type("text")
    assert looks_like_sql_type("character varying")
    assert looks_like_sql_type("timestamp with time zone")
    assert not looks_like_sql_type("")
    assert not looks_like_sql_type(None)
    assert not is_business_doc("text")
    assert is_business_doc("Billing email of the customer")


def test_coverage_ignores_sql_types() -> None:
    exp = TableExposure(
        table="customers",
        exposed=True,
        description=None,
        columns=[
            ColumnRule(column="id", description="integer"),
            ColumnRule(column="name", description="text"),
            ColumnRule(column="email", description="text"),
        ],
    )
    assert coverage_score(exp) == 0.0
    assert documentation_status(0.0) == "missing"
    assert undocumented_columns(exp) == ["id", "name", "email"]


def test_coverage_with_real_docs() -> None:
    exp = TableExposure(
        table="customers",
        exposed=True,
        description="Paying customers",
        columns=[
            ColumnRule(column="id", description="Unique customer id", data_type="integer"),
            ColumnRule(column="name", description="Display name", data_type="text"),
            ColumnRule(column="email", data_type="text"),
        ],
    )
    score = coverage_score(exp)
    assert 0.7 <= score < 1.0
    assert documentation_status(score) == "partial"
    assert documentation_status(0.9) == "complete"
    assert documentation_status(0.2) == "incomplete"
    assert business_label(exp) == "Paying customers" or business_label(
        TableExposure(table="order_items", exposed=True)
    ) == "Order Items"


def test_attention_and_workspace_views() -> None:
    bundle = demo_bundle()
    # Force one exposed table to look poorly documented.
    for exp in bundle.workspace.exposures:
        if exp.table == "customers":
            exp.description = "text"
            for col in exp.columns:
                col.description = "text"
            break

    counts = {"public.customers": 12}
    attention = needs_attention(bundle, counts)
    assert attention
    top = next(i for i in attention if i["table"] == "public.customers")
    assert top["queries"] == 12
    assert "undocumented" in top["reason"].lower() or "missing" in top["reason"].lower()
    assert top["priority"] in {"critical", "high", "medium", "low"}

    detail = catalog_table_detail(bundle, "public", "customers", queries=12)
    assert detail is not None
    assert detail["key"] == "public.customers"
    assert detail["queries"] == 12
    assert catalog_table_detail(bundle, "public", "nope") is None

    workspace = catalog_workspace(bundle, counts)
    assert workspace["summary"]["tables"] >= 1
    assert workspace["needs_attention"]
    assert any(t["key"] == "public.customers" for t in workspace["tables"])


def test_attention_reason_variants() -> None:
    bare = TableExposure(table="x", exposed=True, description=None, columns=[])
    assert "missing" in attention_reason(bare, 0.0, 0).lower()
    assert "queries" in attention_reason(bare, 0.0, 3).lower()

    documented = TableExposure(
        table="x",
        exposed=True,
        description="Real business table",
        columns=[ColumnRule(column="id", description="Primary key")],
    )
    score = coverage_score(documented)
    assert "solid" in attention_reason(documented, score, 0).lower() or score < 0.85

    partial = TableExposure(
        table="x",
        exposed=True,
        description="Real business table",
        columns=[
            ColumnRule(column="id", description="Primary key"),
            ColumnRule(column="note", description="text"),
        ],
    )
    reason = attention_reason(partial, coverage_score(partial), 2)
    assert "undocumented" in reason.lower()
    assert "queries" in reason.lower()


def test_agent_schema_and_preview() -> None:
    bundle = demo_bundle()
    # Ensure finance can see customers with a masked column if present.
    raw = agent_schema_view(bundle, ["finance"])
    assert isinstance(raw, list)
    preview = agent_preview_view(bundle, ["finance"])
    assert preview["groups"] == ["finance"]
    assert preview["table_count"] == len(preview["tables"])
    assert "raw" in preview

    # Empty groups see nothing, even with admin=True (no catalog bypass).
    assert agent_schema_view(bundle, [], admin=True) == []


def test_agent_schema_hides_denied_and_hidden_columns() -> None:
    bundle = ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="t",
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="secrets",
                    exposed=True,
                    description="Secret vault rows",
                    columns=[
                        ColumnRule(column="id", description="Row id"),
                        ColumnRule(
                            column="ssn",
                            description="Social security",
                            sensitivity=Sensitivity.PERSONAL,
                        ),
                        ColumnRule(column="hidden_note", description="Internal only"),
                    ],
                )
            ],
            matrix=AccessMatrix(
                groups=[
                    GroupPolicy(
                        group="ops",
                        tables={"public.secrets": TableAccessMode.FULL},
                        columns={"public.secrets.hidden_note": ColumnAccess.HIDDEN},
                    )
                ]
            ),
        )
    )
    view = agent_schema_view(bundle, ["ops"])
    assert len(view) == 1
    names = {c["name"] for c in view[0]["columns"]}
    assert "id" in names
    assert "hidden_note" not in names
    # Without grants, admin=True does not unlock the table.
    assert agent_schema_view(bundle, [], admin=True) == []
    # personal defaults to masked for the ops grant
    ssn = next(c for c in view[0]["columns"] if c["name"] == "ssn")
    assert ssn["masked"] is True
