# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""F8 / F9 / F10: mask tokens and reveal must not leak cleartext to AI clients."""

from __future__ import annotations

import hashlib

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
from facet_core.sql.rewriter import mask_value
from facet_ext.interfaces import Principal
from facet_gateway.engine import QueryEngine
from facet_gateway.mcp.server import _bind_certified_sql


def _bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="ws",
            exposures=[
                TableExposure(
                    schema_name="public",
                    table="customers",
                    exposed=True,
                    columns=[
                        ColumnRule(column="name", sensitivity=Sensitivity.PERSONAL),
                        ColumnRule(column="email", sensitivity=Sensitivity.PERSONAL),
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


def test_mask_key_differs_per_secret() -> None:
    a = hashlib.sha256(b"facet-mask-v1:secret-aaaa").digest()
    b = hashlib.sha256(b"facet-mask-v1:secret-bbbb").digest()
    assert mask_value("Alice Martin", key=a) != mask_value("Alice Martin", key=b)


def test_emails_get_distinct_tokens_not_shared_placeholder() -> None:
    key = hashlib.sha256(b"facet-mask-v1:test-secret").digest()
    engine = QueryEngine(_bundle(), mask_key=key, demo_db={})
    principal = Principal(
        id="u1",
        email="member@example.com",
        groups=["team"],
        roles=["member"],
        attributes={},
        client="claude-code",
    )
    rows, _ = engine._post_process(
        [
            {"name": "Alice Martin", "email": "alice@example.com"},
            {"name": "Bob Durand", "email": "bob@example.com"},
        ],
        principal,
        ["public.customers"],
    )
    assert rows[0]["email"] != rows[1]["email"]
    assert rows[0]["email"].startswith("tok_")
    assert "[email]" not in rows[0]["email"]
    assert "email__reveal" not in rows[0]
    assert "name__reveal" not in rows[0]


def test_ui_client_gets_reveal_link_ai_does_not() -> None:
    key = hashlib.sha256(b"facet-mask-v1:test-secret").digest()
    engine = QueryEngine(_bundle(), mask_key=key, reveal_store={})
    ui = Principal(
        id="u1",
        email="admin@example.com",
        groups=["team"],
        roles=["admin"],
        attributes={},
        client="playground",
    )
    ai = Principal(
        id="u1",
        email="admin@example.com",
        groups=["team"],
        roles=["admin"],
        attributes={},
        client="claude-code",
    )
    ui_rows, _ = engine._post_process(
        [{"name": "Alice Martin", "email": "alice@example.com"}], ui, ["public.customers"]
    )
    ai_rows, _ = engine._post_process(
        [{"name": "Alice Martin", "email": "alice@example.com"}], ai, ["public.customers"]
    )
    assert "name__reveal" in ui_rows[0]
    assert ui_rows[0]["name"] in engine.reveal_store
    assert "name__reveal" not in ai_rows[0]


def test_certified_sql_escapes_quotes() -> None:
    sql = _bind_certified_sql(
        "SELECT * FROM t WHERE name = :name AND region = :region",
        {"name": "O'Brien", "region": "eu"},
    )
    assert "O''Brien" in sql
    assert "region = 'eu'" in sql
    assert "O'Brien" not in sql.replace("O''Brien", "")
