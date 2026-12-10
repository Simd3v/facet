# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Excluded and pseudonymized columns cannot leave a table under another name."""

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
from facet_core.sql.column_guard import check_column_references, null_bare_excluded_columns
from facet_ext.interfaces import Principal

MEMBER = Principal(id="u1", email="m@x", groups=["team"], roles=["member"])
ADMIN = Principal(id="a", email="a@x", groups=[], roles=["admin"])


def _bundle(*, aggregate: bool = False) -> ConfigBundle:
    team = GroupPolicy(
        group="team",
        tables={
            "public.customers": (
                TableAccessMode.AGGREGATE_ONLY if aggregate else TableAccessMode.FULL
            ),
            "public.orders": TableAccessMode.FULL,
        },
        columns={
            "public.customers.secret": ColumnAccess.HIDDEN,
            "public.customers.email": ColumnAccess.MASKED,
        },
    )
    admins = GroupPolicy(
        group="workspace_admins",
        tables={"public.customers": TableAccessMode.FULL, "public.orders": TableAccessMode.FULL},
        columns={"public.customers.secret": ColumnAccess.HIDDEN},
    )
    return ConfigBundle(
        workspace=WorkspaceConfig(
            exposures=[
                TableExposure(
                    table="customers",
                    exposed=True,
                    columns=[
                        ColumnRule(column="id"),
                        ColumnRule(column="email"),
                        ColumnRule(column="secret"),
                    ],
                ),
                TableExposure(
                    table="orders",
                    exposed=True,
                    columns=[ColumnRule(column="id"), ColumnRule(column="secret")],
                ),
            ],
            matrix=AccessMatrix(groups=[team, admins]),
        )
    )


def _check(sql: str, principal: Principal = MEMBER, *, aggregate: bool = False, rels=None):
    relations = rels or ["public.customers"]
    return check_column_references(sql, _bundle(aggregate=aggregate), principal, relations)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, email FROM customers",
        "SELECT * FROM customers",
        "SELECT c.* FROM customers c",
        "SELECT count(*) FROM customers",
        "SELECT upper(email) AS e FROM customers",
        # Kept by name in the result: the engine strips it and explains why.
        "SELECT id, secret FROM customers",
    ],
)
def test_allowed_shapes(sql: str) -> None:
    assert _check(sql).ok, sql


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        ("SELECT secret AS s FROM customers", "EXCLUDED_COLUMN"),
        ("SELECT upper(c.secret) FROM customers c", "EXCLUDED_COLUMN"),
        ("SELECT id FROM customers WHERE secret = 'x'", "EXCLUDED_COLUMN"),
        ("SELECT x FROM (SELECT secret AS x FROM customers) s", "EXCLUDED_COLUMN"),
        ("WITH s AS (SELECT secret FROM customers) SELECT * FROM s", "EXCLUDED_COLUMN"),
        ("SELECT c::text FROM customers c", "WHOLE_ROW_REFERENCE"),
        ("SELECT customers FROM customers", "WHOLE_ROW_REFERENCE"),
        ("SELECT concat(c) FROM customers c", "WHOLE_ROW_REFERENCE"),
        ("SELECT code FROM customers AS t(i, e, code)", "ALIAS_COLUMN_LIST"),
        ("SELECT concat(c.*) FROM customers c", "STAR_IN_EXPRESSION"),
        ("SELECT secret FROM customers UNION SELECT 'x'", "EXCLUDED_COLUMN"),
        ("SELECT (SELECT secret FROM customers LIMIT 1)", "EXCLUDED_COLUMN"),
    ],
)
def test_refused_shapes(sql: str, reason: str) -> None:
    res = _check(sql)
    assert not res.ok, sql
    assert res.reason == reason, (sql, res.reason)


def test_admins_follow_their_own_column_rules() -> None:
    assert not _check("SELECT secret AS s FROM customers", ADMIN).ok
    assert not _check("SELECT c::text FROM customers c", ADMIN).ok
    assert _check("SELECT id, email FROM customers", ADMIN).ok


def test_qualified_reference_checks_the_right_table() -> None:
    rels = ["public.customers", "public.orders"]
    # orders.secret is visible: no rule on orders.
    assert _check(
        "SELECT o.secret AS s FROM orders o JOIN customers c ON c.id = o.id", rels=rels
    ).ok
    assert not _check(
        "SELECT c.secret AS s FROM orders o JOIN customers c ON c.id = o.id", rels=rels
    ).ok


def test_aggregate_only_tables_are_left_to_the_aggregate_guard() -> None:
    assert _check("SELECT count(secret) FROM customers", aggregate=True).ok


def test_tables_without_rules_are_not_parsed() -> None:
    assert _check("SELECT anything FROM orders", rels=["public.orders"]).ok


def test_masked_columns_follow_the_excluded_rule_when_masked_by_name() -> None:
    bundle, rels = _bundle(), ["public.customers"]
    assert check_column_references("SELECT email FROM customers", bundle, MEMBER, rels).ok
    assert check_column_references("SELECT c.email FROM customers c", bundle, MEMBER, rels).ok
    for sql in ("SELECT email AS e FROM customers", "SELECT id FROM customers ORDER BY email"):
        # With the per-group views, expressions run on tokens and stay allowed.
        assert check_column_references(sql, bundle, MEMBER, rels).ok
        refused = check_column_references(sql, bundle, MEMBER, rels, masked_by_name=True)
        assert refused.reason == "MASKED_COLUMN"
    bare = check_column_references("SELECT email FROM customers", bundle, MEMBER, rels, masked_by_name=True)
    assert bare.ok


@pytest.mark.parametrize(
    ("sql", "expected", "nulled"),
    [
        ("SELECT id, secret FROM customers", "SELECT id, NULL AS secret FROM customers", ["secret"]),
        ("SELECT c.secret, c.id FROM customers c", "SELECT NULL AS secret, c.id FROM customers AS c", ["secret"]),
        # Masked columns are read through the views as tokens: left alone.
        ("SELECT id, email FROM customers", "SELECT id, email FROM customers", []),
        # Another table's column of the same name is not touched.
        (
            "SELECT o.secret FROM orders o JOIN customers c ON c.id = o.id",
            "SELECT o.secret FROM orders o JOIN customers c ON c.id = o.id",
            [],
        ),
    ],
)
def test_bare_excluded_columns_become_null_under_their_name(sql, expected, nulled) -> None:
    rels = ["public.customers", "public.orders"]
    out, replaced = null_bare_excluded_columns(sql, _bundle(), MEMBER, rels)
    assert out == expected
    assert replaced == nulled
