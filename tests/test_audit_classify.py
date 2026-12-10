# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from facet_core.audit.classify import (
    classify_access_kind,
    classify_block_kind,
    enrich_audit_event,
)


def test_classify_aggregate_vs_row() -> None:
    assert (
        classify_access_kind(
            verdict="allow",
            sql="SELECT region, COUNT(*) FROM customers GROUP BY region",
        )
        == "aggregate"
    )
    assert (
        classify_access_kind(verdict="allow", sql="SELECT id, name FROM customers")
        == "row_access"
    )
    assert classify_access_kind(verdict="reveal") == "reveal"


def test_classify_block_kinds() -> None:
    assert (
        classify_block_kind(
            verdict="blocked",
            error="TABLE_DENIED",
            reason="groups cannot query public.invoices",
        )
        == "unauthorized_table"
    )
    assert (
        classify_block_kind(
            verdict="blocked",
            error="AGGREGATE_ONLY",
            reason="Individual rows are blocked.",
        )
        == "unauthorized_row"
    )
    assert (
        classify_block_kind(
            verdict="blocked",
            error="AGGREGATE_ONLY",
            reason="min group size k-anonymity",
        )
        == "aggregation_policy"
    )


def test_enrich_legacy_event() -> None:
    ev = enrich_audit_event(
        {
            "verdict": "allow",
            "original_sql": "SELECT COUNT(*) FROM public.customers",
            "principal_email": "a@b.com",
            "row_count": 3,
        }
    )
    assert ev["access_kind"] == "aggregate"
    assert "customers" in ev["tables"][0]
    assert ev["decision"] == "Allowed"
    assert "Aggregation" in ev["security_summary"]
