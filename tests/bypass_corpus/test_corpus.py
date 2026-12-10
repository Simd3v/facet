# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from facet_core.sql.aggregate_guard import check_aggregate_only_sql
from facet_core.sql.validator import validate_sql

CASES = yaml.safe_load((Path(__file__).parent / "cases.yaml").read_text())["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_bypass_corpus(case: dict) -> None:
    result = validate_sql(case["sql"])
    if result.ok and case.get("aggregate_only"):
        result = check_aggregate_only_sql(
            case["sql"], aggregate_only_tables=set(case["aggregate_only"])
        )
    if case["verdict"] == "blocked":
        assert not result.ok, f"expected block for {case['id']}: {case['sql']}"
        if "reason" in case:
            assert result.reason == case["reason"]
    else:
        assert result.ok, f"expected allow for {case['id']}: {result.reason} {result.plain_reason}"
