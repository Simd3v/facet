# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import statistics
import time

from facet_core.sql.validator import validate_sql

SQL = "SELECT c.id, c.name, s.carrier FROM customers c JOIN shipments s ON s.customer_id = c.id WHERE c.region = 'eu'"


def test_validator_p95_under_20ms() -> None:
    # Warmup
    for _ in range(20):
        validate_sql(SQL)
    samples: list[float] = []
    for _ in range(200):
        t0 = time.perf_counter()
        validate_sql(SQL)
        samples.append((time.perf_counter() - t0) * 1000)
    samples.sort()
    p95 = samples[int(len(samples) * 0.95)]
    # Budget from spec: <20ms p95 outside query execution (parser/rewrite path)
    assert p95 < 20.0, f"p95={p95:.3f}ms mean={statistics.mean(samples):.3f}ms"
