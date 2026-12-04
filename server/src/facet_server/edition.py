# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Product edition gates.

OSS = one Postgres connection per install.
Cloud = multi-connection / multi-workspace (proprietary registry).
"""

from __future__ import annotations

import os

EDITION_OSS = "oss"
EDITION_CLOUD = "cloud"


def edition() -> str:
    raw = (os.environ.get("FACET_EDITION") or EDITION_OSS).strip().lower()
    return EDITION_CLOUD if raw == EDITION_CLOUD else EDITION_OSS


def is_cloud() -> bool:
    return edition() == EDITION_CLOUD


def max_postgres_connections() -> int | None:
    """None = unlimited (Cloud). 1 = OSS hard limit."""
    if is_cloud():
        return None
    return 1


def edition_public() -> dict:
    return {
        "edition": edition(),
        "max_postgres_connections": max_postgres_connections(),
        "multi_workspace": is_cloud(),
    }
