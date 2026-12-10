# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Refuse missing, short, or publicly known FACET_SECRET values outside demo mode."""

from __future__ import annotations

import os

WEAK_SECRETS = frozenset(
    {
        "",
        "facet-dev-secret",
        "change-me",
        "changeme",
        "secret",
        "password",
        "admin",
        "replace-with-openssl-rand-hex-32",
        "replace-me",
        "local-dev-only-replace-me-32b",
    }
)


def secret_is_weak(secret: str) -> bool:
    value = (secret or "").strip()
    return len(value) < 16 or value.lower() in WEAK_SECRETS or value in WEAK_SECRETS


def load_facet_secret(*, demo: bool = False) -> str:
    """Return the signing secret. Demo mode may fall back to a local placeholder."""
    secret = (os.environ.get("FACET_SECRET") or "").strip()
    if demo:
        return secret or "facet-dev-secret"
    if secret_is_weak(secret):
        raise RuntimeError(
            "FACET_SECRET is missing, too short, or a known placeholder. "
            "Set a random secret of at least 16 characters before starting Facet."
        )
    return secret
