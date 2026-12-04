# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_app_env(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
):
    """Keep unit tests from inheriting a developer FACET_DATA_DIR / FACET_APP_DSN."""
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    # Do not delete FACET_DATA_DIR globally - create_app(tmp_path) must win via explicit data_dir.
    # Still clear it so accidental AppStore() calls without data_dir stay isolated.
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path_factory.mktemp("facet-data-env")))
    monkeypatch.delenv("FACET_SECRET", raising=False)
    # Avoid cross-test login rate-limit bleed (except dedicated rate-limit tests).
    if "test_login_rate_limit" not in request.node.nodeid:
        monkeypatch.setenv("FACET_LOGIN_MAX_ATTEMPTS", "0")
    try:
        from facet_server.api import app as app_module

        app_module._LOGIN_ATTEMPTS.clear()
    except Exception:  # noqa: BLE001
        pass
    yield
