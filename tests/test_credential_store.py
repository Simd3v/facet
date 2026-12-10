# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path

import pytest
from facet_server.credentials import decrypt_secret, encrypt_secret, key_strength
from facet_server.dsn_util import assert_remote_link, tls_label
from facet_server.store.app_db import AppStore


def test_remote_link_requires_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FACET_SECRET", "a" * 32)
    with pytest.raises(ValueError, match="TLS"):
        assert_remote_link("postgresql://u:p@db.example:5432/app")
    assert_remote_link("postgresql://u:p@db.example:5432/app?sslmode=verify-full")
    assert_remote_link("postgresql://u:p@db.example:5432/app?sslmode=require")
    assert_remote_link("postgresql://u:p@127.0.0.1:5432/app")


def test_remote_link_requires_a_real_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FACET_SECRET", "facet-dev-secret")
    with pytest.raises(ValueError, match="FACET_SECRET"):
        assert_remote_link("postgresql://u:p@db.example:5432/app?sslmode=verify-full")
    assert key_strength() == "weak"


def test_saved_login_is_encrypted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("FACET_SECRET", "a" * 32)
    monkeypatch.delenv("FACET_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("FACET_ADMIN_PASSWORD", raising=False)

    store = AppStore(tmp_path, demo=False)
    plain = "postgresql://reader:s3cret@db.example:5432/app?sslmode=verify-full"
    store.set_business_dsn(plain)
    assert store.business_dsn_storage() == "encrypted"
    assert store.get_business_dsn() == plain
    stored = store._business_dsn_row()
    assert stored is not None and "s3cret" not in stored
    assert decrypt_secret(encrypt_secret("hello")) == "hello"

    store.set_business_dsn(None)
    assert store.get_business_dsn() is None
    assert store.business_dsn_storage() == "missing"


def test_tls_label() -> None:
    assert tls_label("postgresql://u:p@127.0.0.1/app") == "local"
    assert tls_label("postgresql://u:p@db.example/app?sslmode=verify-full") == "verified"
    assert tls_label("postgresql://u:p@db.example/app?sslmode=require") == "encrypted"
    assert tls_label("postgresql://u:p@db.example/app") == "off"
