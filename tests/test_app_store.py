# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path

import pytest
from facet_server.store.app_db import AppStore, resolve_app_database_url


def test_resolve_default_sqlite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    url = resolve_app_database_url(tmp_path)
    assert url.startswith("sqlite:///")
    assert url.endswith("facet.db")


def test_resolve_postgres_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FACET_APP_DSN", "postgresql://facet:pw@db:5432/facet_app")
    url = resolve_app_database_url()
    assert url.startswith("postgresql+psycopg://")


def test_admin_bootstrap_and_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("FACET_ADMIN_EMAIL", "owner@example.com")
    monkeypatch.setenv("FACET_ADMIN_PASSWORD", "s3cret")

    store = AppStore(tmp_path, demo=False)
    assert "admin" in store.users
    assert store.users["admin"]["email"] == "owner@example.com"

    store.users["alice"] = {
        "id": "alice",
        "email": "alice@example.com",
        "display_name": "Alice",
        "password_hash": store.users["admin"]["password_hash"],
        "groups": ["ops"],
        "roles": ["member"],
        "attributes": {},
    }
    store.bundle.workspace.name = "Persisted Workspace"
    store.save_bundle_now()

    # Re-open store on the same SQLite file: users + bundle survive.
    store2 = AppStore(tmp_path, demo=False)
    assert "admin" in store2.users
    assert "alice" in store2.users
    assert store2.users["admin"]["email"] == "owner@example.com"
    assert store2.bundle.workspace.name == "Persisted Workspace"
    # Second boot must not recreate / overwrite admin from env
    assert store2.users["admin"]["password_hash"] == store.users["admin"]["password_hash"]


def test_no_admin_without_explicit_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("FACET_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("FACET_ADMIN_PASSWORD", raising=False)
    store = AppStore(tmp_path, demo=False)
    assert store.users == {}

    monkeypatch.setenv("FACET_ADMIN_EMAIL", "owner@example.com")
    monkeypatch.delenv("FACET_ADMIN_PASSWORD", raising=False)
    assert AppStore(tmp_path, demo=False).users == {}


def test_bootstrap_rejects_localhost_admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("FACET_ADMIN_EMAIL", "admin@localhost")
    monkeypatch.setenv("FACET_ADMIN_PASSWORD", "s3cret")
    assert AppStore(tmp_path, demo=False).users == {}


def test_bootstrap_skipped_when_users_exist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("FACET_ADMIN_EMAIL", "first@example.com")
    monkeypatch.setenv("FACET_ADMIN_PASSWORD", "one")
    AppStore(tmp_path, demo=False)

    monkeypatch.setenv("FACET_ADMIN_EMAIL", "second@example.com")
    monkeypatch.setenv("FACET_ADMIN_PASSWORD", "two")
    again = AppStore(tmp_path, demo=False)
    assert again.users["admin"]["email"] == "first@example.com"


def test_access_requests_and_notifications_persist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    store = AppStore(tmp_path, demo=False)
    req = store.create_access_request(
        {
            "requester_id": "alice",
            "requester_email": "alice@example.com",
            "group": "ops",
            "schema_name": "public",
            "table": "customers",
            "reason": "need it",
            "requested_table_mode": "full",
        }
    )
    assert store.find_pending_access_request(
        requester_id="alice",
        group="ops",
        schema_name="public",
        table="customers",
        column=None,
    )
    notif = store.create_notification(
        {
            "user_id": "admin",
            "kind": "access_request_raised",
            "title": "New access request",
            "body": "alice asked",
            "href": "/requests",
            "payload": {"request_id": req["id"]},
        }
    )
    assert store.count_unread_notifications("admin") == 1
    assert store.mark_notification_read(notif["id"], "admin") is True
    assert store.mark_notification_read(notif["id"], "alice") is False

    store2 = AppStore(tmp_path, demo=False)
    assert store2.get_access_request(req["id"])["status"] == "pending"
    assert store2.list_notifications(user_id="admin")
    assert store2.count_unread_notifications("admin") == 0


def test_revoked_pat_stays_revoked_after_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    monkeypatch.delenv("FACET_APP_DSN", raising=False)
    monkeypatch.setenv("FACET_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("FACET_ADMIN_EMAIL", "owner@example.com")
    monkeypatch.setenv("FACET_ADMIN_PASSWORD", "s3cret")
    store = AppStore(tmp_path, demo=False)
    store.sessions["pat_revoked"] = {"user_id": "admin", "client": "cursor", "created_at": 1.0}
    store.sessions["pat_kept"] = {"user_id": "admin", "client": "cursor", "created_at": 1.0}

    reloaded = AppStore(tmp_path, demo=False)
    cid = hashlib.sha256(b"pat_revoked").hexdigest()
    assert reloaded.revoke_connection(cid) is True

    after = AppStore(tmp_path, demo=False)
    ids = {c["id"] for c in after.list_connections()}
    assert cid not in ids
    assert hashlib.sha256(b"pat_kept").hexdigest() in ids
