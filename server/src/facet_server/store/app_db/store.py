# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from facet_core.policy.model import AccessMatrix, ConfigBundle, WorkspaceConfig
from facet_ext.interfaces import AuditSink, PolicyStore, Principal, UsageMeter
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, sessionmaker

from facet_server.credentials import decrypt_secret, encrypt_secret, key_strength, storage_label
from facet_server.store.app_db.engine import create_app_engine, resolve_app_database_url
from facet_server.store.app_db.models import (
    AccessRequestRow,
    AuditEventRow,
    Base,
    NotificationRow,
    PolicyBundleRow,
    SessionRow,
    SettingRow,
    UsageEventRow,
    UserRow,
)

BUSINESS_DSN_KEY = "business_dsn"


def empty_bundle(workspace_id: str = "default") -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id=workspace_id or "default",
            name="Workspace",
            exposures=[],
            matrix=AccessMatrix(groups=[]),
            certified_queries=[],
        )
    )


class _PersistingMap(dict):
    """Dict that persists on write via sync callbacks."""

    def __init__(
        self,
        on_set: Callable[[str, Any], None],
        on_del: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self._on_set = on_set
        self._on_del = on_del

    def __setitem__(self, key: str, value: Any) -> None:
        super().__setitem__(key, value)
        self._on_set(key, value)

    def __delitem__(self, key: str) -> None:
        super().__delitem__(key)
        if self._on_del:
            self._on_del(key)

    def clear(self) -> None:  # type: ignore[override]
        keys = list(self.keys())
        super().clear()
        if self._on_del:
            for key in keys:
                self._on_del(key)


class AppStore(PolicyStore, AuditSink, UsageMeter):
    """Durable application store (SQLite by default, Postgres via FACET_APP_DSN)."""

    def __init__(
        self,
        data_dir: Path | None = None,
        *,
        demo: bool = False,
        database_url: str | None = None,
    ) -> None:
        self.data_dir = Path(
            data_dir
            or os.environ.get("FACET_DATA_DIR")
            or os.environ.get("FACET_DATA")
            or "data"
        )
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.demo = demo
        self.database_url = database_url or resolve_app_database_url(self.data_dir)
        self.engine = create_app_engine(self.database_url)
        Base.metadata.create_all(self.engine)
        self._ensure_session_client_column()
        self._Session = sessionmaker(self.engine, expire_on_commit=False)

        self.audit_log: list[dict[str, Any]] = []
        self.usage: list[dict[str, Any]] = []
        self.reveal_tokens: dict[str, Any] = {}
        self.demo_rows: dict[str, list[dict[str, Any]]] = {}
        self._bundles: dict[str, ConfigBundle] = {"default": empty_bundle("default")}

        self.users: _PersistingMap = _PersistingMap(self._persist_user, self._delete_user)
        self.sessions: _PersistingMap = _PersistingMap(self._persist_session, self._delete_session)

        self._load_all()
        if demo and not self.bundle.workspace.exposures:
            from facet_server.demo.data import DEMO_ROWS, demo_bundle

            self.bundle = demo_bundle()
            self.demo_rows = DEMO_ROWS
            self._persist_bundle(self.bundle.workspace.workspace_id, self.bundle.model_dump())
        elif demo:
            from facet_server.demo.data import DEMO_ROWS

            self.demo_rows = DEMO_ROWS

        self.bootstrap_admin_from_env()

    def _resolve_workspace_id(self, workspace_id: str | None = None) -> str:
        if workspace_id and str(workspace_id).strip():
            return str(workspace_id).strip()
        return "default"

    @property
    def bundle(self) -> ConfigBundle:
        wid = self._resolve_workspace_id()
        cached = self._bundles.get(wid)
        if cached is not None:
            return cached
        return self.ensure_workspace_bundle(wid)

    @bundle.setter
    def bundle(self, value: ConfigBundle) -> None:
        wid = str(value.workspace.workspace_id or "").strip() or self._resolve_workspace_id()
        if value.workspace.workspace_id != wid:
            value.workspace.workspace_id = wid
        self._bundles[wid] = value

    def ensure_workspace_bundle(self, workspace_id: str) -> ConfigBundle:
        wid = str(workspace_id or "").strip() or "default"
        cached = self._bundles.get(wid)
        if cached is not None:
            return cached
        loaded = self._load_bundle_row(wid)
        if loaded is not None:
            self._bundles[wid] = loaded
            return loaded
        created = empty_bundle(wid)
        self._bundles[wid] = created
        self._persist_bundle(wid, created.model_dump())
        return created

    def _load_bundle_row(self, workspace_id: str) -> ConfigBundle | None:
        with self._session() as db:
            row = db.get(PolicyBundleRow, workspace_id)
            if row is None:
                return None
            try:
                return ConfigBundle.model_validate(json.loads(row.bundle_json))
            except Exception:  # noqa: BLE001
                return None

    def _session(self) -> Session:
        return self._Session()

    def _ensure_session_client_column(self) -> None:
        """Add sessions.client on older SQLite files created before the column existed."""
        if not str(self.database_url).startswith("sqlite:"):
            return
        with self.engine.begin() as conn:
            cols = {row[1] for row in conn.execute(text("PRAGMA table_info(sessions)")).fetchall()}
            if "client" not in cols:
                conn.execute(text("ALTER TABLE sessions ADD COLUMN client VARCHAR(64)"))

    def _load_all(self) -> None:
        with self._session() as db:
            for row in db.scalars(select(UserRow)).all():
                dict.__setitem__(self.users, row.id, self._user_from_row(row))
            for row in db.scalars(select(SessionRow)).all():
                payload: dict[str, Any] = {"user_id": row.user_id}
                if getattr(row, "client", None):
                    payload["client"] = row.client
                if getattr(row, "created_at", None) is not None:
                    try:
                        payload["created_at"] = row.created_at.timestamp()
                    except Exception:  # noqa: BLE001
                        payload["created_at"] = None
                dict.__setitem__(self.sessions, row.token_hash, payload)
            # Prefetch every persisted workspace. Active selection is per-request.
            for bundle_row in db.scalars(select(PolicyBundleRow)).all():
                try:
                    loaded = ConfigBundle.model_validate(json.loads(bundle_row.bundle_json))
                except Exception:  # noqa: BLE001
                    continue
                wid = str(bundle_row.workspace_id or loaded.workspace.workspace_id or "default")
                loaded.workspace.workspace_id = wid
                self._bundles[wid] = loaded
            if "default" not in self._bundles:
                self._bundles["default"] = empty_bundle("default")
            audit_rows = db.scalars(
                select(AuditEventRow).order_by(AuditEventRow.id.desc()).limit(2000)
            ).all()
            self.audit_log = [json.loads(r.payload_json) for r in reversed(audit_rows)]
            usage_rows = db.scalars(
                select(UsageEventRow).order_by(UsageEventRow.id.desc()).limit(2000)
            ).all()
            self.usage = [json.loads(r.payload_json) for r in reversed(usage_rows)]

    @staticmethod
    def _user_from_row(row: UserRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "email": row.email,
            "display_name": row.display_name,
            "password_hash": row.password_hash,
            "roles": json.loads(row.roles_json or "[]"),
            "groups": json.loads(row.groups_json or "[]"),
            "attributes": json.loads(row.attributes_json or "{}"),
        }

    def _persist_user(self, user_id: str, user: dict[str, Any]) -> None:
        with self._session() as db:
            row = db.get(UserRow, user_id)
            if row is None:
                row = UserRow(id=user_id, email=user["email"], password_hash=user["password_hash"])
                db.add(row)
            row.email = user["email"]
            row.password_hash = user["password_hash"]
            row.display_name = user.get("display_name")
            row.roles_json = json.dumps(list(user.get("roles", ["member"])))
            row.groups_json = json.dumps(list(user.get("groups", [])))
            row.attributes_json = json.dumps(dict(user.get("attributes", {})))
            db.commit()

    def _delete_user(self, user_id: str) -> None:
        with self._session() as db:
            row = db.get(UserRow, user_id)
            if row is not None:
                db.delete(row)
                db.commit()

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _persist_session(self, token: str, value: Any) -> None:
        # Memory may keep the raw token; DB stores only a hash (+ optional client label).
        if isinstance(value, dict):
            user_id = str(value.get("user_id") or "")
            client = value.get("client")
        else:
            user_id = str(value)
            client = None
        if not user_id:
            return
        token_hash = self._hash_token(token)
        with self._session() as db:
            row = db.get(SessionRow, token_hash)
            if row is None:
                db.add(SessionRow(token_hash=token_hash, user_id=user_id, client=client))
            else:
                row.user_id = user_id
                if client is not None:
                    row.client = str(client)
            db.commit()

    def _delete_session(self, token: str) -> None:
        token_hash = self._hash_token(token)
        with self._session() as db:
            row = db.get(SessionRow, token_hash) or db.get(SessionRow, token)
            if row is not None:
                db.delete(row)
                db.commit()

    def _persist_bundle(self, workspace_id: str, bundle: dict[str, Any]) -> None:
        with self._session() as db:
            row = db.get(PolicyBundleRow, workspace_id)
            payload = json.dumps(bundle)
            if row is None:
                db.add(PolicyBundleRow(workspace_id=workspace_id, bundle_json=payload))
            else:
                row.bundle_json = payload
            db.commit()

    @staticmethod
    def _forbidden_bootstrap_email(email: str) -> bool:
        """Block toy/local emails that must never land in a real workspace."""
        value = (email or "").strip().lower()
        if not value or "@" not in value:
            return True
        local, _, domain = value.partition("@")
        if local == "admin" and domain in {"localhost", "local", "example.local"}:
            return True
        return domain in {"localhost", "local"}

    def bootstrap_admin_from_env(self) -> dict[str, Any] | None:
        """Create the first admin from env if the users table is empty."""
        email = (os.environ.get("FACET_ADMIN_EMAIL") or "").strip()
        password = os.environ.get("FACET_ADMIN_PASSWORD") or ""
        # No default account. Docker and Homebrew create the first admin only
        # when both values are set before the first boot.
        if not email or not password or "@" not in email:
            return None
        if self._forbidden_bootstrap_email(email):
            print(
                f"[facet] Refusing to bootstrap forbidden admin email {email!r}. "
                "Use a real mailbox, not @localhost."
            )
            return None
        with self._session() as db:
            count = db.scalar(select(func.count()).select_from(UserRow)) or 0
        if count > 0 or self.users:
            return None

        from passlib.hash import bcrypt

        user_id = "admin"
        user = {
            "id": user_id,
            "email": email,
            "display_name": "Admin",
            "password_hash": bcrypt.hash(password),
            "groups": [],
            "roles": ["admin", "editor", "member"],
            "attributes": {"region": "eu"},
        }
        self.users[user_id] = user
        print(f"[facet] Admin bootstrapped from FACET_ADMIN_EMAIL={email}")
        return user

    async def get_bundle(self, workspace_id: str) -> dict[str, Any]:
        return self.ensure_workspace_bundle(workspace_id).model_dump()

    async def put_bundle(self, workspace_id: str, bundle: dict[str, Any]) -> None:
        validated = ConfigBundle.model_validate(bundle)
        wid = str(workspace_id or validated.workspace.workspace_id or "default").strip()
        validated.workspace.workspace_id = wid
        self._bundles[wid] = validated
        self._persist_bundle(wid, validated.model_dump())

    def save_bundle_now(self) -> None:
        """Persist in-memory bundle mutations (exposures, matrix, schemas)."""
        active = self.bundle
        self._persist_bundle(active.workspace.workspace_id, active.model_dump())

    def _business_dsn_row(self) -> str | None:
        with self._session() as db:
            row = db.get(SettingRow, BUSINESS_DSN_KEY)
            if row is None:
                return None
            value = (row.value or "").strip()
            return value or None

    def business_dsn_storage(self) -> str:
        """encrypted, plaintext, or missing. Does not return the login."""
        return storage_label(self._business_dsn_row())

    def get_business_dsn(self) -> str | None:
        """Business Postgres URL linked via the UI (or last saved)."""
        stored = self._business_dsn_row()
        if not stored:
            return None
        plain = decrypt_secret(stored)
        if storage_label(stored) == "plaintext" and key_strength() == "strong":
            self.set_business_dsn(plain)
        return plain

    def set_business_dsn(self, dsn: str | None) -> None:
        """Persist or clear the linked business Postgres URL.

        A configured key encrypts the value before it is written. Disconnect
        deletes the row.
        """
        key = BUSINESS_DSN_KEY
        with self._session() as db:
            row = db.get(SettingRow, key)
            if not dsn:
                if row is not None:
                    db.delete(row)
                    db.commit()
                return
            stored = encrypt_secret(dsn)
            if row is None:
                db.add(SettingRow(key=key, value=stored))
            else:
                row.value = stored
            db.commit()

    async def emit(self, event: dict[str, Any]) -> None:
        event = {**event, "ts": time.time()}
        self.audit_log.append(event)
        if len(self.audit_log) > 10_000:
            self.audit_log = self.audit_log[-10_000:]
        with self._session() as db:
            db.add(AuditEventRow(ts=event["ts"], payload_json=json.dumps(event)))
            db.commit()

    async def record(self, event: dict[str, Any]) -> None:
        event = {**event, "ts": time.time()}
        self.usage.append(event)
        with self._session() as db:
            db.add(UsageEventRow(ts=event["ts"], payload_json=json.dumps(event)))
            db.commit()

    def principal_from_user(self, user_id: str, client: str | None = None) -> Principal | None:
        u = self.users.get(user_id)
        if not u:
            return None
        raw_attrs = dict(u.get("attributes", {}) or {})
        attributes = {str(k): str(v) for k, v in raw_attrs.items()}
        return Principal(
            id=u["id"],
            email=u["email"],
            display_name=u.get("display_name"),
            groups=list(u.get("groups", [])),
            attributes=attributes,
            roles=list(u.get("roles", ["member"])),
            client=client,
        )

    @staticmethod
    def _session_user_id(value: Any) -> str | None:
        if isinstance(value, dict):
            uid = value.get("user_id")
            return str(uid) if uid else None
        if isinstance(value, str) and value:
            return value
        return None

    @staticmethod
    def _session_client(value: Any) -> str | None:
        if isinstance(value, dict):
            client = value.get("client")
            return str(client) if client else None
        return None

    def resolve_pat(self, token: str) -> str | None:
        """Return user_id for a PAT, supporting hashed storage after restart."""
        if token in self.sessions:
            return self._session_user_id(self.sessions[token])
        hashed = self._hash_token(token)
        return self._session_user_id(self.sessions.get(hashed))

    def resolve_pat_client(self, token: str) -> str | None:
        if token in self.sessions:
            return self._session_client(self.sessions[token])
        hashed = self._hash_token(token)
        return self._session_client(self.sessions.get(hashed))

    def list_pat_clients(self) -> list[dict[str, Any]]:
        """Distinct AI client labels from minted PATs (memory + hashed DB rows)."""
        out: dict[str, dict[str, Any]] = {}
        for value in self.sessions.values():
            client = self._session_client(value)
            if not client or client == "pat":
                continue
            prev = out.get(client)
            if not prev:
                out[client] = {"client": client, "setup_issued": True, "tokens": 1}
            else:
                prev["tokens"] = int(prev.get("tokens") or 0) + 1
        return list(out.values())

    def list_connections(self) -> list[dict[str, Any]]:
        """PAT connections (hashed id). Login cookies are not listed here."""
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for key, value in self.sessions.items():
            if not isinstance(value, dict):
                continue
            user_id = self._session_user_id(value)
            if not user_id:
                continue
            cid = key if _looks_sha256(key) else self._hash_token(key)
            if cid in seen:
                continue
            seen.add(cid)
            client = self._session_client(value)
            labeled = bool(client and client not in {"pat"})
            out.append(
                {
                    "id": cid,
                    "user_id": user_id,
                    "client": client if labeled else None,
                    "client_raw": client,
                    "identification": "labeled" if labeled else "unidentified",
                    "created_at": value.get("created_at"),
                }
            )
        return out

    def revoke_user_pats(self, user_id: str) -> int:
        """Drop every PAT belonging to this user. Login sessions are versioned separately."""
        removed = 0
        for key, value in list(self.sessions.items()):
            if self._session_user_id(value) != str(user_id):
                continue
            del self.sessions[key]
            self._delete_session_by_hash(key if len(key) == 64 else self._hash_token(key))
            removed += 1
        return removed

    def revoke_connection(self, connection_id: str) -> bool:
        """Invalidate a PAT by hashed id. Audit history is retained."""
        if connection_id in self.sessions:
            del self.sessions[connection_id]
            return True
        for key in list(self.sessions.keys()):
            if self._hash_token(key) == connection_id:
                del self.sessions[key]
                return True
        return self._delete_session_by_hash(connection_id)

    def _delete_session_by_hash(self, token_hash: str) -> bool:
        with self._session() as db:
            row = db.get(SessionRow, token_hash)
            if row is not None:
                db.delete(row)
                db.commit()
                return True
        return False

    @staticmethod
    def _access_request_from_row(row: AccessRequestRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "requester_id": row.requester_id,
            "requester_email": row.requester_email,
            "group": row.group_name,
            "schema_name": row.schema_name,
            "table": row.table_name,
            "column": row.column_name,
            "requested_table_mode": row.requested_table_mode,
            "requested_column_access": row.requested_column_access,
            "reason": row.reason or "",
            "status": row.status,
            "reviewer_id": row.reviewer_id,
            "reviewer_email": row.reviewer_email,
            "decision_note": row.decision_note,
            "created_at": row.created_at,
            "decided_at": row.decided_at,
        }

    def create_access_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        import secrets

        req_id = payload.get("id") or secrets.token_urlsafe(10)
        now = float(payload.get("created_at") or time.time())
        row = AccessRequestRow(
            id=str(req_id),
            requester_id=str(payload["requester_id"]),
            requester_email=str(payload["requester_email"]),
            group_name=str(payload["group"]),
            schema_name=str(payload.get("schema_name") or "public"),
            table_name=str(payload["table"]),
            column_name=payload.get("column"),
            requested_table_mode=payload.get("requested_table_mode"),
            requested_column_access=payload.get("requested_column_access"),
            reason=str(payload.get("reason") or ""),
            status="pending",
            created_at=now,
        )
        with self._session() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return self._access_request_from_row(row)

    def list_access_requests(
        self,
        *,
        requester_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        with self._session() as db:
            stmt = select(AccessRequestRow).order_by(AccessRequestRow.created_at.desc())
            if requester_id:
                stmt = stmt.where(AccessRequestRow.requester_id == requester_id)
            if status:
                stmt = stmt.where(AccessRequestRow.status == status)
            rows = db.scalars(stmt.limit(max(1, min(limit, 500)))).all()
            return [self._access_request_from_row(r) for r in rows]

    def get_access_request(self, request_id: str) -> dict[str, Any] | None:
        with self._session() as db:
            row = db.get(AccessRequestRow, request_id)
            return self._access_request_from_row(row) if row else None

    def update_access_request(self, request_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        with self._session() as db:
            row = db.get(AccessRequestRow, request_id)
            if row is None:
                return None
            for key, value in updates.items():
                if key == "group":
                    row.group_name = str(value)
                elif key == "table":
                    row.table_name = str(value)
                elif key == "column":
                    row.column_name = value
                elif hasattr(row, key):
                    setattr(row, key, value)
            db.commit()
            db.refresh(row)
            return self._access_request_from_row(row)

    def find_pending_access_request(
        self,
        *,
        requester_id: str,
        group: str,
        schema_name: str,
        table: str,
        column: str | None,
    ) -> dict[str, Any] | None:
        with self._session() as db:
            stmt = select(AccessRequestRow).where(
                AccessRequestRow.requester_id == requester_id,
                AccessRequestRow.group_name == group,
                AccessRequestRow.schema_name == schema_name,
                AccessRequestRow.table_name == table,
                AccessRequestRow.status == "pending",
            )
            if column:
                stmt = stmt.where(AccessRequestRow.column_name == column)
            else:
                stmt = stmt.where(AccessRequestRow.column_name.is_(None))
            row = db.scalars(stmt.limit(1)).first()
            return self._access_request_from_row(row) if row else None

    @staticmethod
    def _notification_from_row(row: NotificationRow) -> dict[str, Any]:
        try:
            payload = json.loads(row.payload_json or "{}")
        except json.JSONDecodeError:
            payload = {}
        return {
            "id": row.id,
            "user_id": row.user_id,
            "kind": row.kind,
            "title": row.title,
            "body": row.body or "",
            "href": row.href,
            "read": bool(row.read),
            "created_at": row.created_at,
            "payload": payload,
        }

    def create_notification(self, payload: dict[str, Any]) -> dict[str, Any]:
        import secrets

        notif_id = payload.get("id") or secrets.token_urlsafe(10)
        now = float(payload.get("created_at") or time.time())
        row = NotificationRow(
            id=str(notif_id),
            user_id=str(payload["user_id"]),
            kind=str(payload.get("kind") or "access_request_decided"),
            title=str(payload.get("title") or "Notification"),
            body=str(payload.get("body") or ""),
            href=payload.get("href"),
            read=1 if payload.get("read") else 0,
            created_at=now,
            payload_json=json.dumps(payload.get("payload") or {}),
        )
        with self._session() as db:
            db.add(row)
            db.commit()
            db.refresh(row)
            return self._notification_from_row(row)

    def list_notifications(
        self, *, user_id: str, limit: int = 50, unread_only: bool = False
    ) -> list[dict[str, Any]]:
        with self._session() as db:
            stmt = (
                select(NotificationRow)
                .where(NotificationRow.user_id == user_id)
                .order_by(NotificationRow.created_at.desc())
            )
            if unread_only:
                stmt = stmt.where(NotificationRow.read == 0)
            rows = db.scalars(stmt.limit(max(1, min(limit, 200)))).all()
            return [self._notification_from_row(r) for r in rows]

    def count_unread_notifications(self, user_id: str) -> int:
        with self._session() as db:
            return int(
                db.scalar(
                    select(func.count())
                    .select_from(NotificationRow)
                    .where(NotificationRow.user_id == user_id, NotificationRow.read == 0)
                )
                or 0
            )

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        with self._session() as db:
            row = db.get(NotificationRow, notification_id)
            if row is None or row.user_id != user_id:
                return False
            row.read = 1
            db.commit()
            return True

    def mark_all_notifications_read(self, user_id: str) -> int:
        with self._session() as db:
            rows = db.scalars(
                select(NotificationRow).where(
                    NotificationRow.user_id == user_id, NotificationRow.read == 0
                )
            ).all()
            for row in rows:
                row.read = 1
            db.commit()
            return len(rows)


def _looks_sha256(value: str) -> bool:
    if len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value.lower())
