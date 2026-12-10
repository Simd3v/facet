# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from facet_core.policy.model import AccessMatrix, ConfigBundle, WorkspaceConfig
from facet_ext.interfaces import AuditSink, PolicyStore, Principal, UsageMeter


def empty_bundle() -> ConfigBundle:
    return ConfigBundle(
        workspace=WorkspaceConfig(
            workspace_id="default",
            name="Workspace",
            exposures=[],
            matrix=AccessMatrix(groups=[]),
            certified_queries=[],
        )
    )


class MemoryStore(PolicyStore, AuditSink, UsageMeter):
    def __init__(self, data_dir: Path | None = None, *, demo: bool = False) -> None:
        self.data_dir = data_dir or Path("data")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.audit_log: list[dict[str, Any]] = []
        self.usage: list[dict[str, Any]] = []
        self.users: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, Any] = {}
        self.reveal_tokens: dict[str, Any] = {}
        self.demo_rows: dict[str, list[dict[str, Any]]] = {}
        self.access_requests: dict[str, dict[str, Any]] = {}
        self.notifications: dict[str, dict[str, Any]] = {}
        if demo:
            from facet_server.demo.data import DEMO_ROWS, demo_bundle

            self.bundle = demo_bundle()
            self.demo_rows = DEMO_ROWS
        else:
            self.bundle = empty_bundle()
        self._seed_admin_from_env()

    def _seed_admin_from_env(self) -> None:
        """Same rule as AppStore: a first admin exists only when email and password are set."""
        import os

        from passlib.hash import bcrypt

        email = (os.environ.get("FACET_ADMIN_EMAIL") or "").strip()
        password = os.environ.get("FACET_ADMIN_PASSWORD") or ""
        if not email or not password or "@" not in email:
            return
        domain = email.rsplit("@", 1)[-1].lower()
        if domain in {"localhost", "local"}:
            return
        if any(str(user.get("email") or "").lower() == email.lower() for user in self.users.values()):
            return
        self.users["admin"] = {
            "id": "admin",
            "email": email,
            "display_name": "Admin",
            "password_hash": bcrypt.hash(password),
            "groups": [],
            "roles": ["admin", "editor", "member"],
            "attributes": {"region": "eu"},
        }

    async def get_bundle(self, workspace_id: str) -> dict[str, Any]:
        return self.bundle.model_dump()

    async def put_bundle(self, workspace_id: str, bundle: dict[str, Any]) -> None:
        self.bundle = ConfigBundle.model_validate(bundle)
        path = self.data_dir / f"{workspace_id}.bundle.json"
        path.write_text(json.dumps(bundle, indent=2))

    async def emit(self, event: dict[str, Any]) -> None:
        event = {**event, "ts": time.time()}
        self.audit_log.append(event)
        if len(self.audit_log) > 10_000:
            self.audit_log = self.audit_log[-10_000:]

    async def record(self, event: dict[str, Any]) -> None:
        self.usage.append(event)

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

    def resolve_pat(self, token: str) -> str | None:
        value = self.sessions.get(token)
        if isinstance(value, dict):
            uid = value.get("user_id")
            return str(uid) if uid else None
        return value if isinstance(value, str) else None

    def resolve_pat_client(self, token: str) -> str | None:
        value = self.sessions.get(token)
        if isinstance(value, dict):
            client = value.get("client")
            return str(client) if client else None
        return None

    def list_pat_clients(self) -> list[dict[str, Any]]:
        """Distinct AI client labels from minted PATs still in memory."""
        out: dict[str, dict[str, Any]] = {}
        for value in self.sessions.values():
            if not isinstance(value, dict):
                continue
            client = value.get("client")
            if not client or client == "pat":
                continue
            prev = out.get(str(client))
            if not prev:
                out[str(client)] = {"client": str(client), "setup_issued": True, "tokens": 1}
            else:
                prev["tokens"] = int(prev.get("tokens") or 0) + 1
        return list(out.values())

    def list_connections(self) -> list[dict[str, Any]]:
        import hashlib

        out: list[dict[str, Any]] = []
        for key, value in self.sessions.items():
            if not isinstance(value, dict):
                continue
            user_id = value.get("user_id")
            if not user_id:
                continue
            cid = hashlib.sha256(str(key).encode("utf-8")).hexdigest()
            client = value.get("client")
            labeled = bool(client and client != "pat")
            out.append(
                {
                    "id": cid,
                    "user_id": str(user_id),
                    "client": str(client) if labeled else None,
                    "client_raw": client,
                    "identification": "labeled" if labeled else "unidentified",
                    "created_at": value.get("created_at"),
                }
            )
        return out

    def revoke_connection(self, connection_id: str) -> bool:
        import hashlib

        if connection_id in self.sessions:
            del self.sessions[connection_id]
            return True
        for key in list(self.sessions.keys()):
            hashed = hashlib.sha256(str(key).encode("utf-8")).hexdigest()
            if hashed == connection_id:
                del self.sessions[key]
                return True
        return False

    def save_bundle_now(self) -> None:
        path = self.data_dir / f"{self.bundle.workspace.workspace_id}.bundle.json"
        path.write_text(json.dumps(self.bundle.model_dump(), indent=2))

    def create_access_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        import secrets

        req_id = str(payload.get("id") or secrets.token_urlsafe(10))
        row = {
            "id": req_id,
            "requester_id": payload["requester_id"],
            "requester_email": payload["requester_email"],
            "group": payload["group"],
            "schema_name": payload.get("schema_name") or "public",
            "table": payload["table"],
            "column": payload.get("column"),
            "requested_table_mode": payload.get("requested_table_mode"),
            "requested_column_access": payload.get("requested_column_access"),
            "reason": payload.get("reason") or "",
            "status": "pending",
            "reviewer_id": None,
            "reviewer_email": None,
            "decision_note": None,
            "created_at": float(payload.get("created_at") or time.time()),
            "decided_at": None,
        }
        self.access_requests[req_id] = row
        return dict(row)

    def list_access_requests(
        self,
        *,
        requester_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        rows = list(self.access_requests.values())
        if requester_id:
            rows = [r for r in rows if r.get("requester_id") == requester_id]
        if status:
            rows = [r for r in rows if r.get("status") == status]
        rows.sort(key=lambda r: float(r.get("created_at") or 0), reverse=True)
        return [dict(r) for r in rows[: max(1, min(limit, 500))]]

    def get_access_request(self, request_id: str) -> dict[str, Any] | None:
        row = self.access_requests.get(request_id)
        return dict(row) if row else None

    def update_access_request(self, request_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        row = self.access_requests.get(request_id)
        if not row:
            return None
        row.update(updates)
        self.access_requests[request_id] = row
        return dict(row)

    def find_pending_access_request(
        self,
        *,
        requester_id: str,
        group: str,
        schema_name: str,
        table: str,
        column: str | None,
    ) -> dict[str, Any] | None:
        for row in self.access_requests.values():
            if row.get("status") != "pending":
                continue
            if row.get("requester_id") != requester_id:
                continue
            if row.get("group") != group or row.get("schema_name") != schema_name:
                continue
            if row.get("table") != table:
                continue
            if (row.get("column") or None) != (column or None):
                continue
            return dict(row)
        return None

    def create_notification(self, payload: dict[str, Any]) -> dict[str, Any]:
        import secrets

        notif_id = str(payload.get("id") or secrets.token_urlsafe(10))
        row = {
            "id": notif_id,
            "user_id": payload["user_id"],
            "kind": payload.get("kind") or "access_request_decided",
            "title": payload.get("title") or "Notification",
            "body": payload.get("body") or "",
            "href": payload.get("href"),
            "read": bool(payload.get("read")),
            "created_at": float(payload.get("created_at") or time.time()),
            "payload": payload.get("payload") or {},
        }
        self.notifications[notif_id] = row
        return dict(row)

    def list_notifications(
        self, *, user_id: str, limit: int = 50, unread_only: bool = False
    ) -> list[dict[str, Any]]:
        rows = [r for r in self.notifications.values() if r.get("user_id") == user_id]
        if unread_only:
            rows = [r for r in rows if not r.get("read")]
        rows.sort(key=lambda r: float(r.get("created_at") or 0), reverse=True)
        return [dict(r) for r in rows[: max(1, min(limit, 200))]]

    def count_unread_notifications(self, user_id: str) -> int:
        return sum(
            1
            for r in self.notifications.values()
            if r.get("user_id") == user_id and not r.get("read")
        )

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        row = self.notifications.get(notification_id)
        if not row or row.get("user_id") != user_id:
            return False
        row["read"] = True
        return True

    def mark_all_notifications_read(self, user_id: str) -> int:
        n = 0
        for row in self.notifications.values():
            if row.get("user_id") == user_id and not row.get("read"):
                row["read"] = True
                n += 1
        return n
