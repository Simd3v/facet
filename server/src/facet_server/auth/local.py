# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import secrets
from typing import Any, Protocol

from facet_ext.interfaces import AuthProvider, Principal
from itsdangerous import BadSignature, URLSafeTimedSerializer
from passlib.hash import bcrypt


def _session_user_id(value: Any) -> str | None:
    if isinstance(value, dict):
        uid = value.get("user_id")
        return str(uid) if uid else None
    if isinstance(value, str) and value:
        return value
    return None


def _session_client(value: Any) -> str | None:
    if isinstance(value, dict):
        client = value.get("client")
        return str(client) if client else None
    return None


class UserStore(Protocol):
    users: dict[str, dict[str, Any]]
    sessions: dict[str, Any]

    def principal_from_user(self, user_id: str, client: str | None = None) -> Principal | None: ...

    def resolve_pat(self, token: str) -> str | None: ...

    def resolve_pat_client(self, token: str) -> str | None: ...


class LocalAuthProvider(AuthProvider):
    def __init__(self, store: UserStore, secret: str = "facet-dev-secret") -> None:
        self.store = store
        self.serializer = URLSafeTimedSerializer(secret)

    async def authenticate(self, credentials: dict[str, Any]) -> Principal | None:
        email = credentials.get("email")
        password = credentials.get("password")
        if not email or not password:
            return None
        for user in self.store.users.values():
            if user["email"] == email and bcrypt.verify(password, user["password_hash"]):
                if _user_suspended(user):
                    return None
                return self.store.principal_from_user(user["id"])
        return None

    async def resolve_session(self, token: str) -> Principal | None:
        try:
            data = self.serializer.loads(token, max_age=60 * 60 * 24 * 14)
        except BadSignature:
            user_id = None
            client = "pat"
            resolve = getattr(self.store, "resolve_pat", None)
            if callable(resolve):
                user_id = resolve(token)
            resolve_client = getattr(self.store, "resolve_pat_client", None)
            if callable(resolve_client):
                labeled = resolve_client(token)
                if labeled:
                    client = labeled
            if not user_id:
                user_id = _session_user_id(self.store.sessions.get(token))
                client = _session_client(self.store.sessions.get(token)) or client
            if not user_id:
                return None
            principal = self.store.principal_from_user(user_id, client=client)
            if principal and _user_suspended(self.store.users.get(user_id)):
                return None
            return principal
        principal = self.store.principal_from_user(data["uid"], client=data.get("client"))
        if principal and _user_suspended(self.store.users.get(data["uid"])):
            return None
        if principal and not _session_version_ok(self.store.users.get(data["uid"]), data.get("sv")):
            return None
        return principal

    def issue_session(self, principal: Principal, client: str | None = None) -> str:
        payload: dict[str, Any] = {
            "uid": principal.id,
            "client": client,
            "sv": _session_version(self.store.users.get(principal.id)),
        }
        return self.serializer.dumps(payload)

    def issue_pat(self, principal: Principal, client: str | None = None) -> str:
        import time

        label = (client or "pat").strip() or "pat"
        token = "pat_" + secrets.token_urlsafe(24)
        self.store.sessions[token] = {
            "user_id": principal.id,
            "client": label,
            "created_at": time.time(),
        }
        return token


def _session_version(user: dict[str, Any] | None) -> int:
    if not user:
        return 0
    attrs = user.get("attributes") or {}
    try:
        return int(attrs.get("session_version") or 0)
    except (TypeError, ValueError):
        return 0


def _session_version_ok(user: dict[str, Any] | None, raw: Any) -> bool:
    try:
        got = int(raw or 0)
    except (TypeError, ValueError):
        return False
    return got == _session_version(user)


def bump_session_version(user: dict[str, Any]) -> dict[str, Any]:
    attrs = dict(user.get("attributes") or {})
    attrs["session_version"] = _session_version(user) + 1
    user["attributes"] = attrs
    return user


def _user_suspended(user: dict[str, Any] | None) -> bool:
    if not user:
        return False
    attrs = user.get("attributes") or {}
    return bool(attrs.get("suspended"))
