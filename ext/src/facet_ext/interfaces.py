# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field


class Principal(BaseModel):
    """Authenticated actor: human user or service agent."""

    id: str
    email: str | None = None
    display_name: str | None = None
    groups: list[str] = Field(default_factory=list)
    attributes: dict[str, str] = Field(default_factory=dict)
    roles: list[str] = Field(default_factory=list)  # admin | editor | member
    client: str | None = None  # Claude.ai, Cursor, …
    is_service: bool = False


class AuthProvider(ABC):
    @abstractmethod
    async def authenticate(self, credentials: dict[str, Any]) -> Principal | None: ...

    @abstractmethod
    async def resolve_session(self, token: str) -> Principal | None: ...


class PolicyStore(ABC):
    @abstractmethod
    async def get_bundle(self, workspace_id: str) -> dict[str, Any]: ...

    @abstractmethod
    async def put_bundle(self, workspace_id: str, bundle: dict[str, Any]) -> None: ...


class AuditSink(ABC):
    @abstractmethod
    async def emit(self, event: dict[str, Any]) -> None: ...


class UsageMeter(ABC):
    @abstractmethod
    async def record(self, event: dict[str, Any]) -> None: ...
