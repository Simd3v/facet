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


class IdentityResolver(ABC):
    @abstractmethod
    async def resolve(self, principal_id: str) -> Principal | None: ...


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

    @abstractmethod
    async def remaining_credits(self, workspace_id: str) -> int | None: ...


class ConfigSource(ABC):
    @abstractmethod
    async def fetch(self) -> dict[str, Any]: ...


class AnnotationSuggester(ABC):
    @abstractmethod
    async def suggest_column(self, table: str, column: str, samples: list[str]) -> str | None: ...


class ClientConnector(ABC):
    @abstractmethod
    def clients(self) -> list[dict[str, Any]]: ...


class ConnectEnrollment(ABC):
    """Cloud-only dial-out enrollment. OSS gateways call this; only Cloud issues valid tokens."""

    @abstractmethod
    def issue_token(self, *, workspace_id: str, gateway_id: str) -> str: ...

    @abstractmethod
    def verify_token(self, token: str) -> dict[str, Any] | None: ...


class WorkspaceDirectory(ABC):
    """Cloud-only multi-connection / multi-workspace registry. OSS has no implementation."""

    @abstractmethod
    async def list_workspaces(self, principal_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def get_connection(self, workspace_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def put_connection(
        self, workspace_id: str, *, dsn_ref: str, label: str
    ) -> dict[str, Any]: ...
