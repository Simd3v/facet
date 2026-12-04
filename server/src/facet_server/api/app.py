# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from facet_core.catalog.service import (
    agent_preview_view,
    catalog_workspace,
    looks_like_sql_type,
    needs_attention,
)
from facet_core.native.compiler import compile_native_sql
from facet_core.policy.model import (
    AccessMatrix,
    ColumnAccess,
    ColumnRule,
    ConfigBundle,
    GroupPolicy,
    Sensitivity,
    TableAccessMode,
    TableExposure,
    coerce_table_access_mode,
)
from facet_gateway.http.app import create_gateway_app
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from facet_server.dsn_util import dsn_parts, redact_dsn
from facet_server.edition import edition_public, is_cloud, max_postgres_connections
from facet_server.native_apply import (
    apply_native_policies,
    apply_native_policies_best_effort,
    policy_counts,
)
from facet_server.runtime import build_runtime


class LoginBody(BaseModel):
    email: str
    password: str


class ChangePasswordBody(BaseModel):
    current_password: str
    new_password: str


class InviteBody(BaseModel):
    email: str
    roles: list[str] = Field(default_factory=lambda: ["member"])
    groups: list[str] = Field(default_factory=list)


class UpdatePersonBody(BaseModel):
    roles: list[str] | None = None
    groups: list[str] | None = None
    suspended: bool | None = None


class CreateGroupBody(BaseModel):
    name: str


class ExposeBody(BaseModel):
    schema_name: str = "public"
    table: str
    # Legacy toggle: True → full, False → denied. Prefer `mode` when set.
    exposed: bool | None = None
    # full | aggregate_only | denied (aliases: no_access, full_access)
    mode: str | None = None
    # Permissions are per subject (group), not intrinsic to the database.
    group: str
    min_group_size: int | None = None


class WorkspacePrivacyBody(BaseModel):
    min_aggregation_group_size: int = Field(default=5, ge=1, le=10_000)


class ColumnAccessBody(BaseModel):
    schema_name: str = "public"
    table: str
    column: str
    access: str = "visible"  # visible | masked | hidden
    group: str


class ResetToAdminBody(BaseModel):
    group: str
    schema_name: str | None = None
    table: str | None = None


class AccessRequestCreateBody(BaseModel):
    group: str | None = None
    schema_name: str = "public"
    table: str
    column: str | None = None
    requested_table_mode: str | None = None  # full | aggregate_only
    requested_column_access: str | None = None  # visible | masked
    reason: str = ""


class AccessRequestDecideBody(BaseModel):
    status: str  # approved | denied
    decision_note: str | None = None


class ConnectBody(BaseModel):
    client: str


def _public_base_url() -> str:
    return os.environ.get("FACET_PUBLIC_URL", "http://127.0.0.1:8080").rstrip("/")


def _mcp_http_snippet(token: str) -> dict[str, Any]:
    return {
        "mcpServers": {
            "facet": {
                "type": "http",
                "url": f"{_public_base_url()}/gateway/mcp",
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }


def _connect_setup_prompt(
    *,
    client: str,
    token: str,
    workspace: str,
    email: str,
    exposed: int,
) -> str:
    import json

    snippet = _mcp_http_snippet(token)
    mcp_json = json.dumps(snippet, indent=2)
    url = snippet["mcpServers"]["facet"]["url"]
    if client == "claude-code":
        return (
            "Set up the Facet MCP server for THIS project only, then verify it.\n"
            "\n"
            "Rules:\n"
            "- Scope must be project/local, never user/global. Do not use `claude mcp add --scope user`.\n"
            "- If a user-scoped server named `facet` already exists, remove it first "
            "(`claude mcp remove facet --scope user`).\n"
            "- Prefer creating or updating `.mcp.json` at this repo root with the JSON below.\n"
            "- Alternative from this repo: "
            f"`claude mcp add --transport http facet --scope local {url} "
            f'--header "Authorization: Bearer {token}"`.\n'
            "- Do not invent a stdio/`facet` CLI config. Use HTTP URL + Bearer only.\n"
            "\n"
            "MCP config JSON:\n"
            f"```json\n{mcp_json}\n```\n"
            "\n"
            "After it is configured, use Facet MCP and answer: "
            f"which tables can I query in workspace “{workspace}” "
            f"(connected as {email}, read-only, {exposed} tables exposed)?"
        )
    if client == "cursor":
        return (
            "Set up the Facet MCP server for THIS Cursor project/workspace only, then verify it.\n"
            "\n"
            "Rules:\n"
            "- Configure MCP for this project, not a user-wide / global MCP profile.\n"
            "- Prefer project MCP settings (or a project `.cursor/mcp.json` / MCP config for this workspace).\n"
            "- Do not invent a stdio/`facet` CLI config. Use HTTP URL + Bearer only.\n"
            "\n"
            "MCP config JSON:\n"
            f"```json\n{mcp_json}\n```\n"
            "\n"
            "After it is configured, use Facet MCP and answer: "
            f"which tables can I query in workspace “{workspace}” "
            f"(connected as {email}, read-only, {exposed} tables exposed)?"
        )
    # copilot / default
    return (
        "Set up the Facet MCP server for THIS workspace/project only, then verify it.\n"
        "\n"
        "Rules:\n"
        "- Keep the server project-scoped, not a user-global MCP install.\n"
        "- Do not invent a stdio/`facet` CLI config. Use HTTP URL + Bearer only.\n"
        "\n"
        "MCP config JSON:\n"
        f"```json\n{mcp_json}\n```\n"
        "\n"
        "After it is configured, use Facet MCP and answer: "
        f"which tables can I query in workspace “{workspace}” "
        f"(connected as {email}, read-only, {exposed} tables exposed)?"
    )


def _mark_pat_seen(app: FastAPI, token: str | None) -> None:
    if not token:
        return
    now = time.time()
    watches = getattr(app.state, "connect_watches", None)
    if not isinstance(watches, dict):
        return
    for watch in watches.values():
        if watch.get("token") == token and not watch.get("seen_at"):
            watch["seen_at"] = now


def _client_from_watch(app: FastAPI, token: str | None) -> str | None:
    if not token:
        return None
    watches = getattr(app.state, "connect_watches", None)
    if not isinstance(watches, dict):
        return None
    for watch in watches.values():
        if watch.get("token") == token:
            cid = str(watch.get("client") or "").strip()
            if cid and cid not in {"pat", "local", "stdio"}:
                return cid
    return None


def _bind_principal_client(app: FastAPI, principal: Any, token: str | None) -> Any:
    """Ensure MCP/gateway principals keep the AI client label from setup (not bare `pat`)."""
    if principal is None:
        return None
    current = str(getattr(principal, "client", None) or "").strip()
    if current and current not in {"pat", "local", "stdio"}:
        return principal
    labeled = _client_from_watch(app, token)
    if not labeled:
        return principal
    # Persist label on the PAT session so later restarts still attribute audits.
    store = getattr(app.state, "store", None)
    sessions = getattr(store, "sessions", None) if store is not None else None
    if isinstance(sessions, dict) and token and token in sessions:
        raw = sessions[token]
        if isinstance(raw, dict) and raw.get("client") in (None, "", "pat"):
            sessions[token] = {**raw, "client": labeled}
    if hasattr(principal, "model_copy"):
        return principal.model_copy(update={"client": labeled})
    try:
        principal.client = labeled
    except Exception:  # noqa: BLE001
        pass
    return principal


# Anonymous MCP labels that may be remapped when a single AI client is configured.
_ANONYMOUS_MCP_CLIENTS = frozenset({"", "pat", "none", "null"})
# Never remap these - they are not MCP AI clients.
_NON_MCP_AUDIT_CLIENTS = frozenset({"local", "stdio"})


def _attribute_audit_client(raw_client: Any, sole_setup_client: str | None) -> str | None:
    """Map audit `client` to a catalog AI client id.

    Older PATs were minted without a label (`pat` / null). When exactly one AI client
    has a setup token, attribute that anonymous MCP traffic to it so AI Clients stats
    match Overview live activity.
    """
    cid = str(raw_client or "").strip()
    low = cid.lower()
    if low in _NON_MCP_AUDIT_CLIENTS:
        return None
    if cid and low not in _ANONYMOUS_MCP_CLIENTS:
        return cid
    return sole_setup_client


def _infer_sensitivity(column: str) -> Sensitivity:
    name = column.lower()
    if name in {"email", "phone", "mobile", "iban", "ssn", "address", "full_name", "name"}:
        return Sensitivity.PERSONAL
    if name in {"salary", "mrr", "revenue", "balance", "iban", "card_number"}:
        return Sensitivity.FINANCIAL
    if name in {"notes", "comment", "comments", "description_raw"}:
        return Sensitivity.UNTRUSTED
    return Sensitivity.INTERNAL


def _normalize_group_name(name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in name.strip().lower())
    cleaned = cleaned.strip("_-")
    return cleaned


def _find_group(bundle: ConfigBundle, group_name: str) -> GroupPolicy | None:
    for group in bundle.workspace.matrix.groups:
        if group.group == group_name:
            return group
    return None


def _require_group(bundle: ConfigBundle, group_name: str) -> GroupPolicy:
    group = _find_group(bundle, group_name)
    if group is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown group “{group_name}”. Create it under People & Access first.",
        )
    return group


def _create_group(bundle: ConfigBundle, name: str) -> GroupPolicy:
    group_name = _normalize_group_name(name)
    if not group_name:
        raise HTTPException(status_code=400, detail="Group name is required.")
    if len(group_name) > 64:
        raise HTTPException(status_code=400, detail="Group name is too long (max 64).")
    existing = _find_group(bundle, group_name)
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"Group “{group_name}” already exists.")
    group = GroupPolicy(group=group_name)
    bundle.workspace.matrix.groups.append(group)
    return group


def _principal_is_admin(principal: Any) -> bool:
    return "admin" in (getattr(principal, "roles", None) or [])


def _coerce_column_access(value: Any) -> ColumnAccess:
    if isinstance(value, ColumnAccess):
        return value
    try:
        return ColumnAccess(str(value))
    except ValueError:
        return ColumnAccess.VISIBLE


def _seed_admin_baseline(policy: GroupPolicy) -> bool:
    """Initialize admin ceiling without letting later editor edits rewrite it.

    - Cold start (no admin_tables yet): copy table grants; column ceilings stay
      empty (missing key = visible) so editor tightenings are not frozen as admin.
    - Later: only adopt *new table keys* into the ceiling.
    """
    changed = False
    if not policy.admin_tables:
        policy.admin_tables = {
            str(k): coerce_table_access_mode(v) for k, v in policy.tables.items()
        }
        # Do not copy live columns into admin_columns: editors must remain able to
        # undo their own column tightenings up to the implicit visible default /
        # whatever the admin later saves explicitly.
        changed = True

    for key, mode in list(policy.tables.items()):
        table_key = str(key)
        if table_key in policy.admin_tables:
            continue
        policy.admin_tables[table_key] = coerce_table_access_mode(mode)
        changed = True
    return changed


def _migrate_admin_baseline_v2(bundle: ConfigBundle) -> bool:
    """Repair column ceilings poisoned by earlier backfill-from-live seeding."""
    ws = bundle.workspace
    if int(getattr(ws, "admin_baseline_version", 1) or 1) >= 2:
        return False
    for policy in ws.matrix.groups:
        if not policy.admin_tables:
            policy.admin_tables = {
                str(k): coerce_table_access_mode(v) for k, v in policy.tables.items()
            }
        # Drop poisoned column ceilings; missing key = visible unless admin re-saves.
        policy.admin_columns = {}
    ws.admin_baseline_version = 2
    return True


def _set_admin_table_baseline(policy: GroupPolicy, table_key: str, mode: TableAccessMode) -> None:
    policy.admin_tables[table_key] = mode
    if mode == TableAccessMode.DENIED:
        for col_key in list(policy.admin_columns):
            if col_key.startswith(f"{table_key}."):
                policy.admin_columns.pop(col_key, None)


def _set_admin_column_baseline(policy: GroupPolicy, col_key: str, access: ColumnAccess) -> None:
    policy.admin_columns[col_key] = access


def _reset_group_to_admin_baseline(policy: GroupPolicy, table_key: str | None = None) -> dict[str, Any]:
    """Restore live grants from admin ceiling. Optional single-table scope."""
    _seed_admin_baseline(policy)
    if table_key:
        keys = [table_key]
    else:
        keys = sorted(set(policy.tables) | set(policy.admin_tables))

    restored_tables: list[str] = []
    for key in keys:
        baseline = coerce_table_access_mode(
            policy.admin_tables.get(key, TableAccessMode.DENIED)
        )
        policy.tables[key] = baseline
        # Replace column rules for this table with admin copies.
        for col_key in list(policy.columns):
            if col_key.startswith(f"{key}."):
                policy.columns.pop(col_key, None)
        for col_key, access in list(policy.admin_columns.items()):
            if col_key.startswith(f"{key}."):
                policy.columns[col_key] = access
        restored_tables.append(key)
    return {"tables": restored_tables, "count": len(restored_tables)}


def _table_diverged_from_admin(policy: GroupPolicy, table_key: str, exp_columns: list[Any]) -> bool:
    current = coerce_table_access_mode(policy.tables.get(table_key, TableAccessMode.DENIED))
    baseline = coerce_table_access_mode(
        policy.admin_tables.get(table_key, TableAccessMode.DENIED)
    )
    if current != baseline:
        return True
    for col in exp_columns:
        col_name = getattr(col, "column", None) or col.get("column")
        if not col_name:
            continue
        col_key = f"{table_key}.{col_name}"
        cur = policy.columns.get(col_key, ColumnAccess.VISIBLE)
        base = policy.admin_columns.get(col_key, ColumnAccess.VISIBLE)
        if isinstance(cur, str):
            try:
                cur = ColumnAccess(cur)
            except ValueError:
                cur = ColumnAccess.VISIBLE
        if isinstance(base, str):
            try:
                base = ColumnAccess(base)
            except ValueError:
                base = ColumnAccess.VISIBLE
        if cur != base:
            return True
    return False


def _role_rank(roles: list[str] | None) -> int:
    r = roles or []
    if "admin" in r:
        return 3
    if "editor" in r:
        return 2
    return 1


def _primary_workspace_role(roles: list[str] | None) -> str:
    rank = _role_rank(roles)
    if rank >= 3:
        return "admin"
    if rank >= 2:
        return "editor"
    return "member"


def _table_mode_rank(mode: TableAccessMode) -> int:
    """Higher = more restrictive."""
    if mode == TableAccessMode.DENIED:
        return 2
    if mode == TableAccessMode.AGGREGATE_ONLY:
        return 1
    return 0


def _column_access_rank(access: ColumnAccess) -> int:
    """Higher = more restrictive."""
    if access == ColumnAccess.HIDDEN:
        return 2
    if access == ColumnAccess.MASKED:
        return 1
    return 0


def _table_mode_shared(mode: Any) -> bool:
    return coerce_table_access_mode(mode) != TableAccessMode.DENIED


def _any_group_has_table(bundle: ConfigBundle, table_key: str) -> bool:
    return any(_table_mode_shared(g.tables.get(table_key, False)) for g in bundle.workspace.matrix.groups)


def _sync_exposure_access_hints(bundle: ConfigBundle, schema: str, table: str) -> None:
    """Keep TableExposure.aggregate_only / min_group_size aligned with group modes."""
    key = f"{schema}.{table}"
    modes = [
        coerce_table_access_mode(g.tables.get(key, TableAccessMode.DENIED))
        for g in bundle.workspace.matrix.groups
    ]
    any_full = TableAccessMode.FULL in modes
    any_agg = TableAccessMode.AGGREGATE_ONLY in modes
    for exp in bundle.workspace.exposures:
        if exp.schema_name == schema and exp.table == table:
            # Catalog hint: aggregate-only when at least one group is agg and none is full.
            exp.aggregate_only = any_agg and not any_full
            return


def _resolve_expose_mode(body: ExposeBody) -> TableAccessMode:
    if body.mode is not None:
        try:
            return coerce_table_access_mode(body.mode)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail="mode must be full, aggregate_only, or denied (no_access)",
            ) from exc
    if body.exposed is None:
        raise HTTPException(status_code=400, detail="Provide mode or exposed")
    return TableAccessMode.FULL if body.exposed else TableAccessMode.DENIED


def _persist_store(app: FastAPI) -> None:
    save = getattr(app.state.store, "save_bundle_now", None)
    if callable(save):
        save()


def _column_access_for(
    bundle: ConfigBundle,
    schema: str,
    table: str,
    column: str,
    *,
    group: str | None = None,
) -> ColumnAccess:
    """Resolve column access for one group, or the most restrictive across groups if omitted."""
    key = f"{schema}.{table}.{column}"
    if group:
        policy = _find_group(bundle, group)
        if policy is None:
            return ColumnAccess.HIDDEN
        table_key = f"{schema}.{table}"
        if coerce_table_access_mode(policy.tables.get(table_key, TableAccessMode.DENIED)) == TableAccessMode.DENIED:
            return ColumnAccess.HIDDEN
        if key in policy.columns:
            return policy.columns[key]
        for exp in bundle.workspace.exposures:
            if exp.schema_name == schema and exp.table == table:
                for col in exp.columns:
                    if col.column == column and col.sensitivity in {
                        Sensitivity.PERSONAL,
                        Sensitivity.FINANCIAL,
                    }:
                        return ColumnAccess.MASKED
        return ColumnAccess.VISIBLE

    rank = {ColumnAccess.VISIBLE: 0, ColumnAccess.MASKED: 1, ColumnAccess.HIDDEN: 2}
    best = ColumnAccess.VISIBLE
    found = False
    for policy in bundle.workspace.matrix.groups:
        if key in policy.columns:
            found = True
            access = policy.columns[key]
            if rank[access] > rank[best]:
                best = access
    if found:
        return best
    for exp in bundle.workspace.exposures:
        if exp.schema_name == schema and exp.table == table:
            for col in exp.columns:
                if col.column == column and col.sensitivity in {
                    Sensitivity.PERSONAL,
                    Sensitivity.FINANCIAL,
                }:
                    return ColumnAccess.MASKED
    return ColumnAccess.VISIBLE


class LinkBody(BaseModel):
    dsn: str


class SchemaSelectBody(BaseModel):
    schemas: list[str] = Field(default_factory=lambda: ["public"])


def create_app(
    data_dir: Path | None = None,
    *,
    dsn: str | None = None,
    demo: bool = False,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        runtime = await build_runtime(data_dir, dsn=dsn, demo=demo)
        app.state.runtime = runtime
        app.state.store = runtime.store
        app.state.auth = runtime.auth
        app.state.engine = runtime.engine
        # Mount gateway routes dynamically by including router equivalents - recreate sub-app
        yield
        if runtime.pg:
            await runtime.pg.close()

    app = FastAPI(title="Facet Control Plane", version="0.1.0", lifespan=lifespan)
    app.state.connect_watches = {}
    cors_origins = _cors_origins()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials="*" not in cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    async def resolve_principal(token: str | None):
        if not token:
            return None
        return await app.state.auth.resolve_session(token)

    # Lazy gateway: include endpoints on main app to share state
    @app.middleware("http")
    async def ensure_runtime(request: Request, call_next):
        if not hasattr(app.state, "runtime"):
            # TestClient may enter without lifespan in some modes - build sync fallback
            app.state.runtime = await build_runtime(data_dir, dsn=dsn, demo=demo)
            app.state.store = app.state.runtime.store
            app.state.auth = app.state.runtime.auth
            app.state.engine = app.state.runtime.engine

        # Invited users may sign in with a temp password, but must rotate before using Facet.
        if request.method != "OPTIONS":
            path = request.url.path
            if path not in {"/health", "/auth/login", "/auth/change-password", "/me"}:
                auth_header = request.headers.get("authorization")
                if auth_header and auth_header.lower().startswith("bearer "):
                    token = auth_header.split(" ", 1)[1]
                    try:
                        principal = await app.state.auth.resolve_session(token)
                    except Exception:  # noqa: BLE001
                        principal = None
                    if principal and _user_must_change_password(app.state.store, principal.id):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "detail": "Password change required before using Facet.",
                                "code": "password_change_required",
                            },
                        )
        return await call_next(request)

    gateway = create_gateway_app_proxy(app, resolve_principal)
    app.mount("/gateway", gateway)

    @app.get("/health")
    async def health() -> dict:
        rt = app.state.runtime
        app_url = getattr(app.state.store, "database_url", None)
        return {
            "status": "ok",
            "product": "facet",
            "mode": "oss" if not is_cloud() else "cloud",
            **edition_public(),
            "postgres": bool(rt.pg),
            "dsn_configured": bool(rt.dsn),
            "dsn_display": redact_dsn(rt.dsn),
            "data_schemas": list(app.state.store.bundle.workspace.data_schemas or ["public"]),
            "plugins": sorted(getattr(rt, "plugins", {}) or {}),
            "app_db": "postgres"
            if app_url and "postgres" in str(app_url)
            else ("sqlite" if app_url else "memory"),
        }

    @app.post("/auth/login")
    async def login(body: LoginBody, request: Request) -> dict:
        _enforce_login_rate_limit(
            email=(body.email or "").strip().lower(),
            client_host=(request.client.host if request.client else None),
        )
        principal = await app.state.auth.authenticate(body.model_dump())
        if not principal:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = app.state.auth.issue_session(principal)
        must_change = _user_must_change_password(app.state.store, principal.id)
        return {
            "token": token,
            "principal": principal.model_dump(),
            "must_change_password": must_change,
        }

    @app.post("/auth/change-password")
    async def change_password(
        body: ChangePasswordBody,
        authorization: str | None = Header(default=None),
    ) -> dict:
        principal = await _req_principal(app, authorization)
        from passlib.hash import bcrypt

        new_password = (body.new_password or "").strip()
        if len(new_password) < 8:
            raise HTTPException(
                status_code=400,
                detail="New password must be at least 8 characters.",
            )
        if new_password == (body.current_password or ""):
            raise HTTPException(
                status_code=400,
                detail="New password must be different from the temporary password.",
            )
        store = app.state.store
        user = store.users.get(principal.id)
        if not user:
            raise HTTPException(status_code=404, detail="Unknown user.")
        if not bcrypt.verify(body.current_password or "", user["password_hash"]):
            raise HTTPException(status_code=401, detail="Current password is incorrect.")
        attrs = dict(user.get("attributes") or {})
        attrs.pop("must_change_password", None)
        updated = {
            **user,
            "password_hash": bcrypt.hash(new_password),
            "attributes": attrs,
        }
        store.users[principal.id] = updated
        put = getattr(store, "put_user", None)
        if callable(put):
            put(updated)
        return {"ok": True, "must_change_password": False}

    @app.post("/auth/pat")
    async def create_pat(authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        return {"token": app.state.auth.issue_pat(principal), "client_hint": "Claude Code / Cursor"}

    @app.get("/me")
    async def me(authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        must_change = _user_must_change_password(app.state.store, principal.id)
        if must_change:
            return {
                "principal": principal.model_dump(),
                "must_change_password": True,
                "access_summary": {
                    "tables": [],
                    "plain": "Set a new password to continue.",
                    "groups": list(principal.groups or []),
                    "grants": [],
                },
            }
        tables = await app.state.engine.list_tables(principal)
        bundle = app.state.store.bundle
        groups = [g for g in (principal.groups or []) if g]
        detailed = []
        for exp in bundle.workspace.exposures:
            mode = bundle.table_access_mode(groups, exp.schema_name, exp.table)
            if mode == TableAccessMode.DENIED:
                continue
            cols = []
            for c in exp.columns:
                access = bundle.resolve_column_access(
                    groups, exp.schema_name, exp.table, c.column
                )
                cols.append({"column": c.column, "access": access.value})
            detailed.append(
                {
                    "schema_name": exp.schema_name,
                    "table": exp.table,
                    "access_mode": mode.value,
                    "columns": cols,
                }
            )
        return {
            "principal": principal.model_dump(),
            "must_change_password": False,
            "access_summary": {
                "tables": [t["table"] for t in tables],
                "plain": f"You can query {len(tables)} tables as {principal.email}.",
                "groups": groups,
                "grants": detailed,
            },
        }

    @app.get("/connections/setup-sql")
    async def setup_sql(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        sql = compile_native_sql(app.state.store.bundle)
        return {
            "mode": app.state.store.bundle.workspace.enforcement_mode,
            "sql": sql,
            "message": "Review this SQL before applying. Facet manages policies, not your business rows.",
            "postgres": bool(app.state.runtime.pg),
        }

    @app.get("/connections/status")
    async def connection_status(authorization: str | None = Header(default=None)) -> dict:
        """Product-facing connection + enforcement status (not deployment internals)."""
        await _req_principal(app, authorization, roles=["admin", "editor"])
        rt = app.state.runtime
        ws = app.state.store.bundle.workspace
        connected = bool(rt.pg and rt.dsn)
        healthy = False
        if connected and rt.pg is not None:
            try:
                async with rt.pg.pool.acquire() as conn:
                    await conn.fetchval("SELECT 1")
                healthy = True
            except Exception:  # noqa: BLE001
                healthy = False
        parts = dsn_parts(rt.dsn)
        counts = policy_counts(app.state.store.bundle)
        last_sync = ws.last_native_sync_at
        return {
            "connected": connected,
            "healthy": healthy,
            "dsn_configured": bool(rt.dsn),
            "dsn_display": redact_dsn(rt.dsn),
            "host": parts["host"],
            "port": parts["port"],
            "database": parts["database"],
            "user": parts["user"],
            "schemas": list(ws.data_schemas or ["public"]),
            "enforcement_mode": ws.enforcement_mode,
            "enforcement_label": (
                "PostgreSQL RLS" if ws.enforcement_mode == "native" else "Gateway only"
            ),
            "last_sync_at": last_sync,
            "sync_status": "up_to_date" if last_sync else "never_synced",
            "edition": "cloud" if is_cloud() else "oss",
            "max_connections": max_postgres_connections(),
            **counts,
        }

    @app.post("/connections/link")
    async def link_database(body: LinkBody, authorization: str | None = Header(default=None)) -> dict:
        """Connect Facet to a Postgres database from the control plane (onboarding).

        OSS: one connection per install (relink replaces the existing DSN).
        Cloud: multi-connection lives in the proprietary WorkspaceDirectory plugin.
        """
        await _req_principal(app, authorization, roles=["admin"])
        from facet_gateway.pool.postgres import PostgresPool

        dsn = body.dsn.strip()
        if not dsn.startswith("postgres"):
            raise HTTPException(
                status_code=400,
                detail="Use a Postgres URL, e.g. postgresql://user:pass@host:5432/dbname",
            )
        # OSS hard limit: a second concurrent connection is Cloud-only.
        limit = max_postgres_connections()
        if limit == 1 and app.state.runtime.dsn and dsn != app.state.runtime.dsn:
            # Relink is allowed (replace), but we never keep two live DSNs in OSS.
            pass
        if not is_cloud():
            # Mark single-slot semantics for clients / UI.
            app.state.connection_slot = "primary"

        runtime_dsn = os.environ.get("FACET_RUNTIME_DSN") or dsn

        pg = PostgresPool(runtime_dsn)
        try:
            await pg.open()
            async with pg.pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
        except Exception as exc:
            try:
                await pg.close()
            except Exception:  # noqa: BLE001
                pass
            raise HTTPException(status_code=400, detail=f"Could not reach Postgres: {exc}") from exc

        old = app.state.runtime.pg
        if old is not None:
            try:
                await old.close()
            except Exception:  # noqa: BLE001
                pass

        app.state.runtime.dsn = dsn
        app.state.runtime.pg = pg
        app.state.engine.pg = pg
        # Survive restarts without requiring FACET_DSN in the environment.
        app.state.store.set_business_dsn(dsn)
        return {
            "ok": True,
            "postgres": True,
            "dsn_display": redact_dsn(dsn),
            "message": "Database linked. Next: pick your business schema, then apply security rules.",
        }

    @app.get("/connections/schemas")
    async def list_schemas(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        dsn = app.state.runtime.dsn
        if not dsn:
            raise HTTPException(status_code=400, detail="Link a database first.")
        import asyncpg

        try:
            conn = await asyncpg.connect(dsn)
            try:
                rows = await conn.fetch(
                    """
                    SELECT nspname AS schema
                    FROM pg_namespace
                    WHERE nspname NOT IN ('information_schema')
                      AND nspname !~ '^pg_'
                    ORDER BY nspname
                    """
                )
            finally:
                await conn.close()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Could not list schemas: {exc}") from exc

        selected = list(app.state.store.bundle.workspace.data_schemas or ["public"])
        return {
            "schemas": [r["schema"] for r in rows],
            "selected": selected,
            "dsn_display": redact_dsn(dsn),
        }

    @app.put("/connections/schemas")
    async def select_schemas(
        body: SchemaSelectBody, authorization: str | None = Header(default=None)
    ) -> dict:
        """Choose which business schemas Facet should govern; refresh table catalog from Postgres."""
        await _req_principal(app, authorization, roles=["admin"])
        dsn = app.state.runtime.dsn
        if not dsn:
            raise HTTPException(status_code=400, detail="Link a database first.")
        schemas = [s.strip() for s in body.schemas if s.strip()]
        if not schemas:
            raise HTTPException(status_code=400, detail="Select at least one schema.")

        import asyncpg

        try:
            conn = await asyncpg.connect(dsn)
            try:
                tables = await conn.fetch(
                    """
                    SELECT table_schema, table_name, column_name, data_type
                    FROM information_schema.columns
                    WHERE table_schema = ANY($1::text[])
                    ORDER BY table_schema, table_name, ordinal_position
                    """,
                    schemas,
                )
            finally:
                await conn.close()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Could not read schema: {exc}") from exc

        existing = {
            (e.schema_name, e.table): e for e in app.state.store.bundle.workspace.exposures
        }
        by_table: dict[tuple[str, str], list[ColumnRule]] = {}
        for row in tables:
            key = (row["table_schema"], row["table_name"])
            prev = existing.get(key)
            prev_cols = {c.column: c for c in (prev.columns if prev else [])}
            name = row["column_name"]
            dtype = row["data_type"]
            old = prev_cols.get(name)
            if old:
                old_desc = old.description
                if old_desc and looks_like_sql_type(old_desc):
                    old_desc = None
                by_table.setdefault(key, []).append(
                    ColumnRule(
                        column=name,
                        data_type=dtype,
                        description=old_desc,
                        synonyms=list(old.synonyms or []),
                        sensitivity=old.sensitivity,
                        untrusted=bool(old.untrusted),
                        access=old.access,
                        mask_style=old.mask_style,
                    )
                )
            else:
                by_table.setdefault(key, []).append(
                    ColumnRule(column=name, data_type=dtype)
                )

        exposures: list[TableExposure] = []
        for (schema_name, table), cols in by_table.items():
            prev = existing.get((schema_name, table))
            exposures.append(
                TableExposure(
                    schema_name=schema_name,
                    table=table,
                    exposed=prev.exposed if prev else False,
                    label=prev.label if prev else None,
                    description=prev.description if prev else None,
                    columns=cols or (prev.columns if prev else []),
                )
            )

        ws = app.state.store.bundle.workspace
        ws.data_schemas = schemas
        ws.exposures = exposures
        # Keep matrix table keys coherent for known groups (default deny until share step).
        for group in ws.matrix.groups:
            kept = {
                k: v
                for k, v in group.tables.items()
                if any(k == f"{s}.{t}" for s, t in by_table)
            }
            group.tables = kept

        app.state.engine.bundle = app.state.store.bundle
        _persist_store(app)
        return {
            "ok": True,
            "selected": schemas,
            "tables": len(exposures),
            "message": f"Using schema(s): {', '.join(schemas)}. {len(exposures)} table(s) discovered.",
        }

    @app.post("/connections/apply-native")
    async def apply_native(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        dsn = app.state.runtime.dsn
        if not dsn:
            raise HTTPException(
                status_code=400,
                detail="Link a database first (paste your Postgres URL on this step).",
            )
        result = await apply_native_policies(dsn, app.state.store.bundle)
        app.state.engine.bundle = app.state.store.bundle
        _persist_store(app)
        return result

    @app.get("/tables")
    async def tables(
        authorization: str | None = Header(default=None),
        group: str | None = None,
    ) -> dict:
        """Catalog + permissions for one subject group (or the caller's own groups).

        Members may read their own grants (read-only). Editors/admins manage groups.
        """
        principal = await _req_principal(app, authorization)
        is_workspace_admin = _principal_is_admin(principal)
        is_editorish = is_workspace_admin or "editor" in (principal.roles or [])
        can_edit = is_editorish
        bundle = app.state.store.bundle
        subject = (group or "").strip() or None
        member_groups = [g for g in (principal.groups or []) if g]

        if not is_editorish:
            # Members: only their groups; default to first group or effective union via groups list.
            if subject:
                if subject not in member_groups:
                    raise HTTPException(
                        status_code=403,
                        detail="You can only view data permissions for your own groups.",
                    )
            elif len(member_groups) == 1:
                subject = member_groups[0]
            elif not member_groups:
                return {
                    "tables": [],
                    "group": None,
                    "groups": [],
                    "can_edit": False,
                    "read_only": True,
                    "min_aggregation_group_size": bundle.workspace.min_aggregation_group_size,
                }

        if subject and _find_group(bundle, subject) is None:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown group “{subject}”. Create it under People & Access first.",
            )
        migrated = _migrate_admin_baseline_v2(bundle)
        policy = _find_group(bundle, subject) if subject else None
        seeded = policy is not None and _seed_admin_baseline(policy)
        if migrated or seeded:
            _persist_store(app)

        # Member without a single subject: effective access across all their groups.
        effective_groups = [subject] if subject else (member_groups if not is_editorish else None)

        out = []
        for exp in bundle.workspace.exposures:
            table_key = f"{exp.schema_name}.{exp.table}"
            if policy is not None:
                access_mode = coerce_table_access_mode(
                    policy.tables.get(table_key, TableAccessMode.DENIED)
                )
                baseline_mode = coerce_table_access_mode(
                    policy.admin_tables.get(table_key, TableAccessMode.DENIED)
                )
            elif effective_groups is not None:
                access_mode = bundle.table_access_mode(
                    effective_groups, exp.schema_name, exp.table
                )
                baseline_mode = access_mode
            elif is_editorish:
                access_mode = TableAccessMode.FULL if exp.exposed else TableAccessMode.DENIED
                baseline_mode = access_mode
            else:
                access_mode = TableAccessMode.DENIED
                baseline_mode = access_mode
            shared = access_mode != TableAccessMode.DENIED
            cols = []
            for c in exp.columns:
                sensitivity = c.sensitivity
                if sensitivity == Sensitivity.INTERNAL:
                    sensitivity = _infer_sensitivity(c.column)
                if policy is not None:
                    live_access = _column_access_for(
                        bundle,
                        exp.schema_name,
                        exp.table,
                        c.column,
                        group=subject,
                    )
                    baseline_access = policy.admin_columns.get(
                        f"{table_key}.{c.column}", ColumnAccess.VISIBLE
                    )
                    baseline_access = _coerce_column_access(baseline_access)
                elif effective_groups is not None:
                    live_access = bundle.resolve_column_access(
                        effective_groups, exp.schema_name, exp.table, c.column
                    )
                    baseline_access = live_access
                else:
                    live_access = _column_access_for(
                        bundle,
                        exp.schema_name,
                        exp.table,
                        c.column,
                        group=None,
                    )
                    baseline_access = live_access
                cols.append(
                    {
                        **c.model_dump(),
                        "sensitivity": sensitivity.value,
                        "access": live_access.value,
                        "admin_access": baseline_access.value,
                    }
                )
            diverged = (
                _table_diverged_from_admin(policy, table_key, exp.columns)
                if policy is not None
                else False
            )
            out.append(
                {
                    **exp.model_dump(),
                    "shared": shared,
                    "exposed": shared,
                    "access_mode": access_mode.value,
                    "admin_access_mode": baseline_mode.value,
                    "diverged_from_admin": diverged,
                    "aggregate_only": access_mode == TableAccessMode.AGGREGATE_ONLY,
                    "min_group_size": exp.min_group_size
                    if exp.min_group_size is not None
                    else bundle.workspace.min_aggregation_group_size,
                    "in_catalog": bool(exp.exposed),
                    "group": subject,
                    "columns": cols,
                    "likely_personal": any(
                        col["sensitivity"] == "personal"
                        or col["column"].lower() in {"email", "phone", "iban"}
                        for col in cols
                    ),
                }
            )
        return {
            "tables": out,
            "group": subject,
            "groups": member_groups if not is_editorish else None,
            "can_edit": can_edit,
            "read_only": not can_edit,
            "min_aggregation_group_size": bundle.workspace.min_aggregation_group_size,
        }

    @app.post("/tables/expose")
    async def expose(body: ExposeBody, authorization: str | None = Header(default=None)) -> dict:
        """Share / unshare a table with one group (subject). Does not grant every group."""
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        store = app.state.store
        table_key = f"{body.schema_name}.{body.table}"
        group_name = _normalize_group_name(body.group or "")
        if not group_name:
            raise HTTPException(status_code=400, detail="group is required")
        policy = _require_group(store.bundle, group_name)
        _seed_admin_baseline(policy)
        mode = _resolve_expose_mode(body)
        current = coerce_table_access_mode(policy.tables.get(table_key, TableAccessMode.DENIED))
        if table_key in policy.admin_tables:
            ceiling = coerce_table_access_mode(policy.admin_tables[table_key])
        else:
            # No admin ceiling yet for this table: treat current live value as ceiling.
            ceiling = current
            policy.admin_tables[table_key] = current
        if not _principal_is_admin(principal) and _table_mode_rank(mode) < _table_mode_rank(ceiling):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Editors can only set table access at or below the admin baseline "
                    "(full → aggregate-only → denied). You can undo your own tightenings "
                    "back up to that baseline."
                ),
            )
        shared = mode != TableAccessMode.DENIED
        for exp in store.bundle.workspace.exposures:
            if exp.schema_name == body.schema_name and exp.table == body.table:
                policy.tables[table_key] = mode
                if _principal_is_admin(principal):
                    _set_admin_table_baseline(policy, table_key, mode)
                if body.min_group_size is not None:
                    exp.min_group_size = max(1, int(body.min_group_size))
                if shared:
                    exp.exposed = True
                    for col in exp.columns:
                        sens = col.sensitivity
                        if sens == Sensitivity.INTERNAL:
                            sens = _infer_sensitivity(col.column)
                        col_key = f"{table_key}.{col.column}"
                        if sens in {Sensitivity.PERSONAL, Sensitivity.FINANCIAL}:
                            policy.columns.setdefault(col_key, ColumnAccess.MASKED)
                            if _principal_is_admin(principal):
                                policy.admin_columns.setdefault(col_key, ColumnAccess.MASKED)
                elif not _any_group_has_table(store.bundle, table_key):
                    exp.exposed = False
                _sync_exposure_access_hints(store.bundle, body.schema_name, body.table)
                app.state.engine.bundle = store.bundle
                if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
                    await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
                _persist_store(app)
                return {
                    "ok": True,
                    "group": group_name,
                    "shared": shared,
                    "access_mode": mode.value,
                    "table": exp.model_dump(),
                }
        store.bundle.workspace.exposures.append(
            TableExposure(
                schema_name=body.schema_name,
                table=body.table,
                exposed=shared,
                aggregate_only=mode == TableAccessMode.AGGREGATE_ONLY,
                min_group_size=body.min_group_size,
            )
        )
        policy.tables[table_key] = mode
        if _principal_is_admin(principal):
            _set_admin_table_baseline(policy, table_key, mode)
        _sync_exposure_access_hints(store.bundle, body.schema_name, body.table)
        app.state.engine.bundle = store.bundle
        _persist_store(app)
        return {
            "ok": True,
            "group": group_name,
            "shared": shared,
            "access_mode": mode.value,
        }

    @app.patch("/workspace/privacy")
    async def workspace_privacy(
        body: WorkspacePrivacyBody, authorization: str | None = Header(default=None)
    ) -> dict:
        """Workspace-wide privacy defaults (min aggregation group size)."""
        await _req_principal(app, authorization, roles=["admin"])
        store = app.state.store
        store.bundle.workspace.min_aggregation_group_size = int(body.min_aggregation_group_size)
        app.state.engine.bundle = store.bundle
        _persist_store(app)
        return {
            "ok": True,
            "min_aggregation_group_size": store.bundle.workspace.min_aggregation_group_size,
        }

    @app.post("/tables/column-access")
    async def column_access(
        body: ColumnAccessBody, authorization: str | None = Header(default=None)
    ) -> dict:
        """Set column rule for one group only."""
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        try:
            access = ColumnAccess(body.access)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="access must be visible, masked, or hidden"
            ) from exc
        key = f"{body.schema_name}.{body.table}.{body.column}"
        store = app.state.store
        group_name = _normalize_group_name(body.group or "")
        if not group_name:
            raise HTTPException(status_code=400, detail="group is required")
        policy = _require_group(store.bundle, group_name)
        _seed_admin_baseline(policy)
        table_key = f"{body.schema_name}.{body.table}"
        table_mode = coerce_table_access_mode(policy.tables.get(table_key, TableAccessMode.DENIED))
        if table_mode == TableAccessMode.DENIED:
            raise HTTPException(
                status_code=400,
                detail=f"Share the table with group “{group_name}” before setting column rules.",
            )
        if table_mode == TableAccessMode.AGGREGATE_ONLY:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Aggregate-only tables do not use column disclosure rules: "
                    "columns may feed COUNT/SUM/AVG but individual values are never returned."
                ),
            )
        if key in policy.admin_columns:
            ceiling_access = _coerce_column_access(policy.admin_columns[key])
        else:
            # Missing admin column ceiling means admin left the default (visible).
            # Do not adopt the editor's live tightening as the new ceiling.
            ceiling_access = ColumnAccess.VISIBLE
            policy.admin_columns[key] = ColumnAccess.VISIBLE
        if (
            not _principal_is_admin(principal)
            and _column_access_rank(access) < _column_access_rank(ceiling_access)
        ):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Editors can only set column access at or below the admin baseline "
                    "(visible → masked → hidden). You can undo your own tightenings "
                    "back up to that baseline."
                ),
            )
        policy.columns[key] = access
        if _principal_is_admin(principal):
            _set_admin_column_baseline(policy, key, access)
        for exp in store.bundle.workspace.exposures:
            if exp.schema_name == body.schema_name and exp.table == body.table:
                for col in exp.columns:
                    if col.column == body.column and access == ColumnAccess.MASKED:
                        if col.sensitivity == Sensitivity.INTERNAL:
                            col.sensitivity = _infer_sensitivity(col.column)
        app.state.engine.bundle = store.bundle
        if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
            await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
        _persist_store(app)
        return {"ok": True, "column": key, "access": access.value, "group": group_name}

    @app.post("/tables/reset-to-admin")
    async def reset_to_admin(
        body: ResetToAdminBody, authorization: str | None = Header(default=None)
    ) -> dict:
        """Restore a group's live permissions to the admin-defined baseline.

        Editors use this after tightening rules. Optional table scope resets one table only.
        """
        await _req_principal(app, authorization, roles=["admin", "editor"])
        store = app.state.store
        group_name = _normalize_group_name(body.group or "")
        if not group_name:
            raise HTTPException(status_code=400, detail="group is required")
        policy = _require_group(store.bundle, group_name)
        table_key = None
        if body.table:
            schema = (body.schema_name or "public").strip() or "public"
            table_key = f"{schema}.{body.table}"
        result = _reset_group_to_admin_baseline(policy, table_key)
        if table_key:
            schema_name, _, table_name = table_key.partition(".")
            _sync_exposure_access_hints(store.bundle, schema_name, table_name)
        else:
            for exp in store.bundle.workspace.exposures:
                _sync_exposure_access_hints(store.bundle, exp.schema_name, exp.table)
        app.state.engine.bundle = store.bundle
        if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
            await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
        _persist_store(app)
        return {
            "ok": True,
            "group": group_name,
            "reset": result,
            "scope": table_key or "group",
        }

    def _apply_access_request_grant(
        *,
        store: Any,
        group_name: str,
        schema_name: str,
        table: str,
        column: str | None,
        requested_table_mode: str | None,
        requested_column_access: str | None,
        as_admin: bool,
    ) -> None:
        policy = _require_group(store.bundle, group_name)
        _seed_admin_baseline(policy)
        table_key = f"{schema_name}.{table}"
        mode = coerce_table_access_mode(requested_table_mode or "full")
        if mode == TableAccessMode.DENIED:
            mode = TableAccessMode.FULL
        policy.tables[table_key] = mode
        if as_admin:
            _set_admin_table_baseline(policy, table_key, mode)
        for exp in store.bundle.workspace.exposures:
            if exp.schema_name == schema_name and exp.table == table:
                exp.exposed = True
                break
        else:
            store.bundle.workspace.exposures.append(
                TableExposure(
                    schema_name=schema_name,
                    table=table,
                    exposed=True,
                    aggregate_only=mode == TableAccessMode.AGGREGATE_ONLY,
                )
            )
        if column and mode == TableAccessMode.FULL:
            col_key = f"{table_key}.{column}"
            access = _coerce_column_access(requested_column_access or "visible")
            if access == ColumnAccess.HIDDEN:
                access = ColumnAccess.VISIBLE
            policy.columns[col_key] = access
            if as_admin:
                _set_admin_column_baseline(policy, col_key, access)
        _sync_exposure_access_hints(store.bundle, schema_name, table)

    @app.post("/access-requests")
    async def create_access_request(
        body: AccessRequestCreateBody, authorization: str | None = Header(default=None)
    ) -> dict:
        principal = await _req_principal(app, authorization)
        store = app.state.store
        create_fn = getattr(store, "create_access_request", None)
        find_fn = getattr(store, "find_pending_access_request", None)
        if not callable(create_fn):
            raise HTTPException(status_code=500, detail="Access requests are unavailable.")
        member_groups = [g for g in (principal.groups or []) if g]
        group_name = _normalize_group_name(body.group or "")
        if not group_name:
            if not member_groups:
                raise HTTPException(
                    status_code=400,
                    detail="You need a data group before requesting access. Ask an admin.",
                )
            group_name = member_groups[0]
        if group_name not in member_groups and not _principal_is_admin(principal):
            if "editor" not in (principal.roles or []):
                raise HTTPException(
                    status_code=403,
                    detail="You can only request access for a group you belong to.",
                )
        _require_group(store.bundle, group_name)
        schema_name = (body.schema_name or "public").strip() or "public"
        table = (body.table or "").strip()
        if not table:
            raise HTTPException(status_code=400, detail="table is required")
        column = (body.column or "").strip() or None
        if callable(find_fn):
            dup = find_fn(
                requester_id=principal.id,
                group=group_name,
                schema_name=schema_name,
                table=table,
                column=column,
            )
            if dup:
                raise HTTPException(
                    status_code=409,
                    detail="You already have a pending request for this access.",
                )
        req = create_fn(
            {
                "requester_id": principal.id,
                "requester_email": principal.email,
                "group": group_name,
                "schema_name": schema_name,
                "table": table,
                "column": column,
                "requested_table_mode": body.requested_table_mode or ("full" if not column else None),
                "requested_column_access": body.requested_column_access
                or ("visible" if column else None),
                "reason": (body.reason or "").strip(),
            }
        )
        # Notify workspace admins and editors so they can review.
        notif_fn = getattr(store, "create_notification", None)
        if callable(notif_fn):
            target = f"{schema_name}.{table}" + (f".{column}" if column else "")
            for user in store.users.values():
                roles = list(user.get("roles") or [])
                if "admin" not in roles and "editor" not in roles:
                    continue
                uid = str(user.get("id") or "")
                if not uid or uid == principal.id:
                    continue
                notif_fn(
                    {
                        "user_id": uid,
                        "kind": "access_request_raised",
                        "title": "New access request",
                        "body": (
                            f"{principal.email} requested access to {target} "
                            f"(group {group_name})."
                        ),
                        "href": "/requests",
                        "payload": {
                            "request_id": req.get("id"),
                            "status": "pending",
                        },
                    }
                )
        return {"ok": True, "request": req}

    @app.get("/access-requests")
    async def list_access_requests(
        authorization: str | None = Header(default=None),
        status: str | None = None,
    ) -> dict:
        principal = await _req_principal(app, authorization)
        store = app.state.store
        list_fn = getattr(store, "list_access_requests", None)
        if not callable(list_fn):
            return {"requests": [], "count": 0}
        is_reviewer = _principal_is_admin(principal) or "editor" in (principal.roles or [])
        rows = list_fn(
            requester_id=None if is_reviewer else principal.id,
            status=status,
        )
        return {"requests": rows, "count": len(rows)}

    @app.post("/access-requests/{request_id}/decide")
    async def decide_access_request(
        request_id: str,
        body: AccessRequestDecideBody,
        authorization: str | None = Header(default=None),
    ) -> dict:
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        store = app.state.store
        get_fn = getattr(store, "get_access_request", None)
        update_fn = getattr(store, "update_access_request", None)
        notif_fn = getattr(store, "create_notification", None)
        if not callable(get_fn) or not callable(update_fn):
            raise HTTPException(status_code=500, detail="Access requests are unavailable.")
        req = get_fn(request_id)
        if not req:
            raise HTTPException(status_code=404, detail="Unknown access request.")
        if req.get("status") != "pending":
            raise HTTPException(status_code=400, detail="This request was already decided.")
        decision = (body.status or "").strip().lower()
        if decision not in {"approved", "denied"}:
            raise HTTPException(status_code=400, detail="status must be approved or denied")
        if decision == "approved":
            _apply_access_request_grant(
                store=store,
                group_name=str(req["group"]),
                schema_name=str(req.get("schema_name") or "public"),
                table=str(req["table"]),
                column=req.get("column"),
                requested_table_mode=req.get("requested_table_mode"),
                requested_column_access=req.get("requested_column_access"),
                as_admin=_principal_is_admin(principal),
            )
            app.state.engine.bundle = store.bundle
            if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
                await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
            _persist_store(app)
        now = time.time()
        updated = update_fn(
            request_id,
            {
                "status": decision,
                "reviewer_id": principal.id,
                "reviewer_email": principal.email,
                "decision_note": (body.decision_note or "").strip() or None,
                "decided_at": now,
            },
        )
        target = f"{req.get('schema_name')}.{req.get('table')}"
        if req.get("column"):
            target = f"{target}.{req.get('column')}"
        if callable(notif_fn):
            notif_fn(
                {
                    "user_id": req["requester_id"],
                    "kind": "access_request_decided",
                    "title": (
                        "Access request approved"
                        if decision == "approved"
                        else "Access request denied"
                    ),
                    "body": (
                        f"Your request for {target} was {decision}."
                        + (
                            f" Note: {body.decision_note}"
                            if (body.decision_note or "").strip()
                            else ""
                        )
                    ),
                    "href": "/requests",
                    "payload": {"request_id": request_id, "status": decision},
                }
            )
        return {"ok": True, "request": updated}

    @app.get("/notifications")
    async def list_notifications(authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        store = app.state.store
        list_fn = getattr(store, "list_notifications", None)
        count_fn = getattr(store, "count_unread_notifications", None)
        items = list_fn(user_id=principal.id) if callable(list_fn) else []
        unread = count_fn(principal.id) if callable(count_fn) else sum(
            1 for n in items if not n.get("read")
        )
        return {"notifications": items, "unread_count": unread}

    @app.post("/notifications/{notification_id}/read")
    async def read_notification(
        notification_id: str, authorization: str | None = Header(default=None)
    ) -> dict:
        principal = await _req_principal(app, authorization)
        mark = getattr(app.state.store, "mark_notification_read", None)
        if not callable(mark) or not mark(notification_id, principal.id):
            raise HTTPException(status_code=404, detail="Unknown notification.")
        return {"ok": True}

    @app.post("/notifications/read-all")
    async def read_all_notifications(authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        mark = getattr(app.state.store, "mark_all_notifications_read", None)
        n = mark(principal.id) if callable(mark) else 0
        return {"ok": True, "marked": n}

    @app.get("/access/subjects")
    async def access_subjects(authorization: str | None = Header(default=None)) -> dict:
        """Groups (+ people for editors/admins) for Data & Permissions."""
        principal = await _req_principal(app, authorization)
        is_reviewer = _principal_is_admin(principal) or "editor" in (principal.roles or [])
        bundle = app.state.store.bundle
        member_groups = {g for g in (principal.groups or []) if g}
        groups = []
        for g in bundle.workspace.matrix.groups:
            if not is_reviewer and g.group not in member_groups:
                continue
            shared = sum(1 for allowed in g.tables.values() if _table_mode_shared(allowed))
            groups.append(
                {
                    "id": g.group,
                    "label": g.group,
                    "kind": "group",
                    "shared_tables": shared,
                }
            )
        people = []
        if is_reviewer:
            for user in app.state.store.users.values():
                people.append(
                    {
                        "id": user.get("id"),
                        "label": user.get("email") or user.get("id"),
                        "kind": "person",
                        "groups": list(user.get("groups") or []),
                        "roles": list(user.get("roles") or []),
                    }
                )
        return {"groups": groups, "people": people, "can_edit": is_reviewer}

    @app.post("/access/groups")
    async def create_access_group(
        body: CreateGroupBody, authorization: str | None = Header(default=None)
    ) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        store = app.state.store
        group = _create_group(store.bundle, body.name)
        app.state.engine.bundle = store.bundle
        if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
            await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
        _persist_store(app)
        return {"ok": True, "group": group.group}

    @app.delete("/access/groups/{name}")
    async def delete_access_group(
        name: str, authorization: str | None = Header(default=None)
    ) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        store = app.state.store
        group_name = _normalize_group_name(name)
        before = len(store.bundle.workspace.matrix.groups)
        store.bundle.workspace.matrix.groups = [
            g for g in store.bundle.workspace.matrix.groups if g.group != group_name
        ]
        if len(store.bundle.workspace.matrix.groups) == before:
            raise HTTPException(status_code=404, detail=f"Unknown group “{group_name}”.")
        for user in store.users.values():
            user_groups = list(user.get("groups") or [])
            if group_name in user_groups:
                user["groups"] = [g for g in user_groups if g != group_name]
                put = getattr(store, "put_user", None)
                if callable(put):
                    put(user)
        app.state.engine.bundle = store.bundle
        if store.bundle.workspace.enforcement_mode == "native" and app.state.runtime.dsn:
            await apply_native_policies_best_effort(app.state.runtime.dsn, store.bundle)
        _persist_store(app)
        return {"ok": True, "deleted": group_name}

    @app.get("/access/matrix")
    async def matrix(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        return app.state.store.bundle.workspace.matrix.model_dump()

    @app.put("/access/matrix")
    async def put_matrix(
        body: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        app.state.store.bundle.workspace.matrix = AccessMatrix.model_validate(body)
        app.state.engine.bundle = app.state.store.bundle
        if app.state.runtime.dsn:
            await apply_native_policies_best_effort(app.state.runtime.dsn, app.state.store.bundle)
        _persist_store(app)
        return {"ok": True}

    @app.get("/audit")
    async def audit(
        authorization: str | None = Header(default=None),
        person: str | None = None,
        client: str | None = None,
        table: str | None = None,
        group: str | None = None,
        verdict: str | None = None,
        access_kind: str | None = None,
        block_kind: str | None = None,
        period_days: int = 7,
        limit: int = 300,
    ) -> dict:
        """Governance audit feed with filters, summary KPIs, and enriched events.

        Workspace audit console is admin-only. Non-admins use /activity for self history.
        """
        from facet_core.audit.classify import enrich_audit_event

        principal = await _req_principal(app, authorization, roles=["admin"])
        is_workspace_admin = True
        now = time.time()
        days = max(1, min(int(period_days or 7), 90))
        cutoff = now - (days * 86400)
        raw = list(app.state.store.audit_log or [])
        enriched = [enrich_audit_event(e) for e in raw if float(e.get("ts") or 0) >= cutoff]

        people = sorted(
            {
                str(e.get("principal_email") or e.get("principal_id"))
                for e in enriched
                if e.get("principal_email") or e.get("principal_id")
            }
        )
        clients = sorted(
            {
                str(e.get("client"))
                for e in enriched
                if e.get("client") and str(e.get("client")) not in {"None", ""}
            }
        )
        tables = sorted(
            {
                t
                for e in enriched
                for t in (e.get("tables") or [])
                if t
            }
        )
        groups = sorted(
            {
                g
                for e in enriched
                for g in (e.get("groups") or [])
                if g
            }
        )

        rows = enriched
        if person:
            rows = [
                r
                for r in rows
                if r.get("principal_email") == person or r.get("principal_id") == person
            ]
        if client:
            rows = [r for r in rows if str(r.get("client") or "") == client]
        if table:
            needle = table.lower()
            rows = [
                r
                for r in rows
                if any(needle in str(t).lower() for t in (r.get("tables") or []))
            ]
        if group:
            rows = [r for r in rows if group in (r.get("groups") or [])]
        if verdict:
            v = verdict.lower()
            if v in {"allow", "allowed"}:
                rows = [
                    r
                    for r in rows
                    if str(r.get("verdict") or "").lower() in {"allow", "allowed", "ok"}
                ]
            elif v in {"blocked", "deny", "denied"}:
                rows = [
                    r
                    for r in rows
                    if str(r.get("verdict") or "").lower() in {"blocked", "deny", "denied"}
                ]
            else:
                rows = [r for r in rows if str(r.get("verdict") or "").lower() == v]
        if access_kind:
            rows = [r for r in rows if r.get("access_kind") == access_kind]
        if block_kind:
            if block_kind == "other":
                known = {
                    "unauthorized_table",
                    "unauthorized_row",
                    "aggregation_policy",
                }
                rows = [
                    r
                    for r in rows
                    if str(r.get("verdict") or "").lower() in {"blocked", "deny", "denied"}
                    and r.get("block_kind") not in known
                ]
            else:
                rows = [r for r in rows if r.get("block_kind") == block_kind]

        def _is_blocked(v: Any) -> bool:
            return str(v or "").lower() in {"blocked", "deny", "denied"}

        def _is_allowed(v: Any) -> bool:
            return str(v or "").lower() in {"allow", "allowed", "ok"}

        # KPIs from the period window (unfiltered by UI chips except period)
        period_events = enriched
        allowed = sum(1 for e in period_events if _is_allowed(e.get("verdict")))
        blocked = sum(1 for e in period_events if _is_blocked(e.get("verdict")))
        reveals = sum(1 for e in period_events if str(e.get("verdict") or "").lower() == "reveal")
        queries = sum(
            1 for e in period_events if str(e.get("verdict") or "").lower() != "reveal"
        )
        rows_returned = sum(
            int(e.get("row_count") or 0)
            for e in period_events
            if _is_allowed(e.get("verdict"))
        )
        security_events = {
            "unauthorized_table": sum(
                1 for e in period_events if e.get("block_kind") == "unauthorized_table"
            ),
            "unauthorized_row": sum(
                1 for e in period_events if e.get("block_kind") == "unauthorized_row"
            ),
            "aggregation_policy": sum(
                1 for e in period_events if e.get("block_kind") == "aggregation_policy"
            ),
            "other_blocked": sum(
                1
                for e in period_events
                if _is_blocked(e.get("verdict"))
                and e.get("block_kind")
                not in {
                    "unauthorized_table",
                    "unauthorized_row",
                    "aggregation_policy",
                }
            ),
        }

        lim = max(1, min(int(limit or 300), 1000))
        events = list(reversed(rows[-lim:]))
        return {
            "events": events,
            "count": len(events),
            "scope": "workspace" if is_workspace_admin else "self",
            "summary": {
                "period_days": days,
                "queries": queries,
                "allowed": allowed,
                "blocked": blocked,
                "reveals": reveals,
                "rows_returned": rows_returned,
                "security_events": security_events,
            },
            "filters": {
                "people": people if is_workspace_admin else [principal.email or principal.id],
                "clients": clients,
                "tables": tables,
                "groups": groups,
            },
        }

    @app.get("/people")
    async def list_people(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin", "editor"])
        people = []
        for user in app.state.store.users.values():
            uid = str(user.get("id") or "")
            people.append(
                {
                    "id": uid,
                    "email": user.get("email"),
                    "display_name": user.get("display_name"),
                    "roles": list(user.get("roles") or []),
                    "groups": list(user.get("groups") or []),
                    "suspended": bool((user.get("attributes") or {}).get("suspended")),
                    "must_change_password": _user_must_change_password(app.state.store, uid),
                }
            )
        people.sort(key=lambda p: (p.get("email") or ""))
        return {"people": people, "count": len(people)}

    @app.post("/people/invite")
    async def invite(body: InviteBody, authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        from passlib.hash import bcrypt

        requested = [r for r in (body.roles or []) if r]
        if not requested:
            requested = ["member"]
        if not _principal_is_admin(principal):
            if _role_rank(requested) > 1:
                raise HTTPException(
                    status_code=403,
                    detail="Editors can invite members only. Only admins can create editors or admins.",
                )
            requested = ["member"]

        group_names = [_normalize_group_name(g) for g in body.groups if g and g.strip()]
        group_names = [g for g in group_names if g]
        for g in group_names:
            _require_group(app.state.store.bundle, g)

        email = (body.email or "").strip().lower()
        if not email or "@" not in email:
            raise HTTPException(status_code=400, detail="A valid email is required.")
        store = app.state.store
        for existing in store.users.values():
            if str(existing.get("email") or "").strip().lower() == email:
                raise HTTPException(
                    status_code=409,
                    detail=f"A user with email {email} already exists.",
                )

        local_part = email.split("@", 1)[0]
        base_uid = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in local_part)
        base_uid = (base_uid.strip("._-") or "user")[:40]
        uid = base_uid
        if uid in store.users:
            uid = f"{base_uid}-{secrets.token_hex(3)}"

        temporary_password = secrets.token_urlsafe(14)
        user = {
            "id": uid,
            "email": email,
            "display_name": base_uid,
            "password_hash": bcrypt.hash(temporary_password),
            "groups": group_names,
            "roles": requested,
            "attributes": {
                "region": "eu",
                "must_change_password": "1",
            },
        }
        store.users[uid] = user
        put = getattr(store, "put_user", None)
        if callable(put):
            put(user)
        return {
            "ok": True,
            "user_id": uid,
            "temporary_password": temporary_password,
            "must_change_password": True,
            "groups": group_names,
            "message": (
                "Share this temporary password out of band. The user must change it "
                "on first sign-in (no email is sent)."
            ),
        }

    @app.post("/people/{user_id}/reset-password")
    async def reset_person_password(
        user_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict:
        """Issue a new temporary password (no SMTP). Target must change it on next login."""
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        from passlib.hash import bcrypt

        store = app.state.store
        user = store.users.get(user_id)
        if not user:
            raise HTTPException(status_code=404, detail=f"Unknown member “{user_id}”.")
        target_roles = list(user.get("roles") or ["member"])
        if not _principal_is_admin(principal):
            if _role_rank(target_roles) > 1:
                raise HTTPException(
                    status_code=403,
                    detail="Editors can only reset passwords for members.",
                )
        if user_id == principal.id:
            raise HTTPException(
                status_code=400,
                detail="Use Change password for your own account.",
            )
        temporary_password = secrets.token_urlsafe(14)
        attrs = dict(user.get("attributes") or {})
        attrs["must_change_password"] = "1"
        updated = {
            **user,
            "password_hash": bcrypt.hash(temporary_password),
            "attributes": attrs,
        }
        store.users[user_id] = updated
        put = getattr(store, "put_user", None)
        if callable(put):
            put(updated)
        return {
            "ok": True,
            "user_id": user_id,
            "email": user.get("email"),
            "temporary_password": temporary_password,
            "must_change_password": True,
            "message": (
                "Share this temporary password out of band. The user must change it "
                "on next sign-in (no email is sent)."
            ),
        }

    @app.patch("/people/{user_id}")
    async def update_person(
        user_id: str,
        body: UpdatePersonBody,
        authorization: str | None = Header(default=None),
    ) -> dict:
        """Update workspace role and/or data access groups for a member."""
        principal = await _req_principal(app, authorization, roles=["admin", "editor"])
        store = app.state.store
        user = store.users.get(user_id)
        if not user:
            raise HTTPException(status_code=404, detail=f"Unknown member “{user_id}”.")

        current_roles = list(user.get("roles") or ["member"])
        next_roles = list(current_roles)
        if body.roles is not None:
            next_roles = [r for r in body.roles if r]
            if not next_roles:
                next_roles = ["member"]

        if not _principal_is_admin(principal):
            if _role_rank(current_roles) > 1:
                raise HTTPException(
                    status_code=403,
                    detail="Editors can only manage members, not other editors or admins.",
                )
            if body.roles is not None and _role_rank(next_roles) > 1:
                raise HTTPException(
                    status_code=403,
                    detail="Editors cannot promote members to editor or admin.",
                )
            next_roles = ["member"]
            if body.suspended is not None:
                raise HTTPException(
                    status_code=403,
                    detail="Only admins can suspend accounts.",
                )

        next_groups = list(user.get("groups") or [])
        if body.groups is not None:
            next_groups = [_normalize_group_name(g) for g in body.groups if g and g.strip()]
            next_groups = [g for g in next_groups if g]
            for g in next_groups:
                _require_group(store.bundle, g)

        # Do not remove the last workspace admin.
        was_admin = "admin" in current_roles
        will_be_admin = "admin" in next_roles
        if was_admin and not will_be_admin:
            other_admins = [
                u
                for uid, u in store.users.items()
                if uid != user_id and "admin" in (u.get("roles") or [])
            ]
            if not other_admins:
                raise HTTPException(
                    status_code=400,
                    detail="Cannot remove the last workspace admin.",
                )

        attrs = dict(user.get("attributes") or {})
        if body.suspended is not None:
            if body.suspended:
                attrs["suspended"] = True
            else:
                attrs.pop("suspended", None)

        user = {
            **user,
            "roles": next_roles,
            "groups": next_groups,
            "attributes": attrs,
        }
        store.users[user_id] = user
        put = getattr(store, "put_user", None)
        if callable(put):
            put(user)
        return {
            "ok": True,
            "person": {
                "id": user.get("id"),
                "email": user.get("email"),
                "display_name": user.get("display_name"),
                "roles": list(user.get("roles") or []),
                "groups": list(user.get("groups") or []),
                "suspended": bool((user.get("attributes") or {}).get("suspended")),
            },
        }

    def _catalog_query_counts(period_days: int = 7) -> dict[str, int]:
        cutoff = time.time() - max(1, period_days) * 86400
        counts: dict[str, int] = {}
        for ev in app.state.store.audit_log:
            if float(ev.get("ts") or 0) < cutoff:
                continue
            tables = ev.get("tables") or []
            if not tables:
                sql = ev.get("original_sql") or ""
                for exp in app.state.store.bundle.workspace.exposures:
                    key = f"{exp.schema_name}.{exp.table}"
                    if key in sql or f" {exp.table} " in f" {sql} ":
                        tables = list(tables) + [key]
            for t in tables:
                key = str(t)
                if "." not in key:
                    key = f"public.{key}"
                counts[key] = counts.get(key, 0) + 1
        return counts

    @app.get("/catalog")
    async def catalog(
        authorization: str | None = Header(default=None),
        period_days: int = 7,
    ) -> dict:
        await _req_principal(app, authorization, roles=["admin", "editor"])
        counts = _catalog_query_counts(period_days)
        payload = catalog_workspace(app.state.store.bundle, counts)
        # Back-compat for Overview / older clients
        payload["needs_attention"] = needs_attention(app.state.store.bundle, counts)
        payload["period_days"] = max(1, min(int(period_days or 7), 90))
        return payload

    @app.get("/catalog/preview")
    async def preview(group: str, authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin", "editor"])
        view = agent_preview_view(app.state.store.bundle, [group])
        return {
            "group": group,
            "schema": view["raw"],  # back-compat
            **view,
        }

    @app.post("/catalog/docs")
    async def save_catalog_docs(
        body: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict:
        """Update business documentation for one table (label, description, columns)."""
        await _req_principal(app, authorization, roles=["admin", "editor"])
        schema = str(body.get("schema") or "public")
        table = str(body.get("table") or "")
        if not table:
            raise HTTPException(status_code=400, detail="table is required")
        exp = next(
            (
                e
                for e in app.state.store.bundle.workspace.exposures
                if e.schema_name == schema and e.table == table
            ),
            None,
        )
        if not exp:
            raise HTTPException(status_code=404, detail=f"Unknown table {schema}.{table}")

        if "label" in body:
            label = body.get("label")
            exp.label = str(label).strip() if label else None
        if "description" in body:
            desc = body.get("description")
            exp.description = str(desc).strip() if desc else None

        col_updates = body.get("columns") or []
        if isinstance(col_updates, list) and col_updates:
            by_name = {c.column: c for c in exp.columns}
            for item in col_updates:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("column") or "")
                col = by_name.get(name)
                if not col:
                    continue
                if "description" in item:
                    d = item.get("description")
                    col.description = str(d).strip() if d else None
                if "synonyms" in item:
                    syn = item.get("synonyms") or []
                    if isinstance(syn, str):
                        syn = [s.strip() for s in syn.split(",") if s.strip()]
                    col.synonyms = [str(s).strip() for s in syn if str(s).strip()]

        app.state.engine.bundle = app.state.store.bundle
        _persist_store(app)
        counts = _catalog_query_counts(7)
        detail = catalog_workspace(app.state.store.bundle, counts)
        table_key = f"{schema}.{table}"
        saved = next((t for t in detail["tables"] if t["key"] == table_key), None)
        return {"ok": True, "table": saved}

    @app.get("/certified")
    async def certified(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization)
        return {
            "queries": [q.model_dump() for q in app.state.store.bundle.workspace.certified_queries]
        }

    @app.post("/connect")
    async def connect(body: ConnectBody, authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        client_id = (body.client or "pat").strip() or "pat"
        token = app.state.auth.issue_pat(principal, client=client_id)
        watch_id = secrets.token_urlsafe(12)
        app.state.connect_watches[watch_id] = {
            "token": token,
            "client": client_id,
            "principal_id": principal.id,
            "created_at": time.time(),
            "seen_at": None,
        }
        # Keep only recent watches in memory.
        if len(app.state.connect_watches) > 200:
            oldest = sorted(
                app.state.connect_watches.items(),
                key=lambda item: item[1].get("created_at") or 0,
            )[:50]
            for key, _ in oldest:
                app.state.connect_watches.pop(key, None)
        exposed = len(app.state.store.bundle.exposed_tables())
        workspace = app.state.store.bundle.workspace.name
        return {
            "client": client_id,
            "consent": (
                f"{client_id} will query {workspace} as {principal.email}. "
                f"Read-only. {exposed} tables exposed. Setup issued - not yet a verified connection."
            ),
            "snippet": _mcp_http_snippet(token),
            "prompt": _connect_setup_prompt(
                client=client_id,
                token=token,
                workspace=workspace,
                email=principal.email,
                exposed=exposed,
            ),
            "token": token,
            "watch_id": watch_id,
            "cloud_only": client_id == "claude-ai",
        }

    @app.get("/connect/status")
    async def connect_status(
        watch_id: str, authorization: str | None = Header(default=None)
    ) -> dict:
        principal = await _req_principal(app, authorization)
        watch = app.state.connect_watches.get(watch_id)
        if not watch or watch.get("principal_id") != principal.id:
            return {"seen": False, "unknown": True}
        return {
            "seen": bool(watch.get("seen_at")),
            "client": watch.get("client"),
            "unknown": False,
        }

    @app.get("/connect/clients")
    async def connect_clients(authorization: str | None = Header(default=None)) -> dict:
        """Honest AI client statuses derived from PATs, live watches, and audit - not local installs."""
        await _req_principal(app, authorization)
        catalog = [
            {"id": "claude-code", "label": "Claude Code"},
            {"id": "cursor", "label": "Cursor"},
            {"id": "claude-desktop", "label": "Claude Desktop"},
        ]
        issued: dict[str, int] = {}
        list_fn = getattr(app.state.store, "list_pat_clients", None)
        if callable(list_fn):
            for row in list_fn():
                cid = str(row.get("client") or "")
                if cid:
                    issued[cid] = int(row.get("tokens") or 1)

        watches = getattr(app.state, "connect_watches", {}) or {}
        seen_clients: dict[str, float] = {}
        for watch in watches.values():
            cid = str(watch.get("client") or "")
            if not cid:
                continue
            seen_at = watch.get("seen_at")
            if seen_at:
                prev = seen_clients.get(cid)
                if prev is None or float(seen_at) > prev:
                    seen_clients[cid] = float(seen_at)

        catalog_ids = {item["id"] for item in catalog}
        setup_ids = sorted(cid for cid in issued if cid in catalog_ids)
        # Unambiguous fallback: only one configured AI client → its MCP traffic was often
        # audited as generic `pat` before client labels were persisted on every PAT.
        sole_setup = setup_ids[0] if len(setup_ids) == 1 else None

        last_activity: dict[str, dict[str, Any]] = {}
        for ev in app.state.store.audit_log:
            cid = _attribute_audit_client(ev.get("client"), sole_setup)
            if not cid or cid not in catalog_ids:
                continue
            ts = ev.get("ts")
            if not isinstance(ts, (int, float)):
                continue
            prev = last_activity.get(cid)
            if prev is None or float(ts) > float(prev.get("ts") or 0):
                last_activity[cid] = {
                    "ts": float(ts),
                    "verdict": ev.get("verdict"),
                    "intent": ev.get("intent"),
                    "attributed": str(ev.get("client") or "") != cid,
                }

        clients = []
        for item in catalog:
            cid = item["id"]
            setup = cid in issued
            contacted = cid in seen_clients
            activity = last_activity.get(cid)
            if activity:
                status = "active"
            elif contacted:
                status = "gateway_contacted"
            elif setup:
                status = "setup_issued"
            else:
                status = "not_set_up"
            clients.append(
                {
                    "id": cid,
                    "label": item["label"],
                    "status": status,
                    "setup_issued": setup,
                    "setup_tokens": issued.get(cid, 0),
                    "gateway_contacted": contacted,
                    "gateway_seen_at": seen_clients.get(cid),
                    "last_activity_at": activity.get("ts") if activity else None,
                    "last_intent": activity.get("intent") if activity else None,
                    "last_verdict": activity.get("verdict") if activity else None,
                    "activity_attributed": bool(activity.get("attributed")) if activity else False,
                }
            )
        return {
            "clients": clients,
            "limitation": (
                "Facet cannot detect whether Claude Code, Cursor, or Desktop is installed locally. "
                "Statuses reflect setup tokens, gateway contact in this process, and audited queries. "
                "If only one AI client is set up, anonymous MCP traffic (legacy `pat` label) is "
                "counted toward that client."
            ),
        }

    @app.get("/governance")
    async def governance(authorization: str | None = Header(default=None)) -> dict:
        """Unified AI Governance payload - users × clients × tokens × audit (no invented installs)."""
        viewer = await _req_principal(app, authorization, roles=["admin"])
        store = app.state.store
        bundle = store.bundle
        now = time.time()
        week_ago = now - 7 * 24 * 3600
        catalog = [
            {"id": "claude-code", "label": "Claude Code"},
            {"id": "cursor", "label": "Cursor"},
            {"id": "claude-desktop", "label": "Claude Desktop"},
        ]
        catalog_ids = {c["id"] for c in catalog}
        label_of = {c["id"]: c["label"] for c in catalog}

        list_conn = getattr(store, "list_connections", None)
        tokens = list(list_conn()) if callable(list_conn) else []
        labeled_tokens = [t for t in tokens if t.get("identification") == "labeled"]
        unidentified_tokens = [t for t in tokens if t.get("identification") != "labeled"]

        audit = list(store.audit_log or [])
        # MCP / AI traffic only (exclude Facet UI / stdio noise from "AI client" metrics)
        def _ai_client_key(raw: Any) -> str | None:
            cid = str(raw or "").strip()
            if not cid or cid.lower() in {"local", "stdio", "none", "null"}:
                return None
            if cid in catalog_ids:
                return cid
            if cid in {"pat"}:
                return "unidentified"
            return cid

        def _is_blocked(verdict: Any) -> bool:
            return str(verdict or "") in {"blocked", "deny", "denied"}

        def _is_allowed(verdict: Any) -> bool:
            return str(verdict or "") in {"allow", "allowed", "ok"}

        is_workspace_admin = "admin" in (viewer.roles or [])
        ai_events = []
        for ev in audit:
            if not is_workspace_admin and ev.get("principal_id") != viewer.id:
                continue
            key = _ai_client_key(ev.get("client"))
            if key is None and str(ev.get("client") or "") in {"local", "stdio"}:
                continue
            # Include unidentified MCP (`pat`) and labeled clients; skip pure UI local
            if key is None and not ev.get("client"):
                # Untagged - treat as unidentified AI/MCP if it has SQL intent
                if not (ev.get("original_sql") or ev.get("intent")):
                    continue
                key = "unidentified"
            if key is None:
                continue
            ai_events.append({**ev, "_client_key": key})

        week_events = [
            e for e in ai_events if isinstance(e.get("ts"), (int, float)) and float(e["ts"]) >= week_ago
        ]
        allowed_week = sum(1 for e in week_events if _is_allowed(e.get("verdict")))
        blocked_week = sum(1 for e in week_events if _is_blocked(e.get("verdict")))
        unidentified_query_week = sum(1 for e in week_events if e.get("_client_key") == "unidentified")

        # Per-user + per-(user,client) aggregates
        by_user: dict[str, dict[str, Any]] = {}
        by_user_client: dict[tuple[str, str], dict[str, Any]] = {}
        for ev in ai_events:
            uid = str(ev.get("principal_id") or "")
            if not uid:
                continue
            ckey = str(ev.get("_client_key") or "unidentified")
            bucket = by_user.setdefault(
                uid,
                {
                    "queries": 0,
                    "queries_week": 0,
                    "allowed_week": 0,
                    "blocked_week": 0,
                    "last_ts": None,
                    "last_intent": None,
                    "last_verdict": None,
                    "clients": set(),
                },
            )
            bucket["queries"] += 1
            ts = ev.get("ts")
            if isinstance(ts, (int, float)):
                if bucket["last_ts"] is None or float(ts) > float(bucket["last_ts"]):
                    bucket["last_ts"] = float(ts)
                    bucket["last_intent"] = ev.get("intent")
                    bucket["last_verdict"] = ev.get("verdict")
                if float(ts) >= week_ago:
                    bucket["queries_week"] += 1
                    if _is_allowed(ev.get("verdict")):
                        bucket["allowed_week"] += 1
                    if _is_blocked(ev.get("verdict")):
                        bucket["blocked_week"] += 1
            if ckey != "unidentified":
                bucket["clients"].add(ckey)
            else:
                bucket["clients"].add("unidentified")

            uc = by_user_client.setdefault(
                (uid, ckey),
                {
                    "queries": 0,
                    "queries_week": 0,
                    "last_ts": None,
                    "last_intent": None,
                    "last_verdict": None,
                },
            )
            uc["queries"] += 1
            if isinstance(ts, (int, float)):
                if uc["last_ts"] is None or float(ts) > float(uc["last_ts"]):
                    uc["last_ts"] = float(ts)
                    uc["last_intent"] = ev.get("intent")
                    uc["last_verdict"] = ev.get("verdict")
                if float(ts) >= week_ago:
                    uc["queries_week"] += 1

        users_out = []
        active_users = 0
        for user in store.users.values():
            uid = str(user.get("id"))
            attrs = user.get("attributes") or {}
            suspended = bool(attrs.get("suspended"))
            roles = list(user.get("roles") or [])
            groups = list(user.get("groups") or [])
            stats = by_user.get(uid, {})
            user_tokens = [t for t in tokens if t.get("user_id") == uid]
            labeled = [t for t in user_tokens if t.get("identification") == "labeled"]
            unidentified = [t for t in user_tokens if t.get("identification") != "labeled"]

            # Per-client rows: union of labeled tokens + observed audit clients
            client_ids = sorted(
                {t["client"] for t in labeled if t.get("client")}
                | {c for c in (stats.get("clients") or set()) if c != "unidentified"}
            )
            clients_detail = []
            for cid in client_ids:
                tok_n = sum(1 for t in labeled if t.get("client") == cid)
                uc = by_user_client.get((uid, cid), {})
                last_ts = uc.get("last_ts")
                if last_ts and float(last_ts) >= week_ago:
                    cstatus = "observed_active"
                elif last_ts:
                    cstatus = "observed_idle"
                elif tok_n:
                    cstatus = "token_issued"
                else:
                    cstatus = "unknown"
                clients_detail.append(
                    {
                        "id": cid,
                        "label": label_of.get(cid, cid),
                        "issued_tokens": tok_n,
                        "status": cstatus,
                        "last_activity_at": last_ts,
                        "last_intent": uc.get("last_intent"),
                        "last_verdict": uc.get("last_verdict"),
                        "queries_week": int(uc.get("queries_week") or 0),
                    }
                )
            # Unidentified traffic / tokens for this user
            uc_uid = by_user_client.get((uid, "unidentified"), {})
            if unidentified or uc_uid.get("queries"):
                clients_detail.append(
                    {
                        "id": "unidentified",
                        "label": "Unidentified",
                        "issued_tokens": len(unidentified),
                        "status": "unidentified",
                        "last_activity_at": uc_uid.get("last_ts"),
                        "last_intent": uc_uid.get("last_intent"),
                        "last_verdict": uc_uid.get("last_verdict"),
                        "queries_week": int(uc_uid.get("queries_week") or 0),
                    }
                )

            last_ts = stats.get("last_ts")
            queries_week = int(stats.get("queries_week") or 0)
            if suspended:
                status = "suspended"
            elif last_ts and float(last_ts) >= week_ago:
                status = "active"
                active_users += 1
            else:
                status = "inactive"

            is_admin = "admin" in roles
            accessible: list[dict[str, str]] = []
            if is_admin:
                accessible = [
                    {"table": f"{e.schema_name}.{e.table}", "mode": "full"}
                    for e in bundle.workspace.exposures
                    if e.exposed
                ]
            else:
                for e in bundle.workspace.exposures:
                    if not e.exposed:
                        continue
                    if bundle.may_access_table(groups, e.schema_name, e.table):
                        mode = bundle.table_access_mode(groups, e.schema_name, e.table)
                        accessible.append(
                            {"table": f"{e.schema_name}.{e.table}", "mode": mode.value}
                        )

            recent = [
                {
                    "ts": e.get("ts"),
                    "client": e.get("_client_key"),
                    "client_label": label_of.get(str(e.get("_client_key")), e.get("_client_key")),
                    "intent": e.get("intent"),
                    "verdict": e.get("verdict"),
                    "reason": e.get("reason") or e.get("message"),
                }
                for e in reversed(ai_events)
                if str(e.get("principal_id") or "") == uid
            ][:25]

            users_out.append(
                {
                    "id": uid,
                    "email": user.get("email"),
                    "display_name": user.get("display_name"),
                    "is_you": uid == viewer.id,
                    "roles": roles,
                    "groups": groups,
                    "suspended": suspended,
                    "status": status,
                    "ai_clients": [c["label"] for c in clients_detail if c["id"] != "unidentified"],
                    "clients": clients_detail,
                    "issued_tokens": len(user_tokens),
                    "labeled_tokens": len(labeled),
                    "unidentified_tokens": len(unidentified),
                    "tokens": user_tokens,
                    "last_activity_at": last_ts,
                    "last_intent": stats.get("last_intent"),
                    "last_verdict": stats.get("last_verdict"),
                    "queries_total": int(stats.get("queries") or 0),
                    "queries_week": queries_week,
                    "allowed_week": int(stats.get("allowed_week") or 0),
                    "blocked_week": int(stats.get("blocked_week") or 0),
                    "accessible_tables": accessible,
                    "tables_count": len(accessible),
                    "admin_bypasses_groups": is_admin,
                    "recent_activity": recent,
                }
            )
        users_out.sort(key=lambda u: (not u.get("is_you"), u.get("email") or ""))

        # Catalog client inventory (tokens issued vs observed)
        client_rows = []
        for item in catalog:
            cid = item["id"]
            tok_n = sum(1 for t in labeled_tokens if t.get("client") == cid)
            last_act = None
            last_intent = None
            users_n = 0
            for u in users_out:
                match = next((c for c in u["clients"] if c["id"] == cid), None)
                if not match:
                    continue
                users_n += 1
                ts = match.get("last_activity_at")
                if ts and (last_act is None or float(ts) > last_act):
                    last_act = float(ts)
                    last_intent = match.get("last_intent")
            if last_act and last_act >= week_ago:
                status = "observed_active"
            elif last_act:
                status = "observed_idle"
            elif tok_n:
                status = "token_issued"
            else:
                status = "not_seen"
            client_rows.append(
                {
                    "id": cid,
                    "label": item["label"],
                    "status": status,
                    "issued_tokens": tok_n,
                    "users": users_n,
                    "last_activity_at": last_act,
                    "last_intent": last_intent,
                }
            )

        recent_feed = []
        email_by_id = {u["id"]: u.get("email") for u in users_out}
        name_by_id = {u["id"]: u.get("display_name") for u in users_out}
        for e in reversed(ai_events[-80:]):
            uid = str(e.get("principal_id") or "")
            ckey = str(e.get("_client_key") or "unidentified")
            recent_feed.append(
                {
                    "ts": e.get("ts"),
                    "user_id": uid,
                    "user_email": email_by_id.get(uid) or e.get("principal_email"),
                    "user_name": name_by_id.get(uid),
                    "client": ckey,
                    "client_label": label_of.get(ckey, ckey),
                    "intent": e.get("intent"),
                    "verdict": e.get("verdict"),
                    "reason": e.get("reason") or e.get("message"),
                }
            )

        users_no_groups = [
            u
            for u in users_out
            if not u.get("groups") and not u.get("admin_bypasses_groups") and not u.get("suspended")
        ]
        observed_active_clients = sum(1 for c in client_rows if c["status"] == "observed_active")

        return {
            "viewer_id": viewer.id,
            "activity_scope": "workspace" if is_workspace_admin else "self",
            "overview": {
                "users": len(users_out),
                "active_users": active_users,
                "groups": len(bundle.workspace.matrix.groups),
                # Precise counters - do not collapse these into one “connections” number
                "issued_tokens": len(tokens),
                "labeled_tokens": len(labeled_tokens),
                "unidentified_tokens": len(unidentified_tokens),
                "observed_active_clients": observed_active_clients,
                "queries_week": len(week_events),
                "allowed_week": allowed_week,
                "blocked_week": blocked_week,
                "unidentified_queries_week": unidentified_query_week,
            },
            "metric_definitions": {
                "issued_tokens": "Facet PATs stored for the workspace (setup credentials).",
                "labeled_tokens": "PATs minted with an AI client label (cursor, claude-code, …).",
                "unidentified_tokens": "PATs without a client label (legacy `pat` / null).",
                "observed_active_clients": "Catalog AI clients with audit activity in the last 7 days.",
                "queries_week": "Audit events attributed to AI/MCP traffic in the last 7 days.",
                "unidentified_queries_week": "AI/MCP audit events whose client label was missing or `pat`.",
            },
            "users": users_out,
            "clients": client_rows,
            "recent_activity": recent_feed[:40],
            "alerts": {
                "unidentified_tokens": len(unidentified_tokens),
                "unidentified_queries_week": unidentified_query_week,
                "users_without_groups": [
                    {"id": u["id"], "email": u["email"]} for u in users_no_groups
                ],
                "blocked_queries_week": blocked_week,
                "suspended_users": sum(1 for u in users_out if u.get("suspended")),
            },
            "capabilities": {
                "local_install_detection": False,
                "per_connection_audit": False,
                "notes": [
                    "Facet does not detect local AI client installs.",
                    "Issued token ≠ observed activity. A labeled PAT only proves setup, not that the app is installed.",
                    "Audit attributes user + client label when known; connection ids are not stored on events yet.",
                ],
            },
            "period": {"from": week_ago, "to": now, "label": "last_7_days"},
        }

    @app.delete("/governance/connections/{connection_id}")
    async def revoke_governance_connection(
        connection_id: str, authorization: str | None = Header(default=None)
    ) -> dict:
        """Revoke a PAT connection. Historical audit rows are kept."""
        await _req_principal(app, authorization, roles=["admin"])
        revoke = getattr(app.state.store, "revoke_connection", None)
        if not callable(revoke):
            raise HTTPException(status_code=501, detail="Connection revoke not supported by store")
        ok = bool(revoke(connection_id))
        if not ok:
            raise HTTPException(status_code=404, detail="Unknown connection")
        return {"ok": True, "revoked": connection_id}

    @app.get("/activity")
    async def activity(authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        mine = [e for e in app.state.store.audit_log if e.get("principal_id") == principal.id]
        return {"events": list(reversed(mine[-100:]))}

    @app.get("/bundle")
    async def get_bundle(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        return app.state.store.bundle.model_dump()

    @app.put("/bundle")
    async def put_bundle(
        body: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        app.state.store.bundle = ConfigBundle.model_validate(body)
        app.state.engine.bundle = app.state.store.bundle
        await app.state.store.put_bundle(app.state.store.bundle.workspace.workspace_id, body)
        return {"ok": True}

    @app.get("/export.yaml")
    async def export_yaml(authorization: str | None = Header(default=None)) -> dict:
        await _req_principal(app, authorization, roles=["admin"])
        import yaml

        return {"yaml": yaml.safe_dump(app.state.store.bundle.model_dump(), sort_keys=False)}

    @app.post("/playground")
    async def playground(
        body: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict:
        """Run SQL through the gateway as the caller, or impersonating one data group.

        `as_group` (admin/editor only): evaluate permissions/RLS/masks as a member of that
        group - IAM Admin bypass is stripped so the result matches what an AI client would
        see for that group.
        """
        principal = await _req_principal(app, authorization)
        sql = body.get("sql") or ""
        intent = body.get("intent") or body.get("question")
        as_group = _normalize_group_name(str(body.get("as_group") or ""))
        acting_as: str | None = None
        if as_group:
            if "admin" not in (principal.roles or []) and "editor" not in (principal.roles or []):
                raise HTTPException(
                    status_code=403,
                    detail="Only admins and editors can impersonate a data group in Playground.",
                )
            _require_group(app.state.store.bundle, as_group)
            acting_as = as_group
            principal = principal.model_copy(
                update={
                    "groups": [as_group],
                    # Drop IAM admin so table/column/aggregate rules match the group.
                    "roles": ["member"],
                    "client": "playground",
                }
            )
            if intent:
                intent = f"[as:{as_group}] {intent}"
            else:
                intent = f"[as:{as_group}] playground"
        else:
            principal = principal.model_copy(update={"client": "playground"})

        result = await app.state.engine.run_query(principal, sql, intent=intent)
        return {
            **result,
            "acting_as_group": acting_as,
            "acting_as_self": acting_as is None,
        }

    @app.get("/reveal")
    async def reveal(token: str, authorization: str | None = Header(default=None)) -> dict:
        principal = await _req_principal(app, authorization)
        stored = app.state.store.reveal_tokens.get(token)
        if not stored:
            return {
                "ok": False,
                "message": "Unknown or expired reveal token.",
                "token": token,
            }
        owner = stored.get("principal_id")
        if owner != principal.id and "admin" not in (principal.roles or []):
            raise HTTPException(status_code=403, detail="Not allowed to reveal this value")
        await app.state.store.emit(
            {
                "verdict": "reveal",
                "principal_id": principal.id,
                "principal_email": principal.email,
                "client": principal.client or "playground",
                "groups": list(principal.groups or []),
                "roles": list(principal.roles or []),
                "access_kind": "reveal",
                "operation": "reveal",
                "intent": "Reveal masked value in Facet UI",
                "reason": "Reveal outside the AI: value shown in Facet UI only.",
                "security_summary": (
                    "A masked value was revealed in the Facet UI only. "
                    "The AI client never received the cleartext."
                ),
                "column": stored.get("column"),
                "row_count": 0,
                "tables": [],
            }
        )
        return {
            "ok": True,
            "column": stored.get("column"),
            "value": stored.get("value"),
            "message": "Masked value revealed to the person in Facet; the AI tool never receives it.",
            "token": token,
        }

    return app


def create_gateway_app_proxy(parent: FastAPI, resolve_principal):

    # Bridge: create_gateway_app needs engine + resolve; we wrap with dynamic engine lookup
    async def resolve(token):
        principal = await resolve_principal(token)
        if principal:
            _mark_pat_seen(parent, token)
            principal = _bind_principal_client(parent, principal, token)
        return principal

    # Temporary engine placeholder - create_gateway_app closes over engine object;
    # we pass a proxy that forwards to parent.state.engine
    class EngineProxy:
        @property
        def bundle(self):
            return parent.state.engine.bundle

        async def list_tables(self, principal):
            return await parent.state.engine.list_tables(principal)

        async def describe_table(self, principal, table):
            return await parent.state.engine.describe_table(principal, table)

        async def run_query(self, principal, sql, intent=None):
            return await parent.state.engine.run_query(principal, sql, intent=intent)

        async def fetch_rows(self, principal, table, filters=None):
            return await parent.state.engine.fetch_rows(principal, table, filters)

    return create_gateway_app(EngineProxy(), resolve)  # type: ignore[arg-type]


async def _req_principal(app: FastAPI, authorization: str | None, roles: list[str] | None = None):
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1]
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    principal = await app.state.auth.resolve_session(token)
    if not principal:
        raise HTTPException(status_code=401, detail="Authentication required")
    if roles and not any(r in principal.roles for r in roles) and "admin" not in principal.roles:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return principal


def _user_must_change_password(store: Any, user_id: str) -> bool:
    user = (getattr(store, "users", {}) or {}).get(user_id) or {}
    attrs = user.get("attributes") or {}
    raw = attrs.get("must_change_password")
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return False
    return str(raw).strip().lower() in {"1", "true", "yes"}


# Simple in-process login rate limit (per email + client host).
_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_LOGIN_WINDOW_SEC = 60.0
_LOGIN_MAX_ATTEMPTS = 20


def _enforce_login_rate_limit(*, email: str, client_host: str | None) -> None:
    raw_max = (os.environ.get("FACET_LOGIN_MAX_ATTEMPTS") or "").strip()
    raw_window = (os.environ.get("FACET_LOGIN_WINDOW_SEC") or "").strip()
    try:
        max_attempts = int(raw_max) if raw_max else _LOGIN_MAX_ATTEMPTS
    except ValueError:
        max_attempts = _LOGIN_MAX_ATTEMPTS
    try:
        window = float(raw_window) if raw_window else _LOGIN_WINDOW_SEC
    except ValueError:
        window = _LOGIN_WINDOW_SEC
    if max_attempts <= 0:
        return
    now = time.time()
    keys = [f"email:{(email or 'unknown').lower()}"]
    if client_host:
        keys.append(f"ip:{client_host}")
    for key in keys:
        recent = [ts for ts in _LOGIN_ATTEMPTS.get(key, []) if now - ts < window]
        if len(recent) >= max_attempts:
            raise HTTPException(
                status_code=429,
                detail=(
                    "Too many login attempts. Wait a minute and try again, "
                    "or put Facet behind a reverse proxy rate limiter."
                ),
            )
        recent.append(now)
        _LOGIN_ATTEMPTS[key] = recent[-max_attempts * 2 :]


def _cors_origins() -> list[str]:
    """CORS allow-list. Default to local control-plane origins; set FACET_CORS_ORIGINS."""
    raw = (os.environ.get("FACET_CORS_ORIGINS") or "").strip()
    if raw == "*":
        return ["*"]
    if raw:
        return [part.strip() for part in raw.split(",") if part.strip()]
    return [
        "http://127.0.0.1:3000",
        "http://localhost:3000",
        "http://127.0.0.1:3001",
        "http://localhost:3001",
    ]
