# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from typing import Any

from facet_ext.interfaces import Principal
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from facet_gateway.engine import QueryEngine
from facet_gateway.mcp.server import McpGateway

PROTOCOL_VERSION = "2024-11-05"


class RunQueryBody(BaseModel):
    sql: str
    intent: str | None = None


class ToolCallBody(BaseModel):
    name: str
    arguments: dict = Field(default_factory=dict)


def create_gateway_app(engine: QueryEngine, resolve_principal) -> FastAPI:
    app = FastAPI(title="Facet Gateway", version="0.1.0")

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "workspace": engine.bundle.workspace.workspace_id}

    @app.get("/mcp")
    async def mcp_get() -> Response:
        # Streamable HTTP allows GET for optional SSE; we don't offer it yet.
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/mcp")
    async def mcp_post(
        request: Request, authorization: str | None = Header(default=None)
    ) -> Response:
        principal = await _principal(resolve_principal, authorization)
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="JSON-RPC body must be an object")

        method = body.get("method")
        req_id = body.get("id", None)
        params = body.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        # Notifications have no id - accept and return 202.
        if req_id is None and method in {
            "notifications/initialized",
            "notifications/cancelled",
        }:
            return Response(status_code=202)

        gateway = McpGateway(engine, principal)
        try:
            result = await _dispatch_mcp(gateway, method, params)
        except HttpJsonRpcError as err:
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": err.code, "message": err.message},
                },
            )

        if req_id is None:
            return Response(status_code=202)
        return JSONResponse(
            status_code=200,
            content={"jsonrpc": "2.0", "id": req_id, "result": result},
        )

    @app.get("/mcp/tools")
    async def tools(authorization: str | None = Header(default=None)) -> dict:
        principal = await _principal(resolve_principal, authorization)
        return {"tools": McpGateway(engine, principal).list_tools()}

    @app.post("/mcp/tools/call")
    async def call_tool(
        body: ToolCallBody, authorization: str | None = Header(default=None)
    ) -> dict:
        principal = await _principal(resolve_principal, authorization)
        return await McpGateway(engine, principal).call_tool(body.name, body.arguments)

    @app.post("/v1/query")
    async def query(
        body: RunQueryBody, authorization: str | None = Header(default=None)
    ) -> dict:
        principal = await _principal(resolve_principal, authorization)
        return await engine.run_query(principal, body.sql, intent=body.intent)

    return app


class HttpJsonRpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


async def _dispatch_mcp(gateway: McpGateway, method: str | None, params: dict) -> Any:
    if method == "initialize":
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "facet", "version": "0.1.0"},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": gateway.list_tools()}
    if method == "tools/call":
        name = params.get("name")
        if not name or not isinstance(name, str):
            raise HttpJsonRpcError(-32602, "tools/call requires params.name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise HttpJsonRpcError(-32602, "tools/call arguments must be an object")
        raw = await gateway.call_tool(name, arguments)
        return _tool_result_as_mcp(raw)
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return {}
    raise HttpJsonRpcError(-32601, f"Method not found: {method}")


def _tool_result_as_mcp(raw: Any) -> dict[str, Any]:
    """Wrap gateway tool payloads in MCP CallToolResult shape."""
    is_error = isinstance(raw, dict) and raw.get("ok") is False
    text = raw if isinstance(raw, str) else json.dumps(raw, default=str, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error),
    }


async def _principal(resolve_principal, authorization: str | None) -> Principal:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1]
    principal = await resolve_principal(token)
    if not principal:
        raise HTTPException(status_code=401, detail="Authentication required")
    return principal
