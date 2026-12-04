# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from typing import Any

from facet_ext.interfaces import Principal

from facet_gateway.engine import QueryEngine

TOOLS = [
    {
        "name": "list_tables",
        "description": "List tables the current user may query, with compact descriptions.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "describe_table",
        "description": "Describe one table as the agent sees it (hidden columns omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {"table": {"type": "string"}},
            "required": ["table"],
        },
    },
    {
        "name": "run_query",
        "description": "Run a read-only SQL query. Pass intent as a plain-language sentence for audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "intent": {"type": "string"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "fetch_rows",
        "description": "Fetch rows from a table with simple equality filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {"type": "string"},
                "filters": {"type": "object"},
            },
            "required": ["table"],
        },
    },
]


class McpGateway:
    def __init__(self, engine: QueryEngine, principal: Principal) -> None:
        self.engine = engine
        self.principal = principal

    def list_tools(self) -> list[dict[str, Any]]:
        tools = list(TOOLS)
        for cq in self.engine.bundle.workspace.certified_queries:
            tools.append(
                {
                    "name": f"certified_{cq.id}",
                    "description": f"[Certified by {cq.owner}] {cq.description}",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            p["name"]: {"type": p.get("type", "string")}
                            for p in cq.parameters
                        },
                    },
                }
            )
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "list_tables":
            return {"content": await self.engine.list_tables(self.principal)}
        if name == "describe_table":
            desc = await self.engine.describe_table(self.principal, arguments["table"])
            return {"content": desc}
        if name == "run_query":
            return await self.engine.run_query(
                self.principal, arguments["sql"], intent=arguments.get("intent")
            )
        if name == "fetch_rows":
            return await self.engine.fetch_rows(
                self.principal, arguments["table"], arguments.get("filters")
            )
        if name.startswith("certified_"):
            cq_id = name.removeprefix("certified_")
            for cq in self.engine.bundle.workspace.certified_queries:
                if cq.id == cq_id:
                    sql = cq.sql
                    for k, v in arguments.items():
                        sql = sql.replace(f":{k}", f"'{v}'")
                    result = await self.engine.run_query(
                        self.principal, sql, intent=f"certified:{cq.name}"
                    )
                    result["certified"] = True
                    result["certified_by"] = cq.owner
                    return result
        return {"ok": False, "error": "UNKNOWN_TOOL", "message": f"Unknown tool {name}"}

    def stdio_handshake(self) -> str:
        return json.dumps({"jsonrpc": "2.0", "result": {"tools": self.list_tools()}})
