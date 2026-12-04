# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
from dataclasses import dataclass, field

try:
    from pglast import parse_sql
    from pglast.ast import (
        CommonTableExpr,
        CopyStmt,
        CreateStmt,
        DeleteStmt,
        InsertStmt,
        RawStmt,
        SelectStmt,
        TransactionStmt,
        TruncateStmt,
        UpdateStmt,
        VariableSetStmt,
    )

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore


FORBIDDEN_FUNCTIONS = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "lo_import",
        "lo_export",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "set_config",
        "pg_sleep",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "current_setting",
    }
)

SYSTEM_SCHEMA_PREFIXES = ("pg_catalog", "information_schema", "pg_toast")


@dataclass
class ValidationResult:
    ok: bool
    reason: str | None = None
    plain_reason: str | None = None
    statements: int = 0
    is_select: bool = False
    referenced_relations: list[str] = field(default_factory=list)
    referenced_functions: list[str] = field(default_factory=list)
    join_count: int = 0


def _reject(reason: str, plain: str) -> ValidationResult:
    return ValidationResult(ok=False, reason=reason, plain_reason=plain)


def validate_sql(sql: str, *, allow_multi: bool = False) -> ValidationResult:
    """Layer 2: parse with libpg_query (pglast) and allowlist reads only."""
    text = sql.strip().rstrip(";")
    if not text:
        return _reject("EMPTY", "Empty query.")

    # Fast multi-statement guard before parser (also catches injection separators)
    if not allow_multi and _looks_multi_statement(text):
        return _reject(
            "MULTI_STATEMENT",
            "Only a single read query is allowed; multiple statements were rejected.",
        )

    if not HAS_PGLAST:
        return _fallback_validate(text)

    try:
        tree = parse_sql(text)
    except Exception as exc:  # noqa: BLE001
        return _reject("PARSE_ERROR", f"Could not parse SQL: {exc}")

    if len(tree) != 1 and not allow_multi:
        return _reject(
            "MULTI_STATEMENT",
            "Only a single read query is allowed; multiple statements were rejected.",
        )

    relations: list[str] = []
    functions: list[str] = []
    cte_names: set[str] = set()
    join_count = 0

    for raw in tree:
        stmt = raw.stmt if isinstance(raw, RawStmt) else raw
        if isinstance(stmt, (InsertStmt, UpdateStmt, DeleteStmt, TruncateStmt, CopyStmt, CreateStmt)):
            return _reject(
                "WRITE",
                "Writes are not allowed. Facet only runs read queries.",
            )
        if isinstance(stmt, VariableSetStmt):
            return _reject("SET", "Session SET commands are not allowed.")
        if isinstance(stmt, TransactionStmt):
            return _reject("TXN", "Transaction control statements are not allowed.")
        if not isinstance(stmt, SelectStmt):
            # WITH … SELECT is still SelectStmt; anything else → reject
            kind = type(stmt).__name__
            return _reject("NOT_SELECT", f"Only SELECT queries are allowed (got {kind}).")

        cte_names |= _cte_names(stmt)
        join_count += _collect(stmt, relations, functions, seen=set())

    for fn in functions:
        if fn.lower() in FORBIDDEN_FUNCTIONS:
            return _reject(
                "FORBIDDEN_FUNCTION",
                f"Function `{fn}` is blocked because it can read files or change session state.",
            )

    # CTE aliases are not physical tables - strip them from exposure checks.
    base_relations = [
        rel
        for rel in relations
        if rel.split(".", 1)[-1].lower() not in cte_names
        and rel.lower() not in {f"public.{c}" for c in cte_names}
    ]

    for rel in base_relations:
        low = rel.lower()
        if low.startswith(SYSTEM_SCHEMA_PREFIXES) or low in {
            "pg_catalog",
            "information_schema",
        }:
            return _reject(
                "SYSTEM_CATALOG",
                "Queries against system catalogs are not allowed.",
            )

    return ValidationResult(
        ok=True,
        statements=len(tree),
        is_select=True,
        referenced_relations=sorted(set(base_relations)),
        referenced_functions=sorted(set(functions)),
        join_count=join_count,
    )


def _cte_names(stmt: SelectStmt) -> set[str]:
    names: set[str] = set()
    if not HAS_PGLAST:
        return names
    wc = getattr(stmt, "withClause", None)
    if not wc:
        return names
    for cte in getattr(wc, "ctes", None) or []:
        if isinstance(cte, CommonTableExpr) and cte.ctename:
            names.add(str(cte.ctename).lower())
        elif type(cte).__name__ == "CommonTableExpr":
            ctename = getattr(cte, "ctename", None)
            if ctename:
                names.add(str(ctename).lower())
    return names


def _looks_multi_statement(sql: str) -> bool:
    # Rough: semicolon not inside quotes
    in_single = in_double = False
    for i, ch in enumerate(sql):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ";" and not in_single and not in_double and i < len(sql) - 1:
            rest = sql[i + 1 :].strip()
            if rest:
                return True
    return False


def _collect(
    node: object,
    relations: list[str],
    functions: list[str],
    *,
    seen: set[int],
) -> int:
    """Walk AST; append relations/functions; return number of JoinExpr nodes."""
    joins = 0
    if node is None:
        return 0
    if isinstance(node, (list, tuple)):
        for item in node:
            joins += _collect(item, relations, functions, seen=seen)
        return joins
    node_id = id(node)
    if node_id in seen:
        return 0
    seen.add(node_id)
    cls = type(node).__name__
    if cls == "RangeVar":
        schema = getattr(node, "schemaname", None) or "public"
        rel = getattr(node, "relname", None)
        if rel:
            relations.append(f"{schema}.{rel}")
    if cls == "JoinExpr":
        joins += 1
    if cls == "FuncCall":
        name = _func_name(node)
        if name:
            functions.append(name)
    for attr in getattr(node, "__slots__", ()) or ():
        try:
            child = getattr(node, attr, None)
        except Exception:  # noqa: BLE001
            continue
        if attr.startswith("_"):
            continue
        if isinstance(child, (str, bytes, int, float, bool)):
            continue
        joins += _collect(child, relations, functions, seen=seen)
    # pglast nodes also expose __dict__ in some versions
    for key, child in getattr(node, "__dict__", {}).items():
        if key.startswith("_") or isinstance(child, (str, bytes, int, float, bool)):
            continue
        joins += _collect(child, relations, functions, seen=seen)
    return joins


def _func_name(node: object) -> str | None:
    names = getattr(node, "funcname", None)
    if not names:
        return None
    parts = []
    for n in names:
        val = getattr(n, "sval", None) or getattr(n, "str", None) or str(n)
        parts.append(val)
    return ".".join(parts)


def _fallback_validate(sql: str) -> ValidationResult:
    """Used only if pglast missing - still fail closed on obvious writes."""
    low = sql.lower().lstrip()
    if re.match(r"^(insert|update|delete|drop|alter|truncate|copy|create|grant|revoke)\b", low):
        return _reject("WRITE", "Writes are not allowed.")
    if ";" in sql.rstrip(";"):
        return _reject("MULTI_STATEMENT", "Only a single read query is allowed.")
    return ValidationResult(ok=True, is_select=True, statements=1)
