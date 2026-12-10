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


# Deny-by-default for FuncCall names. Operators, casts, and CASE are not FuncCall.
ALLOWED_FUNCTIONS = frozenset(
    {
        # Aggregates (aggregate-only mode further restricts min/max)
        "count",
        "sum",
        "avg",
        "min",
        "max",
        # Null / scalar
        "coalesce",
        "nullif",
        "greatest",
        "least",
        # Text
        "lower",
        "upper",
        "trim",
        "btrim",
        "ltrim",
        "rtrim",
        "length",
        "char_length",
        "character_length",
        "substr",
        "substring",
        "left",
        "right",
        "concat",
        "concat_ws",
        "replace",
        "translate",
        "split_part",
        "position",
        "strpos",
        "overlay",
        "repeat",
        "reverse",
        "initcap",
        "md5",
        "to_hex",
        "encode",
        "decode",
        # Numeric
        "abs",
        "ceil",
        "ceiling",
        "floor",
        "round",
        "trunc",
        "mod",
        "power",
        "sqrt",
        "sign",
        "width_bucket",
        # Time
        "date_trunc",
        "date_part",
        "extract",
        "age",
        "now",
        "clock_timestamp",
        "statement_timestamp",
        "transaction_timestamp",
        "current_date",
        "current_time",
        "current_timestamp",
        "localtime",
        "localtimestamp",
        "to_char",
        "to_date",
        "to_timestamp",
        "to_number",
        "make_date",
        "make_time",
        "make_timestamp",
        "make_timestamptz",
        # JSON
        "json_build_object",
        "json_build_array",
        "jsonb_build_object",
        "jsonb_build_array",
        "json_agg",
        "jsonb_agg",
        "json_object_agg",
        "jsonb_object_agg",
        "json_array_elements",
        "jsonb_array_elements",
        "json_array_elements_text",
        "jsonb_array_elements_text",
        "json_each",
        "jsonb_each",
        "json_each_text",
        "jsonb_each_text",
        "json_typeof",
        "jsonb_typeof",
        "json_array_length",
        "jsonb_array_length",
        "to_json",
        "to_jsonb",
        "row_to_json",
        # Array / set
        "unnest",
        "array_agg",
        "string_agg",
        "bool_and",
        "bool_or",
        "array_length",
        "cardinality",
        "array_upper",
        "array_lower",
        "generate_series",
        "generate_subscripts",
        # Misc safe
        "cast",
        "pg_typeof",
        "format",
        "quote_ident",
        "quote_literal",
        "quote_nullable",
        "exists",
    }
)

# Functions Facet itself inserts while rewriting a query. Never callable from AI SQL:
# computing the pseudonym of a guessed value would turn masking into a lookup table.
INTERNAL_FUNCTIONS = frozenset({"facet_secure.mask_text"})

# Parse-tree node types outside the read-only model (XML parsing and serialization).
FORBIDDEN_NODE_TYPES = frozenset({"XmlExpr", "XmlSerialize"})

# Kept for corpus / docs: sinks that must stay out of ALLOWED_FUNCTIONS forever.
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
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "table_to_xmlschema",
        "table_to_xml_and_xmlschema",
        "cursor_to_xml",
        "cursor_to_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "pg_advisory_lock",
        "pg_advisory_lock_shared",
        "pg_try_advisory_lock",
        "pg_advisory_unlock",
        "pg_advisory_unlock_all",
        "ts_stat",
        "ts_rewrite",
        "ts_debug",
        "ts_lexize",
        "ts_parse",
        "websearch_to_tsquery",
        "plainto_tsquery",
        "phraseto_tsquery",
        "to_tsquery",
        "to_tsvector",
        "setweight",
        "ts_rank",
        "ts_rank_cd",
        "ts_headline",
        "get_current_ts_config",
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


def validate_sql(
    sql: str, *, allow_multi: bool = False, internal: bool = False
) -> ValidationResult:
    """Layer 2: parse with libpg_query (pglast) and allowlist reads only.

    ``internal`` is for SQL Facet produced itself (after rewriting), never for user SQL.
    """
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
    node_types: set[str] = set()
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
        join_count += _collect(stmt, relations, functions, seen=set(), node_types=node_types)

    blocked_nodes = node_types & FORBIDDEN_NODE_TYPES
    if blocked_nodes:
        return _reject(
            "FORBIDDEN_EXPRESSION",
            "XML expressions are not allowed in AI queries.",
        )

    for fn in functions:
        if internal and fn.lower() in INTERNAL_FUNCTIONS:
            continue
        bare = fn.lower().rsplit(".", 1)[-1].strip('"')
        schema = fn.lower().rsplit(".", 1)[0] if "." in fn else ""
        if schema and schema != "pg_catalog":
            return _reject(
                "FORBIDDEN_FUNCTION",
                f"Function `{fn}` is not on the Facet allowlist for AI queries. "
                "Only built-in functions can be called.",
            )
        if bare in FORBIDDEN_FUNCTIONS or fn.lower() in FORBIDDEN_FUNCTIONS:
            return _reject(
                "FORBIDDEN_FUNCTION",
                f"Function `{fn}` is blocked because it can read files, run SQL text, "
                "or change session state.",
            )
        if bare not in ALLOWED_FUNCTIONS:
            return _reject(
                "FORBIDDEN_FUNCTION",
                f"Function `{fn}` is not on the Facet allowlist for AI queries.",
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
    node_types: set[str] | None = None,
) -> int:
    """Walk AST; append relations/functions; return number of JoinExpr nodes."""
    joins = 0
    if node is None:
        return 0
    if isinstance(node, (list, tuple)):
        for item in node:
            joins += _collect(item, relations, functions, seen=seen, node_types=node_types)
        return joins
    node_id = id(node)
    if node_id in seen:
        return 0
    seen.add(node_id)
    cls = type(node).__name__
    if node_types is not None:
        node_types.add(cls)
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
        joins += _collect(child, relations, functions, seen=seen, node_types=node_types)
    # pglast nodes also expose __dict__ in some versions
    for key, child in getattr(node, "__dict__", {}).items():
        if key.startswith("_") or isinstance(child, (str, bytes, int, float, bool)):
            continue
        joins += _collect(child, relations, functions, seen=seen, node_types=node_types)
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
