# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""AST enforcement for aggregate-only table access.

PostgreSQL RLS cannot express “aggregates yes, rows no”. Facet therefore enforces
aggregate-only at the gateway security boundary with a pglast walk before execution.
"""

from __future__ import annotations

from dataclasses import dataclass

try:
    from pglast import parse_sql
    from pglast.ast import (
        A_Const,
        A_Expr,
        BoolExpr,
        CoalesceExpr,
        ColumnRef,
        CommonTableExpr,
        FuncCall,
        JoinExpr,
        NullTest,
        RangeSubselect,
        RangeVar,
        RawStmt,
        ResTarget,
        SelectStmt,
        SubLink,
        TypeCast,
        WithClause,
    )
    from pglast.enums import A_Expr_Kind, BoolExprType, SetOperation
    from pglast.stream import RawStream

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore
    A_Const = None  # type: ignore
    A_Expr = None  # type: ignore
    BoolExpr = None  # type: ignore
    CoalesceExpr = None  # type: ignore
    BoolExprType = None  # type: ignore
    SetOperation = None  # type: ignore
    RawStream = None  # type: ignore
    A_Expr_Kind = None  # type: ignore
    NullTest = None  # type: ignore
    TypeCast = None  # type: ignore

_PREDICATE_KINDS = (
    frozenset(
        {
            A_Expr_Kind.AEXPR_OP,
            A_Expr_Kind.AEXPR_IN,
            A_Expr_Kind.AEXPR_BETWEEN,
            A_Expr_Kind.AEXPR_NOT_BETWEEN,
            A_Expr_Kind.AEXPR_LIKE,
            A_Expr_Kind.AEXPR_ILIKE,
        }
    )
    if A_Expr_Kind is not None
    else frozenset()
)


ALLOWED_AGGS = frozenset({"count", "sum", "avg"})
# MIN/MAX return one real cell, so they disclose an individual value.
DISCLOSING_AGGS = frozenset({"min", "max"})
FORBIDDEN_AGGS = frozenset(
    {
        "array_agg",
        "string_agg",
        "json_agg",
        "jsonb_agg",
        "xmlagg",
        "json_object_agg",
        "jsonb_object_agg",
        "percentile_cont",
        "percentile_disc",
        "mode",
        "listagg",
    }
)


def _child_attrs(node: object) -> list[object]:
    """pglast nodes use slots (no __dict__); iterating a Node yields attribute names."""
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return []
    if isinstance(node, (list, tuple)):
        return list(node)
    out: list[object] = []
    try:
        for attr in node:  # type: ignore[attr-defined]
            if not isinstance(attr, str) or attr.startswith("_"):
                continue
            try:
                out.append(getattr(node, attr))
            except Exception:  # noqa: BLE001
                continue
    except TypeError:
        if hasattr(node, "__dict__"):
            out.extend(v for k, v in node.__dict__.items() if not k.startswith("_"))
    return out


@dataclass
class AggregateGuardResult:
    ok: bool
    reason: str | None = None
    plain_reason: str | None = None
    needs_min_group_size: bool = False


def _reject(code: str, plain: str) -> AggregateGuardResult:
    return AggregateGuardResult(ok=False, reason=code, plain_reason=plain)


def check_aggregate_only_sql(
    sql: str,
    *,
    aggregate_only_tables: set[str],
) -> AggregateGuardResult:
    """Accept only the canonical aggregate shape on aggregate-only tables.

    A query that reads an aggregate-only table must be exactly::

        SELECT <grouped column | aggregate expression>, ...
        FROM <aggregate-only table> [alias]
        [WHERE <predicate on grouped columns and constants>]
        [GROUP BY <bare columns>]
        [HAVING <predicate on aggregate expressions and constants>]
        [ORDER BY <grouped column | aggregate expression | ordinal>]
        [LIMIT n] [OFFSET n]

    Aggregates are COUNT(*), COUNT(col), COUNT(DISTINCT col), SUM(col), AVG(col) on bare
    columns. Everything else (JOIN, LATERAL, subquery, CTE, set operation, window,
    FILTER, CASE, functions over row values) is refused. This is an allowlist: shapes
    that are not listed are rejected, so new SQL spellings cannot open a bypass.
    """
    if not aggregate_only_tables:
        return AggregateGuardResult(ok=True)

    text = sql.strip().rstrip(";")
    if not text:
        return _reject("EMPTY", "Empty query.")

    if not HAS_PGLAST:
        return _fallback(text, aggregate_only_tables)

    try:
        tree = parse_sql(text)
    except Exception as exc:  # noqa: BLE001
        return _reject("PARSE_ERROR", f"Could not parse SQL: {exc}")

    if len(tree) != 1:
        return _reject("MULTI_STATEMENT", "Only a single read query is allowed.")

    raw = tree[0]
    stmt = raw.stmt if isinstance(raw, RawStmt) else raw
    if not isinstance(stmt, SelectStmt):
        return _reject("NOT_SELECT", "Only SELECT queries are allowed.")

    agg_lower = {t.lower() for t in aggregate_only_tables}
    if not (_relations_in_stmt(stmt) & agg_lower):
        return AggregateGuardResult(ok=True)

    problem = _canonical_problem(stmt, agg_lower)
    if problem:
        return _reject("AGGREGATE_ONLY", problem + " " + _SHAPE_HINT)
    return AggregateGuardResult(ok=True, needs_min_group_size=True)


_SHAPE_HINT = (
    "Aggregate-only tables accept: SELECT <grouped columns>, COUNT/SUM/AVG(<column>) "
    "FROM <table> [WHERE <grouped column> = <value>] GROUP BY <columns>."
)

# Scalar functions allowed around aggregate results (never on row values).
_RESULT_FUNCS = frozenset({"round", "coalesce", "nullif", "abs", "ceil", "ceiling", "floor"})
_ARITH_OPS = frozenset({"+", "-", "*", "/"})
_COMPARE_OPS = frozenset({"=", "<>", "!=", "<", "<=", ">", ">="})


def _canonical_problem(stmt: SelectStmt, agg_lower: set[str]) -> str | None:
    """Return why ``stmt`` is not the canonical aggregate shape, or None when it is."""
    if (
        SetOperation is not None
        and getattr(stmt, "op", None) is not None
        and stmt.op != SetOperation.SETOP_NONE
    ):
        return "Set operations (UNION / INTERSECT / EXCEPT) are blocked."
    if stmt.withClause is not None:
        return "WITH (CTE) is blocked."
    for slot in ("distinctClause", "windowClause", "lockingClause", "intoClause", "valuesLists"):
        if getattr(stmt, slot, None):
            return f"{slot} is blocked."

    from_clause = list(stmt.fromClause or ())
    if len(from_clause) != 1 or not isinstance(from_clause[0], RangeVar):
        return "The aggregate-only table must be queried alone (no JOIN, LATERAL or subquery)."
    rel = from_clause[0]
    schema = (rel.schemaname or "public").lower()
    table = (rel.relname or "").lower()
    if f"{schema}.{table}" not in agg_lower:
        return "The aggregate-only table must be the only table in FROM."
    if getattr(rel, "inh", True) is False:
        return "ONLY is blocked."
    if rel.alias is not None and getattr(rel.alias, "colnames", None):
        return "Column aliases in FROM are blocked."
    qualifiers = {table, (rel.relname or "")}
    if rel.alias is not None and getattr(rel.alias, "aliasname", None):
        qualifiers = {rel.alias.aliasname}
    if rel.schemaname and not (rel.alias is not None and getattr(rel.alias, "aliasname", None)):
        qualifiers.add(f"{rel.schemaname}.{rel.relname}")

    targets = list(stmt.targetList or ())
    if not targets:
        return "Select at least one aggregate."
    grouped: set[str] = set()
    for key in stmt.groupClause or ():
        if isinstance(key, A_Const):
            pos = _const_value(key)
            ref = targets[pos - 1] if isinstance(pos, int) and 0 < pos <= len(targets) else None
            name = _bare_column(getattr(ref, "val", None), qualifiers)
            if name is None:
                return "GROUP BY ordinals must point to a bare column."
        else:
            name = _bare_column(key, qualifiers)
        if name is None:
            return "GROUP BY accepts bare column names only."
        grouped.add(name)
    has_agg = False
    target_names: set[str] = set()
    for target in targets:
        if not isinstance(target, ResTarget):
            return "Unsupported select item."
        val = target.val
        column = _bare_column(val, qualifiers)
        if column is not None:
            if column not in grouped:
                return f"Column {column} must appear in GROUP BY."
        else:
            problem = _aggregate_expr_problem(val, qualifiers)
            if problem:
                return problem
            has_agg = has_agg or _contains_func(val)
        if target.name:
            target_names.add(target.name)

    if not has_agg and not grouped:
        return "Select at least one aggregate."

    if stmt.whereClause is not None:
        problem = _predicate_problem(stmt.whereClause, qualifiers, grouped)
        if problem:
            return problem
    if stmt.havingClause is not None:
        problem = _having_problem(stmt.havingClause, qualifiers)
        if problem:
            return problem
    for sort in stmt.sortClause or ():
        node = getattr(sort, "node", None)
        if isinstance(node, A_Const):
            continue
        name = _bare_column(node, qualifiers)
        if name is not None:
            if name in grouped or name in target_names:
                continue
            return f"ORDER BY {name} must be a grouped column or a selected alias."
        if _aggregate_expr_problem(node, qualifiers):
            return "ORDER BY accepts grouped columns, selected aliases or aggregates."
    for slot in ("limitCount", "limitOffset"):
        node = getattr(stmt, slot, None)
        if node is not None and not isinstance(node, A_Const):
            return "LIMIT / OFFSET must be constants."
    return None


def _contains_func(node: object) -> bool:
    if isinstance(node, FuncCall):
        return True
    return any(_contains_func(child) for child in _child_attrs(node))


def _const_value(node: object) -> object:
    val = getattr(node, "val", None)
    return getattr(val, "ival", getattr(val, "sval", getattr(val, "fval", val)))


def _bare_column(node: object, qualifiers: set[str]) -> str | None:
    """Return the column name when ``node`` is ``col`` or ``<alias>.col``."""
    if not isinstance(node, ColumnRef):
        return None
    parts: list[str] = []
    for field in node.fields or ():
        sval = getattr(field, "sval", None)
        if not isinstance(sval, str):
            return None  # A_Star or anything else
        parts.append(sval)
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2 and parts[0] in qualifiers:
        return parts[1]
    if len(parts) == 3 and f"{parts[0]}.{parts[1]}" in qualifiers:
        return parts[2]
    return None


def _func_basename(node: FuncCall) -> str:
    names = [getattr(n, "sval", "") for n in (node.funcname or ())]
    if len(names) == 2 and names[0].lower() == "pg_catalog":
        return names[1].lower()
    if len(names) != 1:
        return ""
    return names[0].lower()


def _is_allowed_aggregate(node: object, qualifiers: set[str]) -> str | None:
    """None if ``node`` is COUNT(*) / COUNT(col) / SUM(col) / AVG(col); else a reason."""
    if not isinstance(node, FuncCall):
        return "not an aggregate"
    name = _func_basename(node)
    if name not in ALLOWED_AGGS:
        if name in DISCLOSING_AGGS or name in FORBIDDEN_AGGS:
            return f"{name.upper()} discloses individual values and is blocked."
        return f"{name or 'This function'} is not allowed here."
    if node.over is not None:
        return "Window functions are blocked."
    if node.agg_filter is not None:
        return "FILTER is blocked."
    if node.agg_order:
        return "ORDER BY inside an aggregate is blocked."
    if getattr(node, "agg_within_group", False) or getattr(node, "func_variadic", False):
        return "This aggregate form is blocked."
    if node.agg_star:
        return None if name == "count" and not node.args else "Only COUNT(*) may use *."
    args = list(node.args or ())
    if name == "count" and len(args) == 1 and isinstance(args[0], A_Const) and not node.agg_distinct:
        return None  # COUNT(1)
    if len(args) != 1 or _bare_column(args[0], qualifiers) is None:
        return f"{name.upper()} accepts one bare column (no expressions)."
    if node.agg_distinct and name != "count":
        return "DISTINCT is only allowed in COUNT."
    return None


def _aggregate_expr_problem(node: object, qualifiers: set[str]) -> str | None:
    """Allow aggregates, constants and arithmetic / rounding over aggregate results only."""
    if isinstance(node, A_Const):
        return None
    if isinstance(node, FuncCall):
        name = _func_basename(node)
        if name in ALLOWED_AGGS or name in DISCLOSING_AGGS or name in FORBIDDEN_AGGS:
            return _is_allowed_aggregate(node, qualifiers)
        if name in _RESULT_FUNCS and node.over is None and not node.agg_star:
            for arg in node.args or ():
                problem = _aggregate_expr_problem(arg, qualifiers)
                if problem:
                    return problem
            return None
        return f"Function {name or '?'} is not allowed on aggregate-only tables."
    if TypeCast is not None and isinstance(node, TypeCast):
        return _aggregate_expr_problem(node.arg, qualifiers)
    if CoalesceExpr is not None and isinstance(node, CoalesceExpr):
        for arg in node.args or ():
            problem = _aggregate_expr_problem(arg, qualifiers)
            if problem:
                return problem
        return None
    if isinstance(node, A_Expr) and A_Expr_Kind is not None and node.kind in (
        A_Expr_Kind.AEXPR_OP,
        A_Expr_Kind.AEXPR_NULLIF,
    ):
        op = "".join(getattr(n, "sval", "") for n in (node.name or ()))
        if node.kind == A_Expr_Kind.AEXPR_OP and op not in _ARITH_OPS:
            return f"Operator {op} is not allowed in select items."
        for side in (node.lexpr, node.rexpr):
            if side is not None:
                problem = _aggregate_expr_problem(side, qualifiers)
                if problem:
                    return problem
        return None
    if isinstance(node, ColumnRef):
        return "Row values must be inside COUNT/SUM/AVG or listed in GROUP BY."
    return "Expressions over row values are blocked on aggregate-only tables."


def _having_problem(node: object, qualifiers: set[str]) -> str | None:
    if isinstance(node, BoolExpr):
        for arg in node.args or ():
            problem = _having_problem(arg, qualifiers)
            if problem:
                return problem
        return None
    if isinstance(node, A_Expr) and A_Expr_Kind is not None and node.kind == A_Expr_Kind.AEXPR_OP:
        op = "".join(getattr(n, "sval", "") for n in (node.name or ()))
        if op in _COMPARE_OPS:
            for side in (node.lexpr, node.rexpr):
                problem = _aggregate_expr_problem(side, qualifiers)
                if problem:
                    return "HAVING accepts comparisons of aggregates with constants."
            return None
    return "HAVING accepts comparisons of aggregates with constants."


def _is_constant(node: object) -> bool:
    if isinstance(node, A_Const):
        return True
    if TypeCast is not None and isinstance(node, TypeCast):
        return isinstance(node.arg, A_Const)
    if isinstance(node, (list, tuple)):
        return all(_is_constant(x) for x in node)
    return False


def _predicate_problem(node: object, qualifiers: set[str], grouped: set[str]) -> str | None:
    """WHERE: comparisons between grouped columns and constants, combined with AND/OR/NOT."""
    msg = "WHERE accepts comparisons of grouped columns with constant values."
    if isinstance(node, BoolExpr):
        for arg in node.args or ():
            problem = _predicate_problem(arg, qualifiers, grouped)
            if problem:
                return problem
        return None
    if NullTest is not None and isinstance(node, NullTest):
        name = _bare_column(node.arg, qualifiers)
        return None if name is not None and name in grouped else msg
    if isinstance(node, A_Expr) and A_Expr_Kind is not None:
        if node.kind not in _PREDICATE_KINDS:
            return msg
        if node.kind == A_Expr_Kind.AEXPR_OP:
            op = "".join(getattr(n, "sval", "") for n in (node.name or ()))
            if op not in _COMPARE_OPS:
                return msg
        left = _bare_column(node.lexpr, qualifiers)
        if left is None or left not in grouped or not _is_constant(node.rexpr):
            return msg
        return None
    return msg


def _fallback(sql: str, aggregate_only_tables: set[str]) -> AggregateGuardResult:
    low = sql.lower()
    if "*" in sql and "count(*)" not in low:
        return _reject(
            "AGGREGATE_ONLY",
            "Aggregate-only tables reject row-level SELECT *. Use COUNT/SUM/AVG with GROUP BY.",
        )
    for bad in FORBIDDEN_AGGS:
        if f"{bad}(" in low:
            return _reject(
                "AGGREGATE_ONLY",
                f"`{bad}` can disclose individual values and is blocked on aggregate-only tables.",
            )
    if not any(f"{a}(" in low for a in ALLOWED_AGGS):
        return _reject(
            "AGGREGATE_ONLY",
            "Aggregate-only tables require COUNT/SUM/AVG/MIN/MAX. Individual rows are blocked.",
        )
    return AggregateGuardResult(ok=True, needs_min_group_size="group by" in low)


def _iter_selects(node: object):
    """Yield every SelectStmt in the tree (top-level, CTEs, subqueries)."""
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _iter_selects(item)
        return
    if isinstance(node, SelectStmt):
        yield node
        if node.withClause and isinstance(node.withClause, WithClause):
            yield from _iter_selects(node.withClause.ctes)
        yield from _iter_selects(node.fromClause)
        yield from _iter_selects(node.larg)
        yield from _iter_selects(node.rarg)
        yield from _iter_selects(node.whereClause)
        yield from _iter_selects(node.targetList)
        yield from _iter_selects(node.havingClause)
        return
    if isinstance(node, CommonTableExpr):
        yield from _iter_selects(node.ctequery)
        return
    if isinstance(node, RangeSubselect):
        yield from _iter_selects(node.subquery)
        return
    if isinstance(node, SubLink):
        yield from _iter_selects(node.subselect)
        return
    if isinstance(node, JoinExpr):
        yield from _iter_selects(node.larg)
        yield from _iter_selects(node.rarg)
        return
    for child in _child_attrs(node):
        yield from _iter_selects(child)


def _relations_in_stmt(stmt: SelectStmt) -> set[str]:
    found: set[str] = set()

    def walk(node: object) -> None:
        if node is None or isinstance(node, (str, bytes, int, float, bool)):
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                walk(item)
            return
        if isinstance(node, RangeVar):
            schema = (node.schemaname or "public").lower()
            table = (node.relname or "").lower()
            if table:
                found.add(f"{schema}.{table}")
            return
        if isinstance(node, JoinExpr):
            walk(node.larg)
            walk(node.rarg)
            return
        if isinstance(node, RangeSubselect):
            walk(node.subquery)
            return
        if isinstance(node, SelectStmt):
            walk(node.fromClause)
            walk(node.larg)
            walk(node.rarg)
            walk(node.whereClause)
            walk(node.targetList)
            walk(node.havingClause)
            if node.withClause:
                walk(node.withClause.ctes)
            return
        if isinstance(node, CommonTableExpr):
            walk(node.ctequery)
            return
        for child in _child_attrs(node):
            walk(child)

    walk(stmt)
    return found


def _direct_agg_aliases(from_clause: object, agg_lower: set[str]) -> list[str]:
    """Return effective SQL aliases for aggregate-only RangeVars directly in from_clause."""
    aliases: list[str] = []

    def walk(node: object) -> None:
        if node is None or isinstance(node, (str, bytes, int, float, bool)):
            return
        if isinstance(node, RangeVar):
            schema = (node.schemaname or "public").lower()
            table = (node.relname or "").lower()
            if f"{schema}.{table}" in agg_lower:
                alias = (
                    node.alias.aliasname
                    if node.alias is not None and getattr(node.alias, "aliasname", None)
                    else node.relname
                )
                if alias and alias not in aliases:
                    aliases.append(str(alias))
            return
        if isinstance(node, JoinExpr):
            walk(node.larg)
            walk(node.rarg)
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(from_clause)
    return aliases


def _quote_ident(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def _attach_having(select: SelectStmt, extra: object) -> None:
    if select.havingClause is None:
        select.havingClause = extra
    elif BoolExpr is not None and BoolExprType is not None:
        select.havingClause = BoolExpr(
            boolop=BoolExprType.AND_EXPR,
            args=(select.havingClause, extra),
        )


def inject_min_group_size(
    sql: str,
    minimum: int,
    *,
    aggregate_only_tables: set[str] | None = None,
) -> str:
    """Ensure aggregate queries only return buckets with >= minimum distinct rows (AST).

    When ``aggregate_only_tables`` is provided, injects
    ``HAVING COUNT(DISTINCT "<alias>"::pg_catalog.text) >= minimum`` on every
    SelectStmt that directly reads an aggregate-only table (top-level, CTEs,
    subqueries), so row multiplication via JOINs cannot inflate the group count.
    """
    if minimum <= 1 or not HAS_PGLAST or RawStream is None:
        return sql
    text = sql.strip().rstrip(";")
    try:
        tree = parse_sql(text)
    except Exception:  # noqa: BLE001
        return sql
    if len(tree) != 1:
        return sql
    raw = tree[0]
    stmt = raw.stmt if isinstance(raw, RawStmt) else raw
    if not isinstance(stmt, SelectStmt):
        return sql

    if aggregate_only_tables:
        agg_lower = {t.lower() for t in aggregate_only_tables}
        injected = False
        for select in _iter_selects(stmt):
            aliases = _direct_agg_aliases(select.fromClause, agg_lower)
            if not aliases:
                continue
            preds = " AND ".join(
                f"COUNT(DISTINCT {_quote_ident(a)}::pg_catalog.text) >= {int(minimum)}"
                for a in aliases
            )
            try:
                frag = parse_sql(f"SELECT 1 HAVING {preds}")[0].stmt
                extra = frag.havingClause
            except Exception:  # noqa: BLE001
                continue
            if extra is not None:
                _attach_having(select, extra)
                injected = True
        if not injected:
            return sql
    else:
        try:
            frag = parse_sql(f"SELECT 1 HAVING COUNT(*) >= {int(minimum)}")[0].stmt
            extra = frag.havingClause
        except Exception:  # noqa: BLE001
            return sql
        if extra is None:
            return sql
        _attach_having(stmt, extra)

    out = RawStream()(raw if isinstance(raw, RawStmt) else stmt)
    return str(out).strip()
