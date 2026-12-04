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
        A_Star,
        Aggref,
        ColumnRef,
        CommonTableExpr,
        FuncCall,
        JoinExpr,
        RangeSubselect,
        RangeVar,
        RawStmt,
        ResTarget,
        SelectStmt,
        SubLink,
        WithClause,
    )

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore


ALLOWED_AGGS = frozenset({"count", "sum", "avg", "min", "max"})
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
    """Reject queries that could disclose individual rows from aggregate-only tables."""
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

    touched = _relations_in_stmt(stmt) & {
        t.lower() for t in aggregate_only_tables
    }
    if not touched:
        return AggregateGuardResult(ok=True)

    # Walk every select that touches an aggregate-only table (top-level, CTEs, subqueries).
    for select in _iter_selects(stmt):
        select_rels = _relations_in_stmt(select)
        if not (select_rels & {t.lower() for t in aggregate_only_tables}):
            continue
        check = _check_select_shape(select)
        if not check.ok:
            return check

    has_group = _has_group_by(stmt)
    return AggregateGuardResult(ok=True, needs_min_group_size=has_group)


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


def _has_group_by(stmt: SelectStmt) -> bool:
    for select in _iter_selects(stmt):
        if select.groupClause:
            return True
    return False


def _check_select_shape(select: SelectStmt) -> AggregateGuardResult:
    if _has_star(select.targetList):
        return _reject(
            "AGGREGATE_ONLY",
            "Aggregate-only tables reject SELECT * / row projection. Use COUNT/SUM/AVG with GROUP BY.",
        )

    aggs = _collect_agg_names(select.targetList) | _collect_agg_names(select.havingClause)
    if aggs & FORBIDDEN_AGGS:
        bad = sorted(aggs & FORBIDDEN_AGGS)[0]
        return _reject(
            "AGGREGATE_ONLY",
            f"`{bad}` can disclose individual values and is blocked on aggregate-only tables.",
        )

    if not (aggs & ALLOWED_AGGS) and not _has_aggref(select.targetList):
        # Also allow MIN/MAX etc detected as Aggref without name in some trees
        if not _tree_has_allowed_agg(select):
            return _reject(
                "AGGREGATE_ONLY",
                "Aggregate-only tables require COUNT/SUM/AVG/MIN/MAX. Individual rows are blocked.",
            )

    # Target list: each non-grouped output must be an aggregate (or constant).
    if select.targetList:
        for target in select.targetList:
            if not isinstance(target, ResTarget):
                continue
            if _is_disallowed_row_projection(target.val, grouped=bool(select.groupClause)):
                return _reject(
                    "AGGREGATE_ONLY",
                    "Aggregate-only tables cannot return individual column values "
                    "(names, emails, identifiers, etc.).",
                )

    # SubLink / FROM subquery already walked via _iter_selects; SubLink in WHERE
    # that returns rows of the table without aggregates is checked when we iterate.
    return AggregateGuardResult(ok=True)


def _has_star(target_list: object) -> bool:
    if not target_list:
        return False
    for target in target_list:
        if not isinstance(target, ResTarget):
            continue
        val = target.val
        if isinstance(val, ColumnRef) and val.fields:
            for field in val.fields:
                if isinstance(field, A_Star) or type(field).__name__ == "A_Star":
                    return True
        if isinstance(val, A_Star):
            return True
    return False


def _func_name(node: FuncCall) -> str:
    if not node.funcname:
        return ""
    parts = []
    for part in node.funcname:
        sval = getattr(part, "sval", None) or getattr(part, "val", None) or str(part)
        parts.append(str(sval).lower())
    return parts[-1] if parts else ""


def _collect_agg_names(node: object) -> set[str]:
    names: set[str] = set()

    def walk(n: object) -> None:
        if n is None or isinstance(n, (str, bytes, int, float, bool)):
            return
        if isinstance(n, (list, tuple)):
            for item in n:
                walk(item)
            return
        if isinstance(n, FuncCall):
            name = _func_name(n)
            if name:
                names.add(name)
        if isinstance(n, Aggref):
            names.add("count")
        for child in _child_attrs(n):
            walk(child)

    walk(node)
    return {n for n in names if n}


def _has_aggref(node: object) -> bool:
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return False
    if isinstance(node, Aggref):
        return True
    if isinstance(node, (list, tuple)):
        return any(_has_aggref(x) for x in node)
    if isinstance(node, FuncCall):
        name = _func_name(node)
        if name in ALLOWED_AGGS | FORBIDDEN_AGGS:
            return True
    return any(_has_aggref(child) for child in _child_attrs(node))


def _tree_has_allowed_agg(select: SelectStmt) -> bool:
    names = _collect_agg_names(select)
    if names & ALLOWED_AGGS:
        return True
    return _has_aggref(select.targetList) or _has_aggref(select.havingClause)


def _is_disallowed_row_projection(node: object, *, grouped: bool) -> bool:
    """True if this target could return a raw row value from the table."""
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return False
    if isinstance(node, Aggref):
        return False
    if isinstance(node, FuncCall):
        name = _func_name(node)
        if name in FORBIDDEN_AGGS:
            return True
        if name in ALLOWED_AGGS:
            return False
        # Non-aggregate function of columns - treat as disclosure risk
        return _contains_column_ref(node)
    if isinstance(node, ColumnRef):
        # Bare column: only allowed as GROUP BY key (we allow when grouped=True;
        # true GROUP BY membership is hard without name resolution - permit
        # columns only when GROUP BY present; HAVING/filters remain constrained).
        return not grouped
    if isinstance(node, (list, tuple)):
        return any(_is_disallowed_row_projection(x, grouped=grouped) for x in node)
    if _contains_column_ref(node) and not _has_aggref(node):
        return not grouped
    return False


def _contains_column_ref(node: object) -> bool:
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return False
    if isinstance(node, ColumnRef):
        return True
    if isinstance(node, (list, tuple)):
        return any(_contains_column_ref(x) for x in node)
    return any(_contains_column_ref(child) for child in _child_attrs(node))


def inject_min_group_size(sql: str, minimum: int) -> str:
    """Ensure GROUP BY queries expose only buckets with COUNT(*) >= minimum."""
    if minimum <= 1:
        return sql
    text = sql.strip().rstrip(";")
    low = text.lower()
    if "group by" not in low:
        return text
    clause = f"COUNT(*) >= {int(minimum)}"
    # Insert HAVING before ORDER BY / LIMIT / OFFSET / FETCH / FOR
    markers = (" order by ", " limit ", " offset ", " fetch ", " for ")
    cut = len(text)
    for marker in markers:
        idx = low.find(marker)
        if idx != -1:
            cut = min(cut, idx)
    body = text[:cut].rstrip()
    tail = text[cut:]
    low_body = f" {body.lower()} "
    if " having " in low_body:
        return f"{body} AND ({clause}){tail}"
    return f"{body} HAVING {clause}{tail}"
