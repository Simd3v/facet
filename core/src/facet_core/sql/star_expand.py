# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Rewrite SELECT * so Postgres column grants can hide excluded fields.

Native enforcement grants only allowed columns. A bare star still asks Postgres
for every column on the table, which fails with permission denied. Expand stars
to the columns this principal may read (visible or masked). Hidden columns stay
out of the executed SQL.
"""

from __future__ import annotations

from facet_ext.interfaces import Principal

from facet_core.policy.model import ColumnAccess, ConfigBundle

try:
    from pglast import parse_sql
    from pglast.ast import (
        A_Star,
        ColumnRef,
        CommonTableExpr,
        JoinExpr,
        RangeSubselect,
        RangeVar,
        RawStmt,
        ResTarget,
        SelectStmt,
        String,
    )
    from pglast.stream import RawStream

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore


def expand_select_star(sql: str, bundle: ConfigBundle, principal: Principal) -> tuple[str, bool]:
    """Return SQL with SELECT * expanded to allowed columns, plus whether it changed."""
    if not HAS_PGLAST:
        return sql, False
    text = sql.strip().rstrip(";")
    if not text:
        return sql, False
    try:
        tree = parse_sql(text)
    except Exception:  # noqa: BLE001
        return sql, False
    if len(tree) != 1:
        return sql, False
    raw = tree[0]
    stmt = raw.stmt if isinstance(raw, RawStmt) else raw
    if not isinstance(stmt, SelectStmt):
        return sql, False
    groups = bundle.effective_groups_for(principal.groups, principal.roles)
    changed = _expand_select(stmt, bundle, groups, cte_names=_cte_names(stmt))
    if not changed:
        return sql, False
    out = RawStream()(raw if isinstance(raw, RawStmt) else stmt)
    return str(out).strip(), True


def _cte_names(stmt: SelectStmt) -> set[str]:
    names: set[str] = set()
    wc = getattr(stmt, "withClause", None)
    if not wc:
        return names
    for cte in getattr(wc, "ctes", None) or []:
        if isinstance(cte, CommonTableExpr) and cte.ctename:
            names.add(str(cte.ctename).lower())
    return names


def _expand_select(
    stmt: SelectStmt,
    bundle: ConfigBundle,
    groups: list[str],
    *,
    cte_names: set[str],
) -> bool:
    changed = False
    wc = getattr(stmt, "withClause", None)
    if wc:
        for cte in getattr(wc, "ctes", None) or []:
            query = getattr(cte, "ctequery", None)
            if isinstance(query, SelectStmt):
                changed = _expand_select(query, bundle, groups, cte_names=_cte_names(query) | cte_names) or changed
    for arg in ("larg", "rarg"):
        nested = getattr(stmt, arg, None)
        if isinstance(nested, SelectStmt):
            changed = _expand_select(nested, bundle, groups, cte_names=cte_names) or changed

    from_items = _flatten_from(getattr(stmt, "fromClause", None) or [])
    physical = []
    for item in from_items:
        if isinstance(item, RangeSubselect) and isinstance(item.subquery, SelectStmt):
            changed = _expand_select(item.subquery, bundle, groups, cte_names=cte_names) or changed
        elif isinstance(item, RangeVar):
            rel = (item.relname or "").lower()
            schema = (item.schemaname or "public").lower()
            if rel and rel not in cte_names:
                physical.append(item)

    targets = list(getattr(stmt, "targetList", None) or [])
    if not targets or not physical:
        return changed

    new_targets: list[ResTarget] = []
    expanded_any = False
    for target in targets:
        val = getattr(target, "val", None)
        star_qual = _star_qualifier(val)
        if star_qual is None:
            new_targets.append(target)
            continue
        cols = _columns_for_star(star_qual, physical, bundle, groups)
        if not cols:
            new_targets.append(target)
            continue
        expanded_any = True
        for schema, table, alias, column in cols:
            qualifier = alias or table
            fields = (String(sval=qualifier), String(sval=column))
            new_targets.append(ResTarget(val=ColumnRef(fields=fields), name=None))
    if expanded_any:
        stmt.targetList = tuple(new_targets)
        changed = True
    return changed


def _flatten_from(nodes: object) -> list[object]:
    out: list[object] = []
    if nodes is None:
        return out
    seq = nodes if isinstance(nodes, (list, tuple)) else (nodes,)
    for node in seq:
        if isinstance(node, JoinExpr):
            out.extend(_flatten_from(node.larg))
            out.extend(_flatten_from(node.rarg))
        else:
            out.append(node)
    return out


def _star_qualifier(val: object) -> str | None:
    """None = not a star. Empty string = bare *. Otherwise table/alias name."""
    if not isinstance(val, ColumnRef):
        return None
    fields = list(getattr(val, "fields", None) or [])
    if not fields or not isinstance(fields[-1], A_Star):
        return None
    if len(fields) == 1:
        return ""
    prev = fields[-2]
    name = getattr(prev, "sval", None)
    return str(name).lower() if name else ""


def _columns_for_star(
    qualifier: str,
    physical: list[RangeVar],
    bundle: ConfigBundle,
    groups: list[str],
) -> list[tuple[str, str, str | None, str]]:
    matched: list[RangeVar] = []
    if qualifier:
        for item in physical:
            alias = _alias_name(item)
            rel = (item.relname or "").lower()
            if qualifier in {alias, rel}:
                matched.append(item)
    else:
        matched = list(physical)
    out: list[tuple[str, str, str | None, str]] = []
    for item in matched:
        schema = item.schemaname or "public"
        table = item.relname
        if not table:
            continue
        alias = _alias_name(item)
        for col in _allowed_columns(bundle, groups, schema, table):
            out.append((schema, table, alias, col))
    return out


def _alias_name(item: RangeVar) -> str | None:
    alias = getattr(item, "alias", None)
    name = getattr(alias, "aliasname", None) if alias is not None else None
    return str(name).lower() if name else None


def _allowed_columns(bundle: ConfigBundle, groups: list[str], schema: str, table: str) -> list[str]:
    if not bundle.may_access_table(groups, schema, table):
        return []
    cols: list[str] = []
    for exp in bundle.workspace.exposures:
        if exp.schema_name != schema or exp.table != table or not exp.exposed:
            continue
        for col in exp.columns:
            access = bundle.resolve_column_access(groups, schema, table, col.column)
            if access != ColumnAccess.HIDDEN:
                cols.append(col.column)
        break
    return cols
