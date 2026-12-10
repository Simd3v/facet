# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Wrap masked columns so expressions never evaluate clear values (gateway-only path).

In native mode, masked views already project `mask_text`. This rewrite remains as
defence in depth and for gateway-only installs. Every masked reference is wrapped,
including bare result columns. Reveal uses a privileged re-fetch, not clear cells
in the AI result set.
"""

from __future__ import annotations

from facet_ext.interfaces import Principal

from facet_core.policy.model import ColumnAccess, ConfigBundle

try:
    from pglast import parse_sql
    from pglast.ast import (
        ColumnRef,
        CommonTableExpr,
        FuncCall,
        RangeSubselect,
        RawStmt,
        ResTarget,
        SelectStmt,
        String,
        TypeCast,
        TypeName,
    )
    from pglast.stream import RawStream

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore


def rewrite_masked_columns(sql: str, bundle: ConfigBundle, principal: Principal) -> tuple[str, bool]:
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
    masked = _masked_names(bundle, principal)
    if not masked:
        return sql, False
    # Fail closed: never leave a bare masked column for name-based post-masking.
    keep: set[int] = set()
    changed = _rewrite_node(stmt, masked, keep)
    if not changed:
        return sql, False
    out = RawStream()(raw if isinstance(raw, RawStmt) else stmt)
    return str(out).strip(), True


def _masked_names(bundle: ConfigBundle, principal: Principal) -> set[str]:
    groups = bundle.effective_groups_for(principal.groups, principal.roles)
    names: set[str] = set()
    for exp in bundle.workspace.exposures:
        if not exp.exposed:
            continue
        for col in exp.columns:
            access = bundle.resolve_column_access(groups, exp.schema_name, exp.table, col.column)
            if access == ColumnAccess.MASKED:
                names.add(col.column.lower())
    return names


def _column_name(node: ColumnRef) -> str | None:
    fields = list(node.fields or [])
    if not fields:
        return None
    last = fields[-1]
    name = getattr(last, "sval", None)
    return str(name).lower() if name else None


def _mask_call(column: ColumnRef) -> FuncCall:
    cast = TypeCast(
        arg=column,
        typeName=TypeName(names=(String(sval="pg_catalog"), String(sval="text"))),
    )
    return FuncCall(
        funcname=(String(sval="facet_secure"), String(sval="mask_text")),
        args=(cast,),
    )


def _rewrite_node(node: object, masked: set[str], keep: set[int]) -> bool:
    changed = False
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return False
    if isinstance(node, (list, tuple)):
        changed = False
        for item in node:
            changed = _rewrite_node(item, masked, keep) or changed
        return changed
    if isinstance(node, SelectStmt):
        for cte_parent in (node.withClause,):
            if cte_parent is not None:
                changed = _rewrite_node(cte_parent, masked, keep) or changed
        changed = _rewrite_attr_list(node, "targetList", masked, keep) or changed
        changed = _rewrite_child(node, "whereClause", masked, keep) or changed
        changed = _rewrite_child(node, "havingClause", masked, keep) or changed
        changed = _rewrite_child(node, "fromClause", masked, keep) or changed
        changed = _rewrite_child(node, "larg", masked, keep) or changed
        changed = _rewrite_child(node, "rarg", masked, keep) or changed
        return changed
    if isinstance(node, ResTarget):
        return _rewrite_child(node, "val", masked, keep)
    if isinstance(node, FuncCall):
        # Do not wrap arguments that are already inside mask_text.
        name = ""
        parts = getattr(node, "funcname", None) or ()
        if parts:
            last = parts[-1]
            name = str(getattr(last, "sval", None) or "").lower()
        if name == "mask_text":
            return False
        return _rewrite_attr_list(node, "args", masked, keep)
    if isinstance(node, CommonTableExpr):
        return _rewrite_child(node, "ctequery", masked, keep)
    if isinstance(node, RangeSubselect):
        return _rewrite_child(node, "subquery", masked, keep)
    for attr in getattr(node, "__slots__", ()) or ():
        if attr.startswith("_"):
            continue
        try:
            child = getattr(node, attr, None)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(child, ColumnRef):
            if id(child) in keep:
                continue
            name = _column_name(child)
            if name in masked:
                setattr(node, attr, _mask_call(child))
                changed = True
            continue
        if isinstance(child, (list, tuple)):
            new_items = []
            local = False
            for item in child:
                if isinstance(item, ColumnRef) and id(item) not in keep and _column_name(item) in masked:
                    new_items.append(_mask_call(item))
                    local = True
                else:
                    new_items.append(item)
                    local = _rewrite_node(item, masked, keep) or local
            if local:
                setattr(node, attr, tuple(new_items) if isinstance(child, tuple) else new_items)
                changed = True
            continue
        changed = _rewrite_node(child, masked, keep) or changed
    return changed


def _rewrite_child(node: object, attr: str, masked: set[str], keep: set[int]) -> bool:
    child = getattr(node, attr, None)
    if isinstance(child, (list, tuple)):
        return _rewrite_node(child, masked, keep)
    if isinstance(child, ColumnRef):
        if id(child) not in keep and _column_name(child) in masked:
            setattr(node, attr, _mask_call(child))
            return True
        return False
    return _rewrite_node(child, masked, keep)


def _rewrite_attr_list(node: object, attr: str, masked: set[str], keep: set[int]) -> bool:
    child = getattr(node, attr, None)
    if not child:
        return False
    new_items = []
    changed = False
    for item in child:
        if isinstance(item, ColumnRef) and id(item) not in keep and _column_name(item) in masked:
            new_items.append(_mask_call(item))
            changed = True
        else:
            new_items.append(item)
            changed = _rewrite_node(item, masked, keep) or changed
    if changed:
        setattr(node, attr, tuple(new_items))
    return changed
