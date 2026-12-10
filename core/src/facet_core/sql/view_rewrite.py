# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Rewrite physical table refs to per-group masked views in native mode."""

from __future__ import annotations

from facet_ext.interfaces import Principal

from facet_core.native.views import masked_view_name
from facet_core.policy.model import ConfigBundle, TableAccessMode, coerce_table_access_mode

try:
    from pglast import parse_sql
    from pglast.ast import Alias, RawStmt, SelectStmt
    from pglast.stream import RawStream

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore
    Alias = None  # type: ignore


def active_data_group(bundle: ConfigBundle, principal: Principal) -> str | None:
    """Group used for SET ROLE / masked views. One group only."""
    groups = bundle.effective_groups_for(principal.groups, principal.roles)
    if "admin" in (principal.roles or []) and "workspace_admins" in groups:
        return "workspace_admins"
    if len(groups) == 1:
        return groups[0]
    return None


def rewrite_to_masked_views(
    sql: str, bundle: ConfigBundle, principal: Principal
) -> tuple[str, bool, str | None]:
    """Replace exposed base tables with facet_secure masked views for the active group.

    Returns (sql, changed, error_reason). error_reason is set when the query must
    be rejected (for example a column alias list that renames physical columns).
    """
    if not HAS_PGLAST:
        return sql, False, None
    group = active_data_group(bundle, principal)
    if not group:
        return sql, False, None
    text = sql.strip().rstrip(";")
    if not text:
        return sql, False, None
    try:
        tree = parse_sql(text)
    except Exception:  # noqa: BLE001
        return sql, False, None
    if len(tree) != 1:
        return sql, False, None
    raw = tree[0]
    stmt = raw.stmt if isinstance(raw, RawStmt) else raw
    if not isinstance(stmt, SelectStmt):
        return sql, False, None

    allowed = _exposed_tables(bundle, group)
    if not allowed:
        return sql, False, None

    error: list[str] = []
    changed = _rewrite_node(stmt, group, allowed, error)
    if error:
        return sql, False, error[0]
    if not changed:
        return sql, False, None
    out = RawStream()(raw if isinstance(raw, RawStmt) else stmt)
    return str(out).strip(), True, None


def _exposed_tables(bundle: ConfigBundle, group: str) -> dict[tuple[str, str], bool]:
    out: dict[tuple[str, str], bool] = {}
    policy = next((g for g in bundle.workspace.matrix.groups if g.group == group), None)
    if not policy:
        return out
    for exp in bundle.workspace.exposures:
        if not exp.exposed:
            continue
        key = f"{exp.schema_name}.{exp.table}"
        mode = coerce_table_access_mode(policy.tables.get(key, TableAccessMode.DENIED))
        if mode == TableAccessMode.DENIED:
            continue
        out[(exp.schema_name.lower(), exp.table.lower())] = True
    return out


def _rewrite_node(
    node: object,
    group: str,
    allowed: dict[tuple[str, str], bool],
    error: list[str],
) -> bool:
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return False
    if error:
        return False
    if isinstance(node, (list, tuple)):
        changed = False
        for item in node:
            changed = _rewrite_node(item, group, allowed, error) or changed
        return changed
    cls = type(node).__name__
    changed = False
    if cls == "RangeVar":
        schema = (getattr(node, "schemaname", None) or "public").lower()
        rel = getattr(node, "relname", None) or ""
        rel_l = rel.lower()
        if (schema, rel_l) in allowed:
            alias = getattr(node, "alias", None)
            colnames = getattr(alias, "colnames", None) if alias is not None else None
            if colnames:
                error.append("ALIAS_COLUMN_LIST")
                return False
            view = masked_view_name(group, schema, rel_l)
            try:
                # Keep `customers.id` working after FROM becomes the masked view.
                if alias is None and Alias is not None:
                    node.alias = Alias(aliasname=rel)
                node.schemaname = "facet_secure"
                node.relname = view
                changed = True
            except Exception:  # noqa: BLE001
                return False
        return changed
    for attr in getattr(node, "__slots__", ()) or ():
        if attr.startswith("_"):
            continue
        try:
            child = getattr(node, attr, None)
        except Exception:  # noqa: BLE001
            continue
        changed = _rewrite_node(child, group, allowed, error) or changed
    for key, child in getattr(node, "__dict__", {}).items():
        if key.startswith("_"):
            continue
        changed = _rewrite_node(child, group, allowed, error) or changed
    return changed
