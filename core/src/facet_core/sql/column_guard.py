# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Refuse SQL that could read an excluded or pseudonymized column by another name.

Result post-processing matches columns by output name, and the pseudonymization
rewrite wraps column references by name. Neither sees a value that leaves the
table under another shape: a whole-row reference (``SELECT t::text FROM t``), a
column list renamed in FROM (``FROM t AS x(a, b)``), or a star used inside an
expression. This guard reads the parsed query and fails closed on those shapes,
and on any reference to an excluded column other than a bare one in the outer
select list (that one keeps its name, so the engine strips it from the result).

Plain ``SELECT *`` and ``t.*`` in the select list stay allowed: the engine expands
them to the columns the caller may read before the query runs.
"""

from __future__ import annotations

from dataclasses import dataclass

from facet_ext.interfaces import Principal

from facet_core.policy.model import ColumnAccess, ConfigBundle, TableAccessMode

try:
    from pglast import parse_sql
    from pglast.ast import (
        A_Const,
        A_Star,
        Alias,
        ColumnRef,
        Node,
        RangeVar,
        RawStmt,
        ResTarget,
        SelectStmt,
    )
    from pglast.stream import RawStream

    HAS_PGLAST = True
except ImportError:  # pragma: no cover
    HAS_PGLAST = False
    parse_sql = None  # type: ignore


@dataclass
class ColumnGuardResult:
    ok: bool
    reason: str | None = None
    message: str | None = None


_OK = ColumnGuardResult(ok=True)


@dataclass
class _TableRules:
    key: str  # schema.table, lower case
    hidden: set[str]
    masked: set[str]

    @property
    def restricted(self) -> set[str]:
        return self.hidden | self.masked


def _split(rel: str) -> tuple[str, str]:
    return tuple(rel.split(".", 1)) if "." in rel else ("public", rel)  # type: ignore[return-value]


def _rules_for(
    bundle: ConfigBundle, principal: Principal, relations: list[str]
) -> dict[str, _TableRules]:
    """Column rules per referenced table. Aggregate-only tables are skipped: column
    rules do not apply there and the aggregate guard owns those queries."""
    groups = bundle.effective_groups_for(principal.groups, principal.roles)
    out: dict[str, _TableRules] = {}
    for rel in relations:
        schema, table = _split(rel)
        if bundle.table_access_mode(groups, schema, table) == TableAccessMode.AGGREGATE_ONLY:
            continue
        hidden: set[str] = set()
        masked: set[str] = set()
        for exp in bundle.workspace.exposures:
            if exp.schema_name.lower() != schema.lower() or exp.table.lower() != table.lower():
                continue
            for col in exp.columns:
                access = bundle.resolve_column_access(groups, exp.schema_name, exp.table, col.column)
                if access == ColumnAccess.HIDDEN:
                    hidden.add(col.column.lower())
                elif access == ColumnAccess.MASKED:
                    masked.add(col.column.lower())
        if hidden or masked:
            key = f"{schema}.{table}".lower()
            out[key] = _TableRules(key=key, hidden=hidden, masked=masked)
    return out


def _walk(node: object):
    """Yield every pglast node under ``node`` (depth first)."""
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
        return
    if isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk(item)
        return
    if not isinstance(node, Node):
        return
    yield node
    for name in node:  # pglast nodes iterate over their attribute names
        yield from _walk(getattr(node, name, None))


def _fields(ref: ColumnRef) -> list[object]:
    return list(ref.fields or [])


def _sval(field: object) -> str | None:
    value = getattr(field, "sval", None)
    return str(value).lower() if value is not None else None


def check_column_references(
    sql: str,
    bundle: ConfigBundle,
    principal: Principal,
    relations: list[str],
    *,
    masked_by_name: bool = False,
) -> ColumnGuardResult:
    """Fail closed when ``sql`` could expose a restricted column under another name.

    ``relations`` are the base tables the validator found (schema.table).

    ``masked_by_name`` is for queries that run without the per-group Postgres views:
    pseudonymized columns are then replaced in the result, by output name, so they get
    the same rule as excluded columns (a bare reference in the outer select list only).
    """
    rules = _rules_for(bundle, principal, relations)
    if not rules:
        return _OK
    if not HAS_PGLAST:
        return ColumnGuardResult(
            ok=False,
            reason="COLUMN_GUARD_UNAVAILABLE",
            message="This table has column rules and the SQL parser is not available.",
        )
    text = sql.strip().rstrip(";")
    try:
        tree = parse_sql(text)
    except Exception:  # noqa: BLE001
        return ColumnGuardResult(ok=False, reason="PARSE_ERROR", message="Could not parse SQL.")

    # Names that can stand for a whole row of a governed table: the table name and
    # every alias given to it. CTE and subquery aliases that wrap a governed table are
    # covered because their inner select is checked column by column.
    row_names: dict[str, _TableRules] = {}
    # Hidden columns per name a column can be qualified with. Tables without rules map
    # to an empty set, so `o.secret` on an unrestricted table stays allowed.
    alias_hidden: dict[str, set[str]] = {}

    def restricted(rule: _TableRules) -> set[str]:
        return rule.hidden | rule.masked if masked_by_name else rule.hidden

    for node in _walk(tree):
        if isinstance(node, RangeVar):
            schema = (node.schemaname or "public").lower()
            key = f"{schema}.{(node.relname or '').lower()}"
            rule = rules.get(key)
            names = [(node.relname or "").lower()]
            if isinstance(node.alias, Alias) and node.alias.aliasname:
                names.append(node.alias.aliasname.lower())
            if rule is None:
                for n in names:
                    alias_hidden.setdefault(n, set())
                continue
            for n in names:
                row_names[n] = rule
                alias_hidden[n] = alias_hidden.get(n, set()) | restricted(rule)
            alias = node.alias
            if isinstance(alias, Alias):
                if alias.colnames:
                    return ColumnGuardResult(
                        ok=False,
                        reason="ALIAS_COLUMN_LIST",
                        message=(
                            "Renaming columns in the FROM clause is blocked on tables with "
                            "column rules. Select the real column names instead."
                        ),
                    )

    # Stars are fine in a select list (the engine expands them); anywhere else they
    # can pass every column into an expression.
    top_level_stars: set[int] = set()
    for node in _walk(tree):
        if isinstance(node, SelectStmt):
            for target in node.targetList or ():
                if isinstance(target, ResTarget) and isinstance(target.val, ColumnRef):
                    fields = _fields(target.val)
                    if fields and isinstance(fields[-1], A_Star):
                        top_level_stars.add(id(target.val))

    # A bare excluded column in the outer select list, without an alias, keeps its
    # name in the result, so post-processing strips it and explains why. Everywhere
    # else (alias, expression, WHERE, subquery, set operation) a reference is refused.
    stripped_by_name: set[int] = set()
    root = tree[0].stmt if len(tree) == 1 and isinstance(tree[0], RawStmt) else None
    if isinstance(root, SelectStmt) and root.larg is None and root.rarg is None:
        for target in root.targetList or ():
            if (
                isinstance(target, ResTarget)
                and target.name is None
                and isinstance(target.val, ColumnRef)
            ):
                stripped_by_name.add(id(target.val))

    all_hidden = set().union(*(restricted(r) for r in rules.values()))
    all_masked = set().union(*(r.masked for r in rules.values())) if masked_by_name else set()
    for node in _walk(tree):
        if not isinstance(node, ColumnRef):
            continue
        fields = _fields(node)
        if not fields:
            continue
        last = fields[-1]
        if isinstance(last, A_Star):
            if id(node) in top_level_stars:
                continue
            return ColumnGuardResult(
                ok=False,
                reason="STAR_IN_EXPRESSION",
                message=(
                    "A star inside an expression is blocked on tables with column rules. "
                    "List the columns you need."
                ),
            )
        name = _sval(last)
        if name is None:
            continue
        qualifier = _sval(fields[-2]) if len(fields) >= 2 else None
        if len(fields) == 1 and name in row_names:
            return ColumnGuardResult(
                ok=False,
                reason="WHOLE_ROW_REFERENCE",
                message=(
                    f"Using `{name}` as a whole row is blocked on tables with column "
                    "rules. Select the columns you need."
                ),
            )
        if qualifier is not None and qualifier in alias_hidden:
            hidden = alias_hidden[qualifier]
        else:
            hidden = all_hidden
        if name in hidden and id(node) not in stripped_by_name:
            if name in all_masked and not any(name in r.hidden for r in rules.values()):
                return ColumnGuardResult(
                    ok=False,
                    reason="MASKED_COLUMN",
                    message=(
                        f"Column `{name}` is pseudonymized for your data groups. Select it "
                        "on its own to get tokens; it cannot be renamed or used in "
                        "expressions, filters, joins, grouping or sorting."
                    ),
                )
            return ColumnGuardResult(
                ok=False,
                reason="EXCLUDED_COLUMN",
                message=(
                    f"Column `{name}` is excluded for your data groups. Remove it from "
                    "the query."
                ),
            )
    return _OK


def null_bare_excluded_columns(
    sql: str,
    bundle: ConfigBundle,
    principal: Principal,
    relations: list[str],
) -> tuple[str, list[str]]:
    """Replace bare excluded columns of the outer select list with ``NULL AS <name>``.

    The guard lets those through because result post-processing strips them by
    name and explains why. Facet's per-group Postgres views do not contain excluded
    columns at all, so through the views the same query would fail inside
    Postgres. Selecting NULL under the same name keeps both paths identical.
    Returns the SQL and the replaced column names (empty when nothing changed).
    """
    rules = _rules_for(bundle, principal, relations)
    if not rules or not HAS_PGLAST:
        return sql, []
    try:
        tree = parse_sql(sql.strip().rstrip(";"))
    except Exception:  # noqa: BLE001
        return sql, []
    root = tree[0].stmt if len(tree) == 1 and isinstance(tree[0], RawStmt) else None
    if not isinstance(root, SelectStmt) or root.larg is not None or root.rarg is not None:
        return sql, []

    by_name: dict[str, set[str]] = {}
    for node in _walk(root.fromClause):
        if isinstance(node, RangeVar):
            schema = (node.schemaname or "public").lower()
            rule = rules.get(f"{schema}.{(node.relname or '').lower()}")
            names = [(node.relname or "").lower()]
            if isinstance(node.alias, Alias) and node.alias.aliasname:
                names.append(node.alias.aliasname.lower())
            for n in names:
                by_name[n] = by_name.get(n, set()) | (rule.hidden if rule else set())
    all_hidden = set().union(*(r.hidden for r in rules.values()))

    replaced: list[str] = []
    for target in root.targetList or ():
        if not (isinstance(target, ResTarget) and target.name is None and isinstance(target.val, ColumnRef)):
            continue
        fields = _fields(target.val)
        if not fields or isinstance(fields[-1], A_Star):
            continue
        name = _sval(fields[-1])
        if name is None:
            continue
        qualifier = _sval(fields[-2]) if len(fields) >= 2 else None
        hidden = by_name.get(qualifier, set()) if qualifier is not None else all_hidden
        if name in hidden:
            target.val = A_Const(isnull=True)
            target.name = str(getattr(fields[-1], "sval", name))
            replaced.append(name)
    if not replaced:
        return sql, []
    return RawStream()(tree[0]), replaced


__all__ = ["ColumnGuardResult", "check_column_references", "null_bare_excluded_columns"]
