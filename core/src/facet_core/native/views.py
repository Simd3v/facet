# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Masked projection views: group roles never SELECT clear MASKED columns."""

from __future__ import annotations


def _safe(value: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in value.lower())


def _qi(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def masked_view_name(group: str, schema: str, table: str) -> str:
    return f"m_{_safe(group)}__{_safe(schema)}__{_safe(table)}"


def masked_view_fq(group: str, schema: str, table: str) -> str:
    return f"facet_secure.{masked_view_name(group, schema, table)}"


def quote_view_ident(group: str, schema: str, table: str) -> str:
    return f"{_qi('facet_secure')}.{_qi(masked_view_name(group, schema, table))}"
