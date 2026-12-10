# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Per-request view of the runtime, policy bundle and business pool.

Request handling binds the current runtime, bundle and pool into context
variables, so code deep in a call sees one consistent snapshot for the
whole request.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from typing import TYPE_CHECKING, Any

from facet_core.policy.model import ConfigBundle

if TYPE_CHECKING:
    from fastapi import FastAPI

    from facet_server.runtime import Runtime

_active_bundle: ContextVar[ConfigBundle | None] = ContextVar("facet_active_bundle", default=None)
_active_pg: ContextVar[Any] = ContextVar("facet_active_pg", default=None)
_current_runtime: ContextVar[Any] = ContextVar("facet_current_runtime", default=None)


def current_runtime() -> Runtime | None:
    return _current_runtime.get()


def set_current_runtime(runtime: Runtime | None) -> Token:
    return _current_runtime.set(runtime)


def active_bundle() -> ConfigBundle | None:
    return _active_bundle.get()


def set_active_bundle(bundle: ConfigBundle | None) -> Token:
    return _active_bundle.set(bundle)


def active_pg() -> Any:
    return _active_pg.get()


def set_active_pg(pg: Any) -> Token:
    return _active_pg.set(pg)


def clear_request_context() -> None:
    _active_bundle.set(None)
    _active_pg.set(None)
    _current_runtime.set(None)


def bind_request_context(app: FastAPI) -> None:
    """Bind the process runtime, its bundle and its pool for this request."""
    clear_request_context()
    engine = getattr(app.state, "engine", None)
    store = getattr(app.state, "store", None)
    runtime = getattr(app.state, "runtime", None)
    if engine is not None and store is not None:
        set_current_runtime(runtime)
        set_active_bundle(store.bundle)
        set_active_pg(getattr(runtime, "pg", None) if runtime is not None else engine.pg)
