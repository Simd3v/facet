# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Process state that resolves store/runtime/engine/auth from the bound runtime."""

from __future__ import annotations

from typing import Any

from facet_server.request_context import current_runtime
from facet_server.runtime import Runtime


class FacetAppState:
    """Drop-in replacement for Starlette's State for Facet control-plane apps.

    The lifespan attaches the boot Runtime. Requests bind it into a ContextVar,
    and property access to store/runtime/engine/auth resolves through it.
    """

    __slots__ = ("_boot", "_boot_connect_watches", "_extras")

    def __init__(self) -> None:
        object.__setattr__(self, "_boot", None)
        object.__setattr__(self, "_extras", {})
        object.__setattr__(self, "_boot_connect_watches", {})

    def attach_boot(self, runtime: Runtime) -> None:
        object.__setattr__(self, "_boot", runtime)

    def _active(self) -> Runtime:
        bound = current_runtime()
        if bound is not None:
            return bound
        boot = object.__getattribute__(self, "_boot")
        if boot is None:
            raise RuntimeError("Facet control plane runtime is not started")
        return boot

    @property
    def store(self):
        try:
            return self._active().store
        except RuntimeError as exc:
            # getattr(app.state, "store", None) before lifespan attaches boot.
            raise AttributeError("store") from exc

    @store.setter
    def store(self, value: Any) -> None:
        if object.__getattribute__(self, "_boot") is not None and current_runtime() is None:
            self._active().store = value

    @property
    def runtime(self) -> Runtime:
        try:
            return self._active()
        except RuntimeError as exc:
            raise AttributeError("runtime") from exc

    @runtime.setter
    def runtime(self, value: Runtime) -> None:
        if current_runtime() is None:
            object.__setattr__(self, "_boot", value)

    @property
    def engine(self):
        try:
            return self._active().engine
        except RuntimeError as exc:
            raise AttributeError("engine") from exc

    @engine.setter
    def engine(self, value: Any) -> None:
        boot = object.__getattribute__(self, "_boot")
        if boot is not None and current_runtime() is None:
            boot.engine = value

    @property
    def auth(self):
        try:
            return self._active().auth
        except RuntimeError as exc:
            raise AttributeError("auth") from exc

    @auth.setter
    def auth(self, value: Any) -> None:
        boot = object.__getattribute__(self, "_boot")
        if boot is not None and current_runtime() is None:
            boot.auth = value

    @property
    def connect_watches(self) -> dict[str, Any]:
        return object.__getattribute__(self, "_boot_connect_watches")

    @connect_watches.setter
    def connect_watches(self, value: dict[str, Any]) -> None:
        object.__setattr__(self, "_boot_connect_watches", value)

    def __getattr__(self, name: str) -> Any:
        extras = object.__getattribute__(self, "_extras")
        try:
            return extras[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value: Any) -> None:
        if name in FacetAppState.__slots__ or name in {
            "store",
            "runtime",
            "engine",
            "auth",
            "connect_watches",
        }:
            object.__setattr__(self, name, value)
            return
        extras = object.__getattribute__(self, "_extras")
        extras[name] = value
