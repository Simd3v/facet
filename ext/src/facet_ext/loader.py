# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Load Cloud / third-party plugins via the `facet.plugins` entry-point group.

OSS never imports Cloud. Cloud (and only Cloud) registers proprietary
implementations of the interfaces in `facet_ext.interfaces`.
"""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any


def load_plugins(group: str = "facet.plugins") -> dict[str, Any]:
    """Return `{name: loaded_object}` for every entry point in `group`."""
    try:
        eps = entry_points(group=group)
    except TypeError:  # pragma: no cover - py3.11 vs 3.12 compat
        eps = entry_points().get(group, [])  # type: ignore[assignment]
    out: dict[str, Any] = {}
    for ep in eps:
        out[ep.name] = ep.load()
    return out


def instantiate_plugins(group: str = "facet.plugins", **kwargs: Any) -> dict[str, Any]:
    """Load entry points and call each if it is a class/callable factory."""
    loaded = load_plugins(group)
    instances: dict[str, Any] = {}
    for name, obj in loaded.items():
        if isinstance(obj, type):
            try:
                instances[name] = obj(**kwargs)
            except TypeError:
                instances[name] = obj()
        else:
            instances[name] = obj
    return instances
