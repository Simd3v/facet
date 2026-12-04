# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Public extension interfaces (semver-guaranteed)."""

from facet_ext.interfaces import (
    AnnotationSuggester,
    AuditSink,
    AuthProvider,
    ClientConnector,
    ConfigSource,
    ConnectEnrollment,
    IdentityResolver,
    PolicyStore,
    Principal,
    UsageMeter,
    WorkspaceDirectory,
)
from facet_ext.loader import instantiate_plugins, load_plugins

__all__ = [
    "AnnotationSuggester",
    "AuditSink",
    "AuthProvider",
    "ClientConnector",
    "ConfigSource",
    "ConnectEnrollment",
    "IdentityResolver",
    "PolicyStore",
    "Principal",
    "UsageMeter",
    "WorkspaceDirectory",
    "instantiate_plugins",
    "load_plugins",
]
