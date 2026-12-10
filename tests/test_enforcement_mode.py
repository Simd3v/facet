# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from facet_core.policy.model import ConfigBundle, WorkspaceConfig
from facet_server.native_apply import enable_gateway_only


def test_native_roles_require_successful_sync() -> None:
    ws = WorkspaceConfig(enforcement_mode="native", last_native_sync_at=None)
    assert ws.native_roles_active() is False
    assert ws.effective_enforcement() == "gateway_only"

    ws.last_native_sync_at = 1_700_000_000.0
    assert ws.native_roles_active() is True
    assert ws.effective_enforcement() == "native"


def test_enable_gateway_only_flips_mode() -> None:
    bundle = ConfigBundle(workspace=WorkspaceConfig(enforcement_mode="native", last_native_sync_at=42.0))
    result = enable_gateway_only(bundle)
    assert result["ok"] is True
    assert result["native_applied"] is False
    assert bundle.workspace.enforcement_mode == "gateway_only"
    assert bundle.workspace.native_roles_active() is False
    assert bundle.workspace.effective_enforcement() == "gateway_only"
