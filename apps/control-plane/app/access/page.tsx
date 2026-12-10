"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from "react";
import { Badge, DataTable, EmptyState, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

export default function AccessPage() {
  const [groups, setGroups] = useState<
    Array<{ group: string; tables: Record<string, boolean>; row_filters: Record<string, string> }>
  >([]);

  useEffect(() => {
    api<{ groups: typeof groups }>("/access/matrix").then((r) => setGroups(r.groups));
  }, []);

  const rows = groups.flatMap((g) =>
    Object.entries(g.tables).map(([table, allowed]) => ({
      group: g.group,
      table: <span className="mono">{table}</span>,
      access: allowed ? <Badge tone="ok">Allowed</Badge> : <Badge tone="danger">Denied</Badge>,
      row_filter: (
        <span className="mono">{g.row_filters[table] || "-"}</span>
      ),
    }))
  );

  return (
    <Shell>
      <PageHeader
        title="Access rules"
        subtitle="Read-only view of group grants. Edit who can see what under Data & Permissions (per group, not per database)."
      />
      <DataTable
        columns={["group", "table", "access", "row_filter"]}
        rows={rows}
        empty={
          <EmptyState
            title="No access rules yet"
            body="Once groups and exposures exist, the matrix of table access and row filters appears here."
          />
        }
      />
    </Shell>
  );
}
