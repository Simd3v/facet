"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from "react";
import { DataTable, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

export default function CertifiedPage() {
  const [queries, setQueries] = useState<
    Array<{ name: string; description: string; owner: string; id: string }>
  >([]);

  useEffect(() => {
    api<{ queries: typeof queries }>("/certified").then((r) => setQueries(r.queries));
  }, []);

  return (
    <Shell>
      <PageHeader
        title="Certified queries"
        subtitle="Published as priority MCP tools. Answers carry a Certified by… badge."
      />
      <DataTable
        columns={["name", "owner", "description", "tool"]}
        rows={queries.map((q) => ({
          name: q.name,
          owner: `Certified by ${q.owner}`,
          description: q.description,
          tool: <span className="mono">certified_{q.id}</span>,
        }))}
      />
    </Shell>
  );
}
