"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from "react";
import { DataTable, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

export default function ActivityPage() {
  const [events, setEvents] = useState<
    Array<{ intent?: string; verdict?: string; reason?: string; original_sql?: string }>
  >([]);

  useEffect(() => {
    api<{ events: typeof events }>("/activity").then((r) => setEvents(r.events));
  }, []);

  return (
    <Shell>
      <PageHeader title="My activity" subtitle="Your questions and blocked queries, in plain words." />
      <DataTable
        columns={["intent", "verdict", "sql"]}
        rows={events.map((e) => ({
          intent: e.intent || "-",
          verdict:
            e.verdict === "blocked" ? <span className="danger">{e.reason}</span> : e.verdict,
          sql: <span className="mono">{e.original_sql}</span>,
        }))}
      />
    </Shell>
  );
}
