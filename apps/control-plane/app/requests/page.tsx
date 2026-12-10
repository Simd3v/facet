"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";
import { isEditor } from "../../lib/roles";

type AccessRequest = {
  id: string;
  requester_id: string;
  requester_email: string;
  group: string;
  schema_name: string;
  table: string;
  column?: string | null;
  requested_table_mode?: string | null;
  requested_column_access?: string | null;
  reason: string;
  status: string;
  reviewer_email?: string | null;
  decision_note?: string | null;
  created_at?: number;
  decided_at?: number | null;
};

function targetLabel(r: AccessRequest): string {
  const base = `${r.schema_name}.${r.table}`;
  return r.column ? `${base}.${r.column}` : base;
}

function formatWhen(ts?: number | null): string {
  if (!ts) return "";
  return new Date(ts * (ts < 1e12 ? 1000 : 1)).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export default function AccessRequestsPage() {
  const [requests, setRequests] = useState<AccessRequest[]>([]);
  const [canReview, setCanReview] = useState(false);
  const [filter, setFilter] = useState<"pending" | "all">("pending");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<Record<string, string>>({});

  async function load(isReviewer: boolean, status: "pending" | "all") {
    const q = status === "pending" ? "?status=pending" : "";
    const res = await api<{ requests: AccessRequest[] }>(`/access-requests${q}`);
    setRequests(res.requests || []);
    setCanReview(isReviewer);
  }

  useEffect(() => {
    (async () => {
      try {
        const me = await api<{ principal?: { roles?: string[] } }>("/me");
        const reviewer = isEditor(me.principal?.roles);
        setCanReview(reviewer);
        await load(reviewer, filter);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Could not load requests");
      }
    })();
  }, [filter]);

  const visible = useMemo(() => {
    if (filter === "all") return requests;
    return requests.filter((r) => r.status === "pending");
  }, [requests, filter]);

  async function decide(id: string, status: "approved" | "denied") {
    setBusy(true);
    setError(null);
    try {
      await api(`/access-requests/${encodeURIComponent(id)}/decide`, {
        method: "POST",
        body: JSON.stringify({
          status,
          decision_note: note[id] || null,
        }),
      });
      await load(canReview, filter);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not decide request");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Shell>
      <PageHeader
        title="Access requests"
        subtitle={
          canReview
            ? "Approve or deny member requests. Approvals apply grants automatically."
            : "Track requests you raised for tables or columns you cannot see yet."
        }
        actions={
          <div className="row">
            <Button
              type="button"
              variant={filter === "pending" ? "primary" : "ghost"}
              onClick={() => setFilter("pending")}
            >
              Pending
            </Button>
            <Button
              type="button"
              variant={filter === "all" ? "primary" : "ghost"}
              onClick={() => setFilter("all")}
            >
              All
            </Button>
          </div>
        }
      />

      {error ? <p className="danger">{error}</p> : null}

      {visible.length === 0 ? (
        <div className="panel">
          <p className="muted" style={{ margin: 0 }}>
            {filter === "pending"
              ? "No pending requests."
              : "No access requests yet."}
          </p>
        </div>
      ) : (
        <div className="req-list">
          {visible.map((r) => (
            <article key={r.id} className="panel stack req-card">
              <header className="req-card-head">
                <div>
                  <strong className="mono">{targetLabel(r)}</strong>
                  <p className="muted" style={{ margin: "0.2rem 0 0" }}>
                    {r.requester_email} · group <span className="mono">{r.group}</span>
                    {r.requested_table_mode ? ` · want ${r.requested_table_mode}` : ""}
                    {r.requested_column_access
                      ? ` · want ${r.requested_column_access}`
                      : ""}
                  </p>
                </div>
                <Badge
                  tone={
                    r.status === "approved"
                      ? "ok"
                      : r.status === "denied"
                        ? "warn"
                        : "neutral"
                  }
                >
                  {r.status}
                </Badge>
              </header>
              <p style={{ margin: 0 }}>{r.reason || "No reason provided."}</p>
              <p className="muted" style={{ margin: 0, fontSize: "0.8rem" }}>
                Opened {formatWhen(r.created_at)}
                {r.decided_at
                  ? ` · decided ${formatWhen(r.decided_at)}${
                      r.reviewer_email ? ` by ${r.reviewer_email}` : ""
                    }`
                  : ""}
              </p>
              {r.decision_note ? (
                <p className="muted" style={{ margin: 0 }}>
                  Note: {r.decision_note}
                </p>
              ) : null}
              {canReview && r.status === "pending" ? (
                <div className="stack">
                  <label>
                    Decision note (optional)
                    <input
                      value={note[r.id] || ""}
                      onChange={(e) =>
                        setNote((prev) => ({ ...prev, [r.id]: e.target.value }))
                      }
                      placeholder="Shown to the requester"
                    />
                  </label>
                  <div className="row">
                    <Button
                      type="button"
                      disabled={busy}
                      onClick={() => void decide(r.id, "approved")}
                    >
                      Approve
                    </Button>
                    <Button
                      type="button"
                      variant="danger"
                      disabled={busy}
                      onClick={() => void decide(r.id, "denied")}
                    >
                      Deny
                    </Button>
                  </div>
                </div>
              ) : null}
            </article>
          ))}
        </div>
      )}
    </Shell>
  );
}
