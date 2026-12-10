"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge, EmptyState, PageHeader } from "@facet/ui";
import { OverlayPortal } from "../../components/OverlayPortal";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

type ColumnPolicyEffect = {
  column?: string;
  action?: string;
  table?: string | null;
  message?: string;
};

type AuditEvent = {
  ts?: number;
  principal_id?: string;
  principal_email?: string;
  client?: string;
  groups?: string[];
  roles?: string[];
  intent?: string;
  verdict?: string;
  decision?: string;
  reason?: string;
  error?: string;
  original_sql?: string;
  rewritten_sql?: string;
  row_count?: number;
  tables?: string[];
  operation?: string;
  access_kind?: string;
  operation_label?: string;
  block_kind?: string;
  access_mode?: string | null;
  min_group_size?: number | null;
  column_policy?: {
    excluded?: ColumnPolicyEffect[];
    masked?: ColumnPolicyEffect[];
  };
  security_summary?: string;
  column?: string;
};

type AuditSummary = {
  period_days: number;
  queries: number;
  allowed: number;
  blocked: number;
  reveals: number;
  rows_returned: number;
  security_events: {
    unauthorized_table: number;
    unauthorized_row: number;
    aggregation_policy: number;
    other_blocked: number;
  };
};

type AuditFilters = {
  people: string[];
  clients: string[];
  tables: string[];
  groups: string[];
};

type AuditResponse = {
  events: AuditEvent[];
  count: number;
  scope?: "workspace" | "self";
  summary: AuditSummary;
  filters: AuditFilters;
};

function clientLabel(client?: string | null): string {
  if (!client || client === "local") return "Facet UI";
  if (client === "pat") return "AI client (unlabeled)";
  if (client === "playground") return "Playground";
  if (client === "claude-ai") return "Claude.ai";
  if (client === "claude-code") return "Claude Code";
  if (client === "cursor") return "Cursor";
  if (client === "claude-desktop") return "Claude Desktop";
  return client;
}

function isBlocked(verdict?: string) {
  return verdict === "blocked" || verdict === "deny" || verdict === "denied";
}

function isAllowed(verdict?: string) {
  return verdict === "allow" || verdict === "allowed" || verdict === "ok";
}

function decisionTone(verdict?: string): "ok" | "danger" | "warn" | "neutral" {
  if (isBlocked(verdict)) return "danger";
  if (isAllowed(verdict)) return "ok";
  if (verdict === "reveal") return "warn";
  return "neutral";
}

function formatClock(ts?: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatWhen(ts?: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: "long",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function tablesLabel(tables?: string[]): string {
  if (!tables?.length) return "-";
  if (tables.length <= 2) return tables.join(", ");
  return `${tables.slice(0, 2).join(", ")} +${tables.length - 2}`;
}

function buildQuery(params: Record<string, string | number | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === "") continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `/audit?${s}` : "/audit";
}

export default function AuditPage() {
  const [data, setData] = useState<AuditResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [periodDays, setPeriodDays] = useState(7);
  const [person, setPerson] = useState("");
  const [client, setClient] = useState("");
  const [table, setTable] = useState("");
  const [group, setGroup] = useState("");
  const [verdict, setVerdict] = useState("");
  const [accessKind, setAccessKind] = useState("");
  const [blockKind, setBlockKind] = useState("");
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [sqlOpen, setSqlOpen] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api<AuditResponse>(
        buildQuery({
          period_days: periodDays,
          person: person || null,
          client: client || null,
          table: table || null,
          group: group || null,
          verdict: verdict || null,
          access_kind: accessKind || null,
          block_kind: blockKind || null,
        }),
      );
      setData(res);
      setSelectedIndex(null);
      setSqlOpen(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load audit");
    } finally {
      setLoading(false);
    }
  }, [periodDays, person, client, table, group, verdict, accessKind, blockKind]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    setSqlOpen(false);
  }, [selectedIndex]);

  const events = data?.events || [];
  const summary = data?.summary;
  const filterOpts = data?.filters;
  const selected = selectedIndex != null ? events[selectedIndex] : null;
  const canPrev = selectedIndex != null && selectedIndex > 0;
  const canNext = selectedIndex != null && selectedIndex < events.length - 1;

  const hasActiveFilters = Boolean(
    person || client || table || group || verdict || accessKind || blockKind,
  );

  const securityChips = useMemo(() => {
    const s = summary?.security_events;
    if (!s) return [];
    return [
      {
        id: "unauthorized_table",
        label: "Unauthorized table access",
        count: s.unauthorized_table,
      },
      {
        id: "unauthorized_row",
        label: "Unauthorized row-level access",
        count: s.unauthorized_row,
      },
      {
        id: "aggregation_policy",
        label: "Aggregation policy violations",
        count: s.aggregation_policy,
      },
      {
        id: "other",
        label: "Other blocked",
        count: s.other_blocked,
      },
    ];
  }, [summary]);

  function clearFilters() {
    setPerson("");
    setClient("");
    setTable("");
    setGroup("");
    setVerdict("");
    setAccessKind("");
    setBlockKind("");
  }

  return (
    <Shell>
      <PageHeader
        title="Audit & Activity"
        subtitle={
          data?.scope === "self"
            ? "Your queries, security decisions and data exposure."
            : "Monitor database access, security decisions and data exposure across the workspace."
        }
      />

      <div className="audit">
        <section className="audit-kpis" aria-label="Live monitoring">
          <div className="audit-kpi">
            <span className="audit-kpi-label">Queries</span>
            <strong className="audit-kpi-value">{summary?.queries ?? "-"}</strong>
            <span className="audit-kpi-hint">Last {periodDays} days</span>
          </div>
          <div className="audit-kpi">
            <span className="audit-kpi-label">Allowed</span>
            <strong className="audit-kpi-value">{summary?.allowed ?? "-"}</strong>
            <span className="audit-kpi-hint">Policy satisfied</span>
          </div>
          <div className="audit-kpi">
            <span className="audit-kpi-label">Blocked</span>
            <strong className="audit-kpi-value">{summary?.blocked ?? "-"}</strong>
            <span className="audit-kpi-hint">Denied by Facet</span>
          </div>
          <div className="audit-kpi">
            <span className="audit-kpi-label">Reveals</span>
            <strong className="audit-kpi-value">{summary?.reveals ?? "-"}</strong>
            <span className="audit-kpi-hint">UI-only unmask</span>
          </div>
          <div className="audit-kpi">
            <span className="audit-kpi-label">Rows returned</span>
            <strong className="audit-kpi-value">{summary?.rows_returned ?? "-"}</strong>
            <span className="audit-kpi-hint">Allowed queries</span>
          </div>
        </section>

        <section className="audit-security" aria-label="Security events">
          <div className="audit-section-head">
            <div>
              <h2>Security events</h2>
              <p className="muted">Blocked attempts classified by governance rule.</p>
            </div>
            <label className="audit-period">
              Period
              <select
                value={periodDays}
                onChange={(e) => setPeriodDays(Number(e.target.value))}
                aria-label="Audit period"
              >
                <option value={1}>Last 24 hours</option>
                <option value={7}>Last 7 days</option>
                <option value={30}>Last 30 days</option>
                <option value={90}>Last 90 days</option>
              </select>
            </label>
          </div>
          <div className="audit-security-grid">
            {securityChips.map((chip) => (
              <button
                key={chip.id}
                type="button"
                className={blockKind === chip.id ? "audit-sec-card is-on" : "audit-sec-card"}
                onClick={() => {
                  const next = blockKind === chip.id ? "" : chip.id;
                  setBlockKind(next);
                  setVerdict(next ? "blocked" : "");
                }}
              >
                <span className="audit-sec-label">{chip.label}</span>
                <strong className="audit-sec-count">{chip.count}</strong>
                <span className="muted">blocked</span>
              </button>
            ))}
          </div>
        </section>

        <section className="audit-activity" aria-label="Recent activity">
          <div className="audit-section-head">
            <div>
              <h2>Recent activity</h2>
              <p className="muted">
                Click a row for identity, access mode, policy outcome and SQL.
              </p>
            </div>
            <span className="muted mono">{events.length} shown</span>
          </div>

          <div className="audit-filters" role="search">
            <label>
              User
              <select value={person} onChange={(e) => setPerson(e.target.value)}>
                <option value="">All users</option>
                {(filterOpts?.people || []).map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </label>
            <label>
              AI client
              <select value={client} onChange={(e) => setClient(e.target.value)}>
                <option value="">All clients</option>
                {(filterOpts?.clients || []).map((c) => (
                  <option key={c} value={c}>
                    {clientLabel(c)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Table
              <select value={table} onChange={(e) => setTable(e.target.value)}>
                <option value="">All tables</option>
                {(filterOpts?.tables || []).map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Data group
              <select value={group} onChange={(e) => setGroup(e.target.value)}>
                <option value="">All groups</option>
                {(filterOpts?.groups || []).map((g) => (
                  <option key={g} value={g}>
                    {g}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Decision
              <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
                <option value="">All</option>
                <option value="allowed">Allowed</option>
                <option value="blocked">Blocked</option>
                <option value="reveal">Reveal</option>
              </select>
            </label>
            <label>
              Operation
              <select value={accessKind} onChange={(e) => setAccessKind(e.target.value)}>
                <option value="">All types</option>
                <option value="aggregate">Aggregate</option>
                <option value="row_access">Row access</option>
                <option value="reveal">Reveal</option>
                <option value="write">Write</option>
                <option value="schema">Schema</option>
              </select>
            </label>
            {hasActiveFilters ? (
              <button type="button" className="audit-clear" onClick={clearFilters}>
                Clear filters
              </button>
            ) : null}
          </div>

          {error ? <p className="danger">{error}</p> : null}
          {loading && !data ? <p className="muted">Loading audit…</p> : null}

          {!loading && events.length === 0 ? (
            <EmptyState
              title="No activity in this window"
              body="When AI clients or the Playground run queries through Facet, decisions appear here - never the row values."
            />
          ) : (
            <div className="audit-table-wrap">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Client</th>
                    <th>Operation</th>
                    <th>Tables</th>
                    <th>Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev, i) => {
                    const active = selectedIndex === i;
                    return (
                      <tr
                        key={`${ev.ts}-${i}`}
                        tabIndex={0}
                        aria-selected={active}
                        className={active ? "is-selected" : undefined}
                        onClick={() => setSelectedIndex(i)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedIndex(i);
                          }
                        }}
                      >
                        <td className="mono">{formatClock(ev.ts)}</td>
                        <td>
                          <div className="audit-actor">
                            <span>{ev.principal_email || ev.principal_id || "-"}</span>
                            {ev.groups?.length ? (
                              <span className="muted">{ev.groups.join(", ")}</span>
                            ) : null}
                          </div>
                        </td>
                        <td>{clientLabel(ev.client)}</td>
                        <td>
                          <div className="audit-op">
                            <span>{ev.operation_label || ev.access_kind || "Query"}</span>
                            {ev.intent ? (
                              <span className="muted audit-intent">{ev.intent}</span>
                            ) : null}
                          </div>
                        </td>
                        <td className="mono">{tablesLabel(ev.tables)}</td>
                        <td>
                          <Badge tone={decisionTone(ev.verdict)}>
                            {ev.decision ||
                              (isBlocked(ev.verdict)
                                ? "Blocked"
                                : isAllowed(ev.verdict)
                                  ? "Allowed"
                                  : ev.verdict || "Event")}
                          </Badge>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {selected ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--end"
            onClick={() => setSelectedIndex(null)}
            role="presentation"
          >
            <aside
              className="overlay-drawer overlay-drawer--wide"
              role="dialog"
              aria-modal="true"
              aria-label="Query details"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="overlay-head">
                <div className="overlay-head-title">
                  <strong>Query details</strong>
                  <div className="overlay-nav" role="group" aria-label="Browse events">
                    <button
                      type="button"
                      className="overlay-nav-btn"
                      aria-label="Previous"
                      disabled={!canPrev}
                      onClick={() =>
                        setSelectedIndex((i) => (i != null && i > 0 ? i - 1 : i))
                      }
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      className="overlay-nav-btn"
                      aria-label="Next"
                      disabled={!canNext}
                      onClick={() =>
                        setSelectedIndex((i) =>
                          i != null && i < events.length - 1 ? i + 1 : i,
                        )
                      }
                    >
                      ↓
                    </button>
                    <span className="overlay-nav-count muted mono">
                      {(selectedIndex ?? 0) + 1}/{events.length}
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  className="overlay-close"
                  onClick={() => setSelectedIndex(null)}
                >
                  Close
                </button>
              </div>

              <div className="drawer-body stack audit-detail">
                <div className="audit-detail-hero">
                  <Badge tone={decisionTone(selected.verdict)}>
                    {selected.decision ||
                      (isBlocked(selected.verdict)
                        ? "Blocked"
                        : isAllowed(selected.verdict)
                          ? "Allowed"
                          : selected.verdict || "Event")}
                  </Badge>
                  <h3>
                    {selected.intent ||
                      selected.operation_label ||
                      selected.access_kind ||
                      "Database access"}
                  </h3>
                  <p className="muted">{formatWhen(selected.ts)}</p>
                </div>

                <div>
                  <div className="drawer-label">Identity</div>
                  <dl className="audit-dl">
                    <div>
                      <dt>User</dt>
                      <dd className="mono">
                        {selected.principal_email || selected.principal_id || "-"}
                      </dd>
                    </div>
                    <div>
                      <dt>Roles</dt>
                      <dd>{selected.roles?.length ? selected.roles.join(", ") : "-"}</dd>
                    </div>
                    <div>
                      <dt>AI client</dt>
                      <dd>{clientLabel(selected.client)}</dd>
                    </div>
                    <div>
                      <dt>Data group</dt>
                      <dd>
                        {selected.groups?.length ? selected.groups.join(", ") : "-"}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div>
                  <div className="drawer-label">Access details</div>
                  <dl className="audit-dl">
                    <div>
                      <dt>Tables</dt>
                      <dd className="mono">
                        {selected.tables?.length ? selected.tables.join(", ") : "-"}
                      </dd>
                    </div>
                    <div>
                      <dt>Operation</dt>
                      <dd>
                        {(selected.operation || "query").toUpperCase()}
                        {selected.operation_label
                          ? ` · ${selected.operation_label}`
                          : ""}
                      </dd>
                    </div>
                    <div>
                      <dt>Access mode</dt>
                      <dd>
                        {selected.access_mode === "aggregate_only"
                          ? "Aggregation only"
                          : selected.access_mode === "full"
                            ? "Full / row-capable"
                            : selected.access_kind === "aggregate"
                              ? "Aggregation"
                              : selected.access_kind === "row_access"
                                ? "Individual records"
                                : selected.access_kind || "-"}
                      </dd>
                    </div>
                    <div>
                      <dt>Returned records</dt>
                      <dd>
                        {typeof selected.row_count === "number"
                          ? `${selected.row_count}${
                              selected.access_kind === "aggregate"
                                ? " aggregated row(s)"
                                : " row(s)"
                            }`
                          : "-"}
                      </dd>
                    </div>
                    <div>
                      <dt>Columns excluded</dt>
                      <dd>
                        {(selected.column_policy?.excluded || []).length
                          ? (selected.column_policy?.excluded || [])
                              .map((c) => c.column)
                              .filter(Boolean)
                              .join(", ")
                          : "None"}
                      </dd>
                    </div>
                    <div>
                      <dt>Columns masked</dt>
                      <dd>
                        {(selected.column_policy?.masked || []).length
                          ? (selected.column_policy?.masked || [])
                              .map((c) => c.column)
                              .filter(Boolean)
                              .join(", ")
                          : "None"}
                      </dd>
                    </div>
                    {selected.min_group_size ? (
                      <div>
                        <dt>Min group size</dt>
                        <dd>{selected.min_group_size}</dd>
                      </div>
                    ) : null}
                    {selected.column ? (
                      <div>
                        <dt>Reveal column</dt>
                        <dd className="mono">{selected.column}</dd>
                      </div>
                    ) : null}
                  </dl>
                </div>

                <div>
                  <div className="drawer-label">Security evaluation</div>
                  <p
                    className={
                      isBlocked(selected.verdict)
                        ? "audit-eval audit-eval-blocked"
                        : "audit-eval audit-eval-ok"
                    }
                  >
                    {selected.security_summary ||
                      selected.reason ||
                      "Evaluated by Facet policy engine."}
                  </p>
                  {isBlocked(selected.verdict) && selected.block_kind ? (
                    <p className="muted" style={{ marginTop: "0.35rem" }}>
                      Category: {selected.block_kind.replace(/_/g, " ")}
                      {selected.error ? ` · ${selected.error}` : ""}
                    </p>
                  ) : null}
                </div>

                <div>
                  <div className="drawer-label">Technical details</div>
                  <button
                    type="button"
                    className="audit-sql-toggle"
                    aria-expanded={sqlOpen}
                    onClick={() => setSqlOpen((v) => !v)}
                  >
                    {sqlOpen ? "Hide SQL" : "Show SQL"}
                    <span className="muted">
                      {sqlOpen
                        ? "Collapse execution details"
                        : "Expand to inspect SQL and rewritten form"}
                    </span>
                  </button>
                  {sqlOpen ? (
                    <div className="audit-sql-panel stack">
                      {selected.original_sql ? (
                        <div>
                          <div className="drawer-label">SQL query</div>
                          <pre className="drawer-sql">{selected.original_sql}</pre>
                        </div>
                      ) : (
                        <p className="muted">No SQL for this event.</p>
                      )}
                      {selected.rewritten_sql &&
                      selected.rewritten_sql !== selected.original_sql ? (
                        <div>
                          <div className="drawer-label">Rewritten / executed SQL</div>
                          <pre className="drawer-sql">{selected.rewritten_sql}</pre>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </div>
            </aside>
          </div>
        </OverlayPortal>
      ) : null}
    </Shell>
  );
}
