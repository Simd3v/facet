"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Badge, Button, EmptyState, PageHeader } from "@facet/ui";
import { OverlayPortal } from "@/components/OverlayPortal";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";

type ClientDetail = {
  id: string;
  label: string;
  issued_tokens: number;
  status: string;
  last_activity_at: number | null;
  last_intent: string | null;
  last_verdict: string | null;
  queries_week: number;
};

type TokenRow = {
  id: string;
  user_id: string;
  client: string | null;
  identification: string;
  created_at: number | null;
};

type ActivityEvent = {
  ts?: number;
  user_id?: string;
  user_email?: string;
  user_name?: string;
  client?: string;
  client_label?: string;
  intent?: string | null;
  verdict?: string;
  reason?: string | null;
};

type GovUser = {
  id: string;
  email?: string;
  display_name?: string;
  is_you?: boolean;
  roles: string[];
  groups: string[];
  suspended: boolean;
  status: string;
  ai_clients: string[];
  clients: ClientDetail[];
  issued_tokens: number;
  labeled_tokens: number;
  unidentified_tokens: number;
  tokens: TokenRow[];
  last_activity_at: number | null;
  last_intent: string | null;
  last_verdict: string | null;
  queries_week: number;
  allowed_week: number;
  blocked_week: number;
  accessible_tables: { table: string; mode: string }[];
  tables_count: number;
  admin_bypasses_groups: boolean;
  recent_activity: ActivityEvent[];
};

type Governance = {
  viewer_id: string;
  overview: {
    users: number;
    active_users: number;
    issued_tokens: number;
    labeled_tokens: number;
    unidentified_tokens: number;
    observed_active_clients: number;
    queries_week: number;
    allowed_week: number;
    blocked_week: number;
    unidentified_queries_week: number;
  };
  metric_definitions: Record<string, string>;
  users: GovUser[];
  clients: {
    id: string;
    label: string;
    status: string;
    issued_tokens: number;
    users: number;
    last_activity_at: number | null;
    last_intent: string | null;
  }[];
  recent_activity: ActivityEvent[];
  activity_scope?: "workspace" | "self";
  alerts: {
    unidentified_tokens: number;
    unidentified_queries_week: number;
    users_without_groups: { id: string; email?: string }[];
    blocked_queries_week: number;
    suspended_users: number;
  };
  capabilities: { notes: string[] };
};

const SETUP_TARGETS = [
  { id: "claude-code", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "claude-desktop", label: "Claude Desktop" },
] as const;

function formatWhen(ts: number | null | undefined): string {
  if (!ts) return "-";
  const ms = ts < 1e12 ? ts * 1000 : ts;
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function roleLabel(roles: string[]): string {
  if (roles.includes("admin")) return "Admin";
  if (roles.includes("editor")) return "Editor";
  return "Member";
}

function statusTone(status: string): "ok" | "warn" | "neutral" | "danger" {
  if (status === "active" || status === "observed_active") return "ok";
  if (status === "suspended" || status === "blocked" || status === "deny" || status === "denied")
    return "danger";
  if (
    status === "inactive" ||
    status === "token_issued" ||
    status === "unidentified" ||
    status === "observed_idle"
  )
    return "warn";
  return "neutral";
}

function statusLabel(status: string): string {
  switch (status) {
    case "observed_active":
      return "Active";
    case "observed_idle":
      return "Idle";
    case "token_issued":
      return "Token only";
    case "unidentified":
      return "Unidentified";
    case "not_seen":
      return "Not seen";
    default:
      return status;
  }
}

function isBlocked(verdict?: string | null) {
  return verdict === "blocked" || verdict === "deny" || verdict === "denied";
}

function isAllowed(verdict?: string | null) {
  return verdict === "allow" || verdict === "allowed" || verdict === "ok";
}

export default function ConnectPage() {
  const [data, setData] = useState<Governance | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");
  const [alertFilter, setAlertFilter] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [setupOpen, setSetupOpen] = useState(false);
  const [client, setClient] = useState<(typeof SETUP_TARGETS)[number]["id"]>("cursor");
  const [result, setResult] = useState<{
    consent: string;
    snippet: unknown;
    prompt?: string;
    token: string;
    watch_id?: string;
  } | null>(null);
  const [listenState, setListenState] = useState<"idle" | "waiting" | "seen">("idle");

  const load = useCallback(async () => {
    const res = await api<Governance>("/governance");
    setData(res);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        await load();
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Could not load governance");
      } finally {
        if (!cancelled) setLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [load]);

  useEffect(() => {
    if (!result?.watch_id || listenState !== "waiting") return;
    let cancelled = false;
    const watchId = result.watch_id;
    const tick = async () => {
      try {
        const st = await api<{ seen?: boolean }>(
          `/connect/status?watch_id=${encodeURIComponent(watchId)}`,
        );
        if (cancelled) return;
        if (st.seen) {
          setListenState("seen");
          await load();
        }
      } catch {
        /* ignore */
      }
    };
    tick();
    const id = window.setInterval(tick, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [result?.watch_id, listenState, load]);

  const selected = useMemo(
    () => data?.users.find((u) => u.id === selectedId) || null,
    [data, selectedId],
  );

  const filteredUsers = useMemo(() => {
    if (!data) return [];
    let list = data.users;
    if (alertFilter === "no_groups") {
      list = list.filter(
        (u) => !u.groups.length && !u.admin_bypasses_groups && !u.suspended,
      );
    } else if (alertFilter === "suspended") {
      list = list.filter((u) => u.suspended);
    } else if (alertFilter === "unidentified") {
      list = list.filter((u) => u.unidentified_tokens > 0 || u.clients.some((c) => c.id === "unidentified"));
    }
    const q = filter.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (u) =>
        (u.email || "").toLowerCase().includes(q) ||
        (u.display_name || "").toLowerCase().includes(q) ||
        u.groups.some((g) => g.toLowerCase().includes(q)) ||
        u.ai_clients.some((c) => c.toLowerCase().includes(q)),
    );
  }, [data, filter, alertFilter]);

  async function generateSetup() {
    setBusy(true);
    setError(null);
    try {
      const res = await api<{
        consent: string;
        snippet: unknown;
        prompt?: string;
        token: string;
        watch_id?: string;
      }>("/connect", {
        method: "POST",
        body: JSON.stringify({ client }),
      });
      setResult(res);
      setListenState("waiting");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Setup failed");
    } finally {
      setBusy(false);
    }
  }

  async function revokeToken(tokenId: string) {
    if (!confirm("Revoke this token? The AI client will need a new setup.")) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/governance/connections/${encodeURIComponent(tokenId)}`, { method: "DELETE" });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not revoke token");
    } finally {
      setBusy(false);
    }
  }

  async function setSuspended(userId: string, suspended: boolean) {
    setBusy(true);
    setError(null);
    try {
      await api(`/people/${encodeURIComponent(userId)}`, {
        method: "PATCH",
        body: JSON.stringify({ suspended }),
      });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update user");
    } finally {
      setBusy(false);
    }
  }

  const ov = data?.overview;

  return (
    <Shell>
      <PageHeader
        title="AI Governance"
        subtitle="Monitor users, AI clients, access and activity across your workspace."
        actions={
          <Button
            type="button"
            onClick={() => {
              setResult(null);
              setListenState("idle");
              setSetupOpen(true);
            }}
          >
            Connect an AI client
          </Button>
        }
      />

      {!loaded ? (
        <p className="muted">Loading governance…</p>
      ) : !data || !ov ? (
        <EmptyState title="Could not load governance" body={error || "Try again."} />
      ) : (
        <div className="gov">
          {/* Metrics - flat strip, precise labels */}
          <section className="gov-metrics" aria-label="Workspace metrics">
            <div className="gov-metric" title={data.metric_definitions.users || "Workspace members"}>
              <span className="gov-metric-label">Users</span>
              <span className="gov-metric-value">{ov.users}</span>
              <span className="gov-metric-hint">{ov.active_users} active · 7d</span>
            </div>
            <div
              className="gov-metric"
              title={data.metric_definitions.observed_active_clients}
            >
              <span className="gov-metric-label">Active clients</span>
              <span className="gov-metric-value">{ov.observed_active_clients}</span>
              <span className="gov-metric-hint">observed · 7d</span>
            </div>
            <div className="gov-metric" title={data.metric_definitions.queries_week}>
              <span className="gov-metric-label">Queries</span>
              <span className="gov-metric-value">{ov.queries_week}</span>
              <span className="gov-metric-hint">
                {ov.allowed_week} allowed · {ov.blocked_week} blocked
              </span>
            </div>
            <div className="gov-metric" title={data.metric_definitions.issued_tokens}>
              <span className="gov-metric-label">Issued tokens</span>
              <span className="gov-metric-value">{ov.issued_tokens}</span>
              <span className="gov-metric-hint">
                {ov.labeled_tokens} labeled · {ov.unidentified_tokens} unidentified
              </span>
            </div>
            <div
              className="gov-metric"
              title={data.metric_definitions.unidentified_queries_week}
            >
              <span className="gov-metric-label">Unidentified traffic</span>
              <span className="gov-metric-value">{ov.unidentified_queries_week}</span>
              <span className="gov-metric-hint">queries · 7d</span>
            </div>
          </section>

          {/* Alerts - compact actionable row */}
          <section className="gov-alerts-bar" aria-label="Governance alerts">
            <button
              type="button"
              className={`gov-alert-chip${alertFilter === "unidentified" ? " on" : ""}`}
              onClick={() =>
                setAlertFilter((v) => (v === "unidentified" ? null : "unidentified"))
              }
            >
              Unidentified tokens <strong>{data.alerts.unidentified_tokens}</strong>
            </button>
            <button
              type="button"
              className={`gov-alert-chip${alertFilter === "no_groups" ? " on" : ""}`}
              onClick={() => setAlertFilter((v) => (v === "no_groups" ? null : "no_groups"))}
            >
              Users without groups{" "}
              <strong>{data.alerts.users_without_groups.length}</strong>
            </button>
            <button
              type="button"
              className={`gov-alert-chip${alertFilter === "suspended" ? " on" : ""}`}
              onClick={() => setAlertFilter((v) => (v === "suspended" ? null : "suspended"))}
            >
              Suspended <strong>{data.alerts.suspended_users}</strong>
            </button>
            <span className="gov-alert-chip static">
              Blocked queries (7d) <strong>{data.alerts.blocked_queries_week}</strong>
            </span>
            {alertFilter ? (
              <button type="button" className="gov-alert-clear" onClick={() => setAlertFilter(null)}>
                Clear filter
              </button>
            ) : null}
          </section>

          {/* Unified users table */}
          <section className="gov-section" aria-label="Workspace connections">
            <div className="gov-section-head">
              <div>
                <h2>Workspace connections</h2>
                <p className="muted">All users and their AI clients in one view.</p>
              </div>
              <input
                className="gov-filter"
                placeholder="Filter users, groups, clients…"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                aria-label="Filter users"
              />
            </div>

            {filteredUsers.length === 0 ? (
              <p className="muted gov-empty">No users match this filter.</p>
            ) : (
              <div className="gov-table-wrap">
                <table className="gov-table">
                  <thead>
                    <tr>
                      <th />
                      <th>User</th>
                      <th>Role</th>
                      <th>Groups</th>
                      <th>AI clients</th>
                      <th>Last activity</th>
                      <th>Last question</th>
                      <th>Queries 7d</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredUsers.map((u) => {
                      const open = Boolean(expanded[u.id]);
                      return (
                        <Fragment key={u.id}>
                          <tr className={selectedId === u.id ? "is-selected" : undefined}>
                            <td>
                              <button
                                type="button"
                                className="gov-expand"
                                aria-expanded={open}
                                aria-label={open ? "Collapse" : "Expand connections"}
                                onClick={() =>
                                  setExpanded((prev) => ({ ...prev, [u.id]: !prev[u.id] }))
                                }
                              >
                                {open ? "−" : "+"}
                              </button>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="gov-user-link"
                                onClick={() => setSelectedId(u.id)}
                              >
                                <strong>
                                  {u.display_name || u.email || u.id}
                                  {u.is_you ? " (You)" : ""}
                                </strong>
                                <span className="muted mono">{u.email}</span>
                              </button>
                            </td>
                            <td>{roleLabel(u.roles)}</td>
                            <td className="mono">{u.groups.length ? u.groups.join(", ") : "-"}</td>
                            <td>
                              {u.ai_clients.length ? u.ai_clients.join(", ") : "-"}
                              {u.unidentified_tokens > 0 ? (
                                <span className="muted">
                                  {" "}
                                  · {u.unidentified_tokens} unidentified token
                                  {u.unidentified_tokens === 1 ? "" : "s"}
                                </span>
                              ) : null}
                            </td>
                            <td className="mono">{formatWhen(u.last_activity_at)}</td>
                            <td className="gov-intent">{u.last_intent || "-"}</td>
                            <td>
                              {u.queries_week}
                              <span className="muted">
                                {" "}
                                · {u.allowed_week}/{u.blocked_week}
                              </span>
                            </td>
                            <td>
                              <Badge tone={statusTone(u.status)}>{u.status}</Badge>
                            </td>
                          </tr>
                          {open ? (
                            <tr className="gov-expand-row">
                              <td />
                              <td colSpan={8}>
                                <table className="gov-subtable">
                                  <thead>
                                    <tr>
                                      <th>Client</th>
                                      <th>Tokens</th>
                                      <th>Status</th>
                                      <th>Last activity</th>
                                      <th>Last question</th>
                                      <th>Queries 7d</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {u.clients.map((c) => (
                                      <tr key={c.id}>
                                        <td>{c.label}</td>
                                        <td className="mono">{c.issued_tokens}</td>
                                        <td>
                                          <Badge tone={statusTone(c.status)}>
                                            {statusLabel(c.status)}
                                          </Badge>
                                        </td>
                                        <td className="mono">
                                          {formatWhen(c.last_activity_at)}
                                        </td>
                                        <td className="gov-intent">{c.last_intent || "-"}</td>
                                        <td>{c.queries_week}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                                <button
                                  type="button"
                                  className="gov-inline-link"
                                  onClick={() => setSelectedId(u.id)}
                                >
                                  Open user detail →
                                </button>
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Client snapshot - compact, not a duplicate tab */}
          <section className="gov-section" aria-label="AI clients">
            <div className="gov-section-head">
              <div>
                <h2>AI clients</h2>
                <p className="muted">
                  Token setup vs observed traffic - not local install detection.
                </p>
              </div>
            </div>
            <div className="gov-table-wrap">
              <table className="gov-table">
                <thead>
                  <tr>
                    <th>Client</th>
                    <th>Status</th>
                    <th>Issued tokens</th>
                    <th>Users</th>
                    <th>Last activity</th>
                    <th>Last question</th>
                  </tr>
                </thead>
                <tbody>
                  {data.clients.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <strong>{c.label}</strong>
                      </td>
                      <td>
                        <Badge tone={statusTone(c.status)}>{statusLabel(c.status)}</Badge>
                      </td>
                      <td className="mono">{c.issued_tokens}</td>
                      <td>{c.users}</td>
                      <td className="mono">{formatWhen(c.last_activity_at)}</td>
                      <td className="gov-intent">{c.last_intent || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Recent activity */}
          <section className="gov-section" aria-label="Recent AI activity">
            <div className="gov-section-head">
              <div>
                <h2>
                  {data.activity_scope === "self" ? "Your recent activity" : "Recent activity"}
                </h2>
                <p className="muted">
                  {data.activity_scope === "self"
                    ? "Your AI / MCP and Playground queries."
                    : "AI / MCP queries across the workspace."}
                </p>
              </div>
              <Link href="/audit" className="gov-inline-link">
                View all
              </Link>
            </div>
            {data.recent_activity.length === 0 ? (
              <p className="muted gov-empty">No AI query activity yet.</p>
            ) : (
              <div className="gov-table-wrap">
                <table className="gov-table">
                  <thead>
                    <tr>
                      <th>User</th>
                      <th>Client</th>
                      <th>Question</th>
                      <th>Result</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_activity.slice(0, 20).map((ev, i) => (
                      <tr key={`${ev.ts}-${i}`}>
                        <td>
                          <button
                            type="button"
                            className="gov-user-link"
                            onClick={() => ev.user_id && setSelectedId(ev.user_id)}
                          >
                            {ev.user_name || ev.user_email || ev.user_id || "-"}
                          </button>
                        </td>
                        <td>{ev.client_label || ev.client || "-"}</td>
                        <td className="gov-intent">
                          {ev.intent || "Query"}
                          {isBlocked(ev.verdict) && ev.reason ? (
                            <span className="muted"> · {ev.reason}</span>
                          ) : null}
                        </td>
                        <td>
                          <Badge
                            tone={
                              isBlocked(ev.verdict)
                                ? "danger"
                                : isAllowed(ev.verdict)
                                  ? "ok"
                                  : "neutral"
                            }
                          >
                            {isBlocked(ev.verdict)
                              ? "Blocked"
                              : isAllowed(ev.verdict)
                                ? "Allowed"
                                : ev.verdict || "-"}
                          </Badge>
                        </td>
                        <td className="mono">{formatWhen(ev.ts ?? null)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <p className="gov-footnote muted">{data.capabilities.notes.join(" ")}</p>
          {error ? <p className="danger">{error}</p> : null}
        </div>
      )}

      {/* User detail drawer */}
      {selected ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--end"
            role="presentation"
            onClick={() => setSelectedId(null)}
          >
            <aside
              className="overlay-drawer gov-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="User governance detail"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <strong>
                    {selected.display_name || selected.email}
                    {selected.is_you ? " (You)" : ""}
                  </strong>
                  <p className="muted">
                    {selected.email} · {roleLabel(selected.roles)}
                  </p>
                </div>
                <button type="button" className="btn btn-ghost" onClick={() => setSelectedId(null)}>
                  Close
                </button>
              </header>

              <div className="gov-drawer-body">
                <div className="gov-drawer-status">
                  <Badge tone={statusTone(selected.status)}>{selected.status}</Badge>
                  {selected.admin_bypasses_groups ? (
                    <span className="muted">Admin bypasses group matrix</span>
                  ) : null}
                </div>

                <section>
                  <h3>AI clients</h3>
                  {selected.clients.length === 0 ? (
                    <p className="muted">No tokens or observed AI traffic.</p>
                  ) : (
                    <ul className="gov-drawer-list">
                      {selected.clients.map((c) => (
                        <li key={c.id}>
                          <div>
                            <strong>{c.label}</strong>
                            <span className="muted">
                              {" "}
                              · {c.issued_tokens} token{c.issued_tokens === 1 ? "" : "s"} ·{" "}
                              {statusLabel(c.status)}
                            </span>
                            <div className="muted mono">{formatWhen(c.last_activity_at)}</div>
                            <div className="gov-intent">{c.last_intent || "No question yet"}</div>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section>
                  <h3>Tokens</h3>
                  {selected.tokens.length === 0 ? (
                    <p className="muted">No issued tokens.</p>
                  ) : (
                    <ul className="gov-drawer-list">
                      {selected.tokens.map((t) => (
                        <li key={t.id}>
                          <div>
                            <span className="mono">
                              {t.client || "unidentified"} · {t.id.slice(0, 10)}…
                            </span>
                            <div className="muted">{formatWhen(t.created_at)}</div>
                          </div>
                          <Button
                            type="button"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => revokeToken(t.id)}
                          >
                            Revoke
                          </Button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section>
                  <h3>Effective data access</h3>
                  <p className="muted" style={{ margin: "0 0 0.5rem" }}>
                    Groups:{" "}
                    <span className="mono">
                      {selected.groups.length ? selected.groups.join(", ") : "none"}
                    </span>
                    {" · "}
                    {selected.tables_count} table{selected.tables_count === 1 ? "" : "s"}
                  </p>
                  {selected.accessible_tables.length === 0 ? (
                    <p className="muted">No tables accessible via current groups.</p>
                  ) : (
                    <ul className="gov-drawer-list compact">
                      {selected.accessible_tables.map((t) => (
                        <li key={t.table}>
                          <span className="mono">{t.table}</span>
                          <span className="muted">{t.mode}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <Link href={`/tables?group=${encodeURIComponent(selected.groups[0] || "")}`} className="gov-inline-link">
                    Manage data groups
                  </Link>
                </section>

                <section>
                  <h3>Activity (7 days)</h3>
                  <p style={{ margin: 0 }}>
                    <strong>{selected.queries_week}</strong> queries · {selected.allowed_week}{" "}
                    allowed · {selected.blocked_week} blocked
                  </p>
                  {selected.recent_activity.length ? (
                    <ul className="gov-drawer-list compact" style={{ marginTop: "0.75rem" }}>
                      {selected.recent_activity.slice(0, 12).map((ev, i) => (
                        <li key={`${ev.ts}-${i}`}>
                          <div>
                            <Badge
                              tone={
                                isBlocked(ev.verdict)
                                  ? "danger"
                                  : isAllowed(ev.verdict)
                                    ? "ok"
                                    : "neutral"
                              }
                            >
                              {isBlocked(ev.verdict) ? "Blocked" : "Allowed"}
                            </Badge>{" "}
                            <span className="gov-intent">{ev.intent || "Query"}</span>
                            <div className="muted">
                              {ev.client_label || ev.client} · {formatWhen(ev.ts ?? null)}
                              {ev.reason ? ` · ${ev.reason}` : ""}
                            </div>
                          </div>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </section>

                <section className="gov-drawer-actions">
                  <h3>Admin controls</h3>
                  <div className="gov-action-row">
                    <Link href="/people" className="gov-inline-link">
                      Manage role & groups
                    </Link>
                    {selected.suspended ? (
                      <Button
                        type="button"
                        disabled={busy}
                        onClick={() => setSuspended(selected.id, false)}
                      >
                        Reinstate user
                      </Button>
                    ) : (
                      <Button
                        type="button"
                        variant="ghost"
                        disabled={busy || selected.roles.includes("admin")}
                        onClick={() => setSuspended(selected.id, true)}
                      >
                        Suspend user
                      </Button>
                    )}
                  </div>
                </section>
              </div>
            </aside>
          </div>
        </OverlayPortal>
      ) : null}

      {/* Setup modal */}
      {setupOpen ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--center"
            role="presentation"
            onClick={() => !busy && setSetupOpen(false)}
          >
            <div
              className="overlay-panel"
              role="dialog"
              aria-modal="true"
              aria-label="Connect AI client"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <strong>Connect an AI client</strong>
                  <p className="muted">
                    Issues a Facet token labeled for that client. This does not detect a local
                    install.
                  </p>
                </div>
                <button type="button" className="btn btn-ghost" onClick={() => setSetupOpen(false)}>
                  Close
                </button>
              </header>
              <div className="gov-setup-body">
                <div className="ai-setup-chips" role="radiogroup" aria-label="AI client">
                  {SETUP_TARGETS.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      role="radio"
                      aria-checked={client === t.id}
                      className={`ai-setup-chip${client === t.id ? " active" : ""}`}
                      onClick={() => setClient(t.id)}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
                <Button type="button" disabled={busy} onClick={generateSetup}>
                  Generate setup token
                </Button>
                {result ? (
                  <>
                    <p className="muted">{result.consent}</p>
                    <pre className="gov-snippet">
                      {typeof result.snippet === "string"
                        ? result.snippet
                        : JSON.stringify(result.snippet, null, 2)}
                    </pre>
                    {result.prompt ? <pre className="gov-snippet">{result.prompt}</pre> : null}
                    <p className="muted">
                      Gateway listen:{" "}
                      {listenState === "seen"
                        ? "Contacted"
                        : listenState === "waiting"
                          ? "Waiting…"
                          : "Idle"}
                    </p>
                  </>
                ) : null}
              </div>
            </div>
          </div>
        </OverlayPortal>
      ) : null}
    </Shell>
  );
}
