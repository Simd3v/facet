"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, EmptyState, PageHeader, ProgressBar, Skeleton, Stat } from "@facet/ui";
import { ConnectAiSetup } from "../../components/ConnectAiSetup";
import { OverlayPortal } from "../../components/OverlayPortal";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";
import { hydrateOnboarding, isOnboarded } from "../../lib/onboarding";

type Health = { status: string; postgres?: boolean | null };
type ColumnRow = { column: string; access?: string };
type TableRow = {
  schema_name: string;
  table: string;
  exposed: boolean;
  in_catalog?: boolean;
  columns?: ColumnRow[];
};
type Event = {
  ts?: number | string;
  verdict?: string;
  intent?: string;
  principal_email?: string;
  client?: string;
  original_sql?: string;
  rewritten_sql?: string;
  reason?: string;
  row_count?: number;
};
type Attention = { table?: string; reason?: string };
type Person = { email?: string };

const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

function eventTime(ev: Event): number | null {
  if (typeof ev.ts === "number") return ev.ts * (ev.ts < 1e12 ? 1000 : 1);
  if (typeof ev.ts === "string") {
    const n = Number(ev.ts);
    if (!Number.isNaN(n)) return n * (n < 1e12 ? 1000 : 1);
    const parsed = Date.parse(ev.ts);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

function formatWhen(ev: Event): string {
  const ms = eventTime(ev);
  if (!ms) return "";
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatClock(ev: Event): string {
  const ms = eventTime(ev);
  if (!ms) return "-";
  return new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function clientLabel(client?: string): string {
  if (!client || client === "local") return "Facet UI";
  if (client === "pat") return "AI client";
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

function tablesTouched(sql?: string): string[] {
  if (!sql) return [];
  const found = new Set<string>();
  const re = /\b(?:from|join)\s+([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)?)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(sql))) found.add(m[1]);
  return [...found].slice(0, 8);
}

export default function HomePage() {
  const [loading, setLoading] = useState(true);
  const [health, setHealth] = useState<Health | null>(null);
  const [tables, setTables] = useState<TableRow[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [attention, setAttention] = useState<Attention[]>([]);
  const [peopleCount, setPeopleCount] = useState(0);
  const [dbSync, setDbSync] = useState<{
    sync_status?: string;
    last_sync_at?: number | null;
    healthy?: boolean;
    dsn_configured?: boolean;
  } | null>(null);
  const [aiClientStats, setAiClientStats] = useState({ active: 0, setup: 0, contacted: 0 });
  const [connectOpen, setConnectOpen] = useState(false);
  const [soleSetupClient, setSoleSetupClient] = useState<string | null>(null);
  const [me, setMe] = useState<{ email?: string; plain?: string; roles?: string[] } | null>(null);
  const [showSetup, setShowSetup] = useState(false);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);

  useEffect(() => {
    void hydrateOnboarding().then((state) => {
      setShowSetup(!(state.done || isOnboarded()));
    });
    Promise.all([
      api<Health>("/health"),
      api<{ tables: TableRow[] }>("/tables").catch(() => ({ tables: [] as TableRow[] })),
      api<{ events: Event[] }>("/audit").catch(() => ({ events: [] as Event[] })),
      api<{ events: Event[] }>("/activity").catch(() => ({ events: [] as Event[] })),
      api<{ needs_attention: Attention[] }>("/catalog").catch(() => ({
        needs_attention: [] as Attention[],
      })),
      api<{ people?: Person[]; count?: number }>("/people").catch(
        (): { people?: Person[]; count?: number } => ({ count: 0 }),
      ),
      api<{
        principal?: { email?: string; roles?: string[] };
        access_summary?: { plain?: string };
      }>("/me").catch(
        (): {
          principal?: { email?: string; roles?: string[] };
          access_summary?: { plain?: string };
        } => ({}),
      ),
      api<{
        sync_status?: string;
        last_sync_at?: number | null;
        healthy?: boolean;
        dsn_configured?: boolean;
      }>("/connections/status").catch(() => null),
      api<{ clients: { id: string; status: string; status_label?: string }[] }>(
        "/connect/clients",
      ).catch(() => ({
        clients: [],
      })),
    ])
      .then(([h, t, auditRes, activityRes, c, p, m, conn, clients]) => {
        setHealth(h);
        setTables(t.tables || []);
        const roles = m.principal?.roles || [];
        const workspaceAdmin = roles.includes("admin");
        setEvents(workspaceAdmin ? auditRes.events || [] : activityRes.events || []);
        setAttention((c.needs_attention || []).filter((i) => i.reason && i.reason !== "OK"));
        setPeopleCount(p.count ?? p.people?.length ?? 0);
        setMe({
          email: m.principal?.email,
          plain: m.access_summary?.plain,
          roles,
        });
        if (conn) setDbSync(conn);
        const list = clients.clients || [];
        setAiClientStats({
          active: list.filter((x) => x.status === "active").length,
          setup: list.filter((x) => x.status !== "not_set_up").length,
          contacted: list.filter(
            (x) => x.status === "active" || x.status === "gateway_contacted",
          ).length,
        });
        const setupOnly = list.filter((x) => x.status !== "not_set_up");
        setSoleSetupClient(setupOnly.length === 1 ? setupOnly[0].id : null);
      })
      .finally(() => setLoading(false));
  }, []);

  const isWorkspaceAdmin = Boolean(me?.roles?.includes("admin"));
  const isAdmin = Boolean(me?.roles?.includes("admin") || me?.roles?.includes("editor"));
  // Prefer /connections/status, which reflects the saved login.
  const databaseLinked = Boolean(dbSync?.dsn_configured ?? health?.postgres);
  const exposed = tables.filter((t) => t.in_catalog ?? t.exposed);

  const colStats = useMemo(() => {
    let visible = 0;
    let masked = 0;
    let hidden = 0;
    for (const t of exposed) {
      for (const c of t.columns || []) {
        if (c.access === "masked") masked += 1;
        else if (c.access === "hidden") hidden += 1;
        else visible += 1;
      }
    }
    return { visible, masked, hidden };
  }, [exposed]);

  const weekEvents = useMemo(() => {
    const cutoff = Date.now() - WEEK_MS;
    const dated = events.filter((ev) => {
      const ms = eventTime(ev);
      return ms == null || ms >= cutoff;
    });
    return dated.length ? dated : events;
  }, [events]);

  const allowedWeek = weekEvents.filter((e) => isAllowed(e.verdict)).length;
  const blockedWeek = weekEvents.filter((e) => isBlocked(e.verdict)).length;
  const activeClients = Math.max(
    aiClientStats.active,
    (() => {
      const keys = new Set<string>();
      for (const ev of weekEvents) {
        const c = ev.client;
        if (c && c !== "local" && c !== "stdio") keys.add(c === "pat" ? `pat:${ev.principal_email}` : c);
      }
      return keys.size;
    })(),
  );

  /** Group identical questions to reduce log noise on the cockpit. */
  const recentFeed = useMemo(() => {
    const rows: { event: Event; count: number }[] = [];
    const index = new Map<string, number>();
    for (const ev of weekEvents) {
      const key = [
        ev.verdict || "",
        ev.intent || "",
        ev.original_sql || "",
        ev.client || "",
        ev.principal_email || "",
      ].join("\u0001");
      const at = index.get(key);
      if (at == null) {
        if (rows.length >= 12) continue;
        index.set(key, rows.length);
        rows.push({ event: ev, count: 1 });
      } else {
        rows[at].count += 1;
      }
    }
    return rows;
  }, [weekEvents]);

  const selected =
    selectedIndex != null && selectedIndex >= 0 && selectedIndex < recentFeed.length
      ? recentFeed[selectedIndex].event
      : null;
  const canPrev = selectedIndex != null && selectedIndex > 0;
  const canNext = selectedIndex != null && selectedIndex < recentFeed.length - 1;

  useEffect(() => {
    if (selectedIndex == null) return;
    if (selectedIndex >= recentFeed.length) {
      setSelectedIndex(recentFeed.length ? recentFeed.length - 1 : null);
    }
  }, [selectedIndex, recentFeed.length]);

  useEffect(() => {
    if (selectedIndex == null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSelectedIndex(null);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((i) => (i != null && i > 0 ? i - 1 : i));
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((i) =>
          i != null && i < recentFeed.length - 1 ? i + 1 : i,
        );
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedIndex, recentFeed.length]);

  const checklist = useMemo(
    () => [
      { id: "api", done: health?.status === "ok", label: "API reachable", href: "/connections" },
      { id: "pg", done: databaseLinked, label: "Database linked", href: "/connections" },
      { id: "expose", done: exposed.length > 0, label: "Data shared with AI", href: "/tables" },
      {
        id: "agent",
        done: events.length > 0 || aiClientStats.contacted > 0,
        label: "First AI question recorded",
        href: "/connect",
      },
    ],
    [health?.status, databaseLinked, exposed.length, events.length, aiClientStats.contacted],
  );
  const doneCount = checklist.filter((c) => c.done).length;
  const showSetupPanel = showSetup || doneCount < checklist.length;

  const attentionItems = [
    ...(blockedWeek
      ? [
          {
            label: `${blockedWeek} blocked questions this week`,
            href: isWorkspaceAdmin ? "/audit" : "/activity",
            action: "Review",
          },
        ]
      : []),
    ...(!databaseLinked
      ? [{ label: "No database linked", href: "/connections", action: "Connect" }]
      : []),
    ...(databaseLinked && dbSync?.sync_status === "never_synced"
      ? [
          {
            label: "Native policies never synchronized",
            href: "/connections",
            action: "Synchronize policies",
          },
        ]
      : []),
    ...(exposed.length === 0 && databaseLinked
      ? [
          {
            label: "No tables shared with data groups yet",
            href: "/tables",
            action: "Configure",
          },
        ]
      : []),
    ...attention.slice(0, 3).map((item) => ({
      label: `${item.table}: ${item.reason}`,
      href: "/tables",
      action: "Fix",
    })),
  ];

  return (
    <Shell>
      <PageHeader
        title="Overview"
        subtitle="Govern who can access what, connect your database and AI clients, observe what agents do."
        actions={
          isAdmin ? (
            <div className="row">
              {isWorkspaceAdmin ? (
                <Link href="/people">
                  <Button type="button" variant="ghost">
                    Invite a teammate
                  </Button>
                </Link>
              ) : null}
              <Button
                type="button"
                variant={connectOpen ? "ghost" : undefined}
                onClick={() => setConnectOpen((v) => !v)}
              >
                {connectOpen ? "Hide connect" : "Connect an AI client"}
              </Button>
            </div>
          ) : null
        }
      />

      {showSetup && isWorkspaceAdmin ? (
        <div className="callout callout-accent">
          <div>
            <strong>Finish workspace setup</strong>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              Connect Postgres, choose what to share, then try a first AI question.
            </p>
          </div>
          <Link href={"/onboarding"}>
            <Button type="button">Continue onboarding</Button>
          </Link>
        </div>
      ) : null}

      {connectOpen && isAdmin ? (
        <section className="panel stack ov-span-12" id="connect-ai">
          <ConnectAiSetup />
        </section>
      ) : null}

      {loading ? (
        <div className="panel">
          <Skeleton rows={5} />
        </div>
      ) : !isAdmin ? (
        <div className="ov">
          {connectOpen ? (
            <section className="panel stack ov-span-12" id="connect-ai">
              <ConnectAiSetup title="Connect your AI client" />
              <div className="row">
                <Button type="button" variant="ghost" onClick={() => setConnectOpen(false)}>
                  Back to Overview
                </Button>
              </div>
            </section>
          ) : (
            <>
              <section className="panel stack ov-span-8">
                <strong>Your access</strong>
                <p className="muted" style={{ margin: 0 }}>
                  {me?.plain || "Ask your admin which tables you can use."}
                </p>
                <div className="row">
                  <Button type="button" onClick={() => setConnectOpen(true)}>
                    Connect your AI client
                  </Button>
                  <Link href="/playground">
                    <Button type="button" variant="ghost">
                      Open playground
                    </Button>
                  </Link>
                </div>
              </section>
              <section className="panel stack ov-span-4">
                <strong>Shared with AI</strong>
                <div className="stat-value" style={{ margin: 0 }}>
                  {exposed.length}
                </div>
                <p className="muted" style={{ margin: 0 }}>
                  tables available through Facet
                </p>
              </section>
            </>
          )}
        </div>
      ) : (
        <div className="ov">
          <div className="ov-kpis">
            <Stat
              label="Team members"
              value={peopleCount}
              hint="People with a Facet login"
              tone={peopleCount > 0 ? "ok" : "warn"}
            />
            <Stat
              label="Database"
              value={databaseLinked ? "Linked" : "Not linked"}
              hint={
                databaseLinked
                  ? dbSync?.sync_status === "up_to_date"
                    ? "Postgres linked · policies synced"
                    : "Postgres linked · sync pending"
                  : "Link Postgres to govern AI queries"
              }
              tone={databaseLinked ? "ok" : "warn"}
            />
            <Stat
              label="Shared tables"
              value={exposed.length}
              hint={`Column rules: ${colStats.visible} allow · ${colStats.masked} mask · ${colStats.hidden} hide`}
              tone={exposed.length > 0 ? "ok" : "neutral"}
            />
            <Stat
              label="AI activity"
              value={weekEvents.length || aiClientStats.contacted}
              hint={
                weekEvents.length
                  ? `${allowedWeek} allowed · ${blockedWeek} blocked this week`
                  : aiClientStats.contacted
                    ? "AI client contacted the gateway"
                    : "No audited AI queries this week"
              }
              tone={
                blockedWeek
                  ? "warn"
                  : weekEvents.length || aiClientStats.contacted
                    ? "ok"
                    : "neutral"
              }
            />
          </div>

          {showSetupPanel ? (
            <>
              <section className="panel stack ov-span-5">
                <div className="panel-head">
                  <strong>Setup progress</strong>
                  <span className="muted mono">
                    {doneCount}/{checklist.length}
                  </span>
                </div>
                <ProgressBar
                  value={doneCount}
                  max={checklist.length}
                  label={`${Math.round((doneCount / Math.max(checklist.length, 1)) * 100)}% ready`}
                />
                <ul className="checklist">
                  {checklist.map((step) => (
                    <li key={step.id} className={step.done ? "done" : ""}>
                      <span className="check-mark" aria-hidden>
                        {step.done ? "✓" : ""}
                      </span>
                      <Link href={step.href}>{step.label}</Link>
                    </li>
                  ))}
                </ul>
              </section>
              <section className="panel stack ov-span-7">
                <div className="panel-head">
                  <strong>Quick actions</strong>
                </div>
                <ul className="ov-links">
                  {isWorkspaceAdmin ? (
                    <li>
                      <Link href="/people">Invite a teammate</Link>
                      <span className="muted">Give someone workspace access</span>
                    </li>
                  ) : null}
                  {isWorkspaceAdmin ? (
                    <li>
                      <Link href="/connect">AI Governance</Link>
                      <span className="muted">Users, clients and workspace activity</span>
                    </li>
                  ) : (
                    <li>
                      <Link href="/settings#connect-ai">Connect your AI client</Link>
                      <span className="muted">Claude Code, Cursor, Desktop</span>
                    </li>
                  )}
                  <li>
                    <Link href="/tables">Manage data permissions</Link>
                    <span className="muted">Tables, masks, and exclusions</span>
                  </li>
                  <li>
                    <Link href="/catalog">Document the catalog</Link>
                    <span className="muted">Business meaning for AI agents</span>
                  </li>
                </ul>
              </section>
            </>
          ) : (
            <>
              <section className="panel stack ov-span-4">
                <div className="panel-head">
                  <strong>Workspace health</strong>
                  <span className="muted ov-date">
                    {new Date().toLocaleDateString(undefined, {
                      month: "short",
                      day: "numeric",
                      year: "numeric",
                    })}
                  </span>
                </div>
                <ul className="ov-health">
                  <li>
                    <span>Database</span>
                    <Badge tone={databaseLinked ? "ok" : "warn"}>
                      {databaseLinked ? "Connected" : "Missing"}
                    </Badge>
                  </li>
                  <li>
                    <span>AI clients</span>
                    <Badge tone={activeClients ? "ok" : "neutral"}>
                      {activeClients ? `${activeClients} active` : "Idle"}
                    </Badge>
                  </li>
                  <li>
                    <span>Policy sync</span>
                    <Badge
                      tone={
                        dbSync?.sync_status === "up_to_date"
                          ? "ok"
                          : databaseLinked
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {dbSync?.sync_status === "up_to_date"
                        ? "Up to date"
                        : databaseLinked
                          ? "Needs sync"
                          : "n/a"}
                    </Badge>
                  </li>
                  <li>
                    <span>Blocked queries</span>
                    <Badge tone={blockedWeek ? "warn" : "ok"}>
                      {blockedWeek ? `${blockedWeek} this week` : "None"}
                    </Badge>
                  </li>
                </ul>
              </section>

              <section className="panel stack ov-span-5">
                <div className="panel-head">
                  <strong>Needs attention</strong>
                </div>
                {attentionItems.length ? (
                  <ul className="ov-links">
                    {attentionItems.map((item, i) => (
                      <li key={i}>
                        <span>{item.label}</span>
                        <Link href={item.href}>{item.action}</Link>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted" style={{ margin: 0 }}>
                    Nothing urgent. Blocked queries and catalog gaps will appear here.
                  </p>
                )}
              </section>

              <section className="panel stack ov-span-3">
                <div className="panel-head">
                  <strong>Quick actions</strong>
                </div>
                <ul className="ov-links ov-links-compact">
                  {isWorkspaceAdmin ? (
                    <li>
                      <Link href="/people">Invite a teammate</Link>
                    </li>
                  ) : null}
                  {isWorkspaceAdmin ? (
                    <li>
                      <Link href="/connect">AI Governance</Link>
                    </li>
                  ) : (
                    <li>
                      <Link href="/settings#connect-ai">Connect your AI client</Link>
                    </li>
                  )}
                  <li>
                    <Link href="/tables">Manage data permissions</Link>
                  </li>
                  <li>
                    <Link href="/catalog">Document the catalog</Link>
                  </li>
                </ul>
              </section>
            </>
          )}

          <section className="panel stack ov-span-12">
            <div className="panel-head">
              <strong>
                {isWorkspaceAdmin ? "Recent AI activity" : "Your recent AI activity"}
              </strong>
              <Link
                href={isWorkspaceAdmin ? "/audit" : "/activity"}
                className="muted ov-viewall"
              >
                View all
              </Link>
            </div>
            {recentFeed.length === 0 ? (
              <EmptyState
                title="No questions yet"
                body={
                  isWorkspaceAdmin
                    ? "When someone asks an AI client via Facet, activity appears here."
                    : "When you query via an AI client or the Playground, your activity appears here."
                }
                action={
                  <Button type="button" variant="ghost" onClick={() => setConnectOpen(true)}>
                    Connect an AI client
                  </Button>
                }
              />
            ) : (
              <div className="ov-table-wrap">
                <table className="ov-table">
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>Question</th>
                      <th>Client</th>
                      <th>User</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentFeed.map((row, i) => {
                      const ev = row.event;
                      const blocked = isBlocked(ev.verdict);
                      return (
                        <tr
                          key={i}
                          tabIndex={0}
                          aria-selected={selectedIndex === i}
                          className={selectedIndex === i ? "is-selected" : undefined}
                          onClick={() => setSelectedIndex(i)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setSelectedIndex(i);
                            }
                          }}
                        >
                          <td>
                            <Badge tone={blocked ? "danger" : isAllowed(ev.verdict) ? "ok" : "neutral"}>
                              {blocked ? "Blocked" : isAllowed(ev.verdict) ? "Allowed" : ev.verdict || "Event"}
                            </Badge>
                          </td>
                          <td>
                            {ev.intent || "Database question"}
                            {row.count > 1 ? (
                              <span className="muted mono"> · ×{row.count}</span>
                            ) : null}
                          </td>
                          <td>
                            {clientLabel(
                              !ev.client || ev.client === "pat" || ev.client === "None"
                                ? soleSetupClient || ev.client
                                : ev.client,
                            )}
                          </td>
                          <td className="mono">{ev.principal_email || "-"}</td>
                          <td className="mono">{formatClock(ev)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {selected ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--end"
            onClick={() => setSelectedIndex(null)}
            role="presentation"
          >
            <aside
              className="overlay-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="Query detail"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="overlay-head">
                <div className="overlay-head-title">
                  <strong>Query detail</strong>
                  <div className="overlay-nav" role="group" aria-label="Browse activity">
                    <button
                      type="button"
                      className="overlay-nav-btn"
                      aria-label="Previous activity"
                      title="Previous (↑)"
                      disabled={!canPrev}
                      onClick={() => setSelectedIndex((i) => (i != null && i > 0 ? i - 1 : i))}
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      className="overlay-nav-btn"
                      aria-label="Next activity"
                      title="Next (↓)"
                      disabled={!canNext}
                      onClick={() =>
                        setSelectedIndex((i) =>
                          i != null && i < recentFeed.length - 1 ? i + 1 : i,
                        )
                      }
                    >
                      ↓
                    </button>
                    <span className="overlay-nav-count muted mono">
                      {(selectedIndex ?? 0) + 1}/{recentFeed.length}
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
              <div className="drawer-body stack">
                <Badge
                  tone={
                    isBlocked(selected.verdict)
                      ? "danger"
                      : isAllowed(selected.verdict)
                        ? "ok"
                        : "neutral"
                  }
                >
                  {isBlocked(selected.verdict)
                    ? "Blocked"
                    : isAllowed(selected.verdict)
                      ? "Allowed"
                      : selected.verdict || "Event"}
                </Badge>
                <div>
                  <div className="drawer-label">Question</div>
                  <p className="drawer-text">{selected.intent || "Database question"}</p>
                </div>
                <div className="drawer-meta-grid">
                  <div>
                    <div className="drawer-label">Client</div>
                    <p className="drawer-text">{clientLabel(selected.client)}</p>
                  </div>
                  <div>
                    <div className="drawer-label">User</div>
                    <p className="drawer-text mono">{selected.principal_email || "-"}</p>
                  </div>
                  <div>
                    <div className="drawer-label">Time</div>
                    <p className="drawer-text">{formatWhen(selected) || "-"}</p>
                  </div>
                  <div>
                    <div className="drawer-label">Rows</div>
                    <p className="drawer-text">
                      {typeof selected.row_count === "number" ? selected.row_count : "-"}
                    </p>
                  </div>
                </div>
                {isBlocked(selected.verdict) && selected.reason ? (
                  <div>
                    <div className="drawer-label">Decision reason</div>
                    <p className="drawer-text">{selected.reason}</p>
                  </div>
                ) : null}
                {tablesTouched(selected.original_sql || selected.rewritten_sql).length ? (
                  <div>
                    <div className="drawer-label">Tables touched</div>
                    <p className="drawer-text mono">
                      {tablesTouched(selected.original_sql || selected.rewritten_sql).join(", ")}
                    </p>
                  </div>
                ) : null}
                {selected.original_sql ? (
                  <div>
                    <div className="drawer-label">SQL</div>
                    <pre className="drawer-sql">{selected.original_sql}</pre>
                  </div>
                ) : null}
                <Link href={isWorkspaceAdmin ? "/audit" : "/activity"}>
                  <Button type="button" variant="ghost">
                    {isWorkspaceAdmin ? "Open in audit" : "Open my activity"}
                  </Button>
                </Link>
              </div>
            </aside>
          </div>
        </OverlayPortal>
      ) : null}
    </Shell>
  );
}
