"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { Badge, Slot } from "@facet/ui";
import { Logo } from "./Logo";
import { OverlayPortal } from "./OverlayPortal";
import { api } from "../lib/api";
import {
  isAdmin,
  isAdminOnlyPath,
  isEditor,
  primaryRole,
  type FacetRole,
} from "../lib/roles";
import { clearLocalSession, redirectToLogin } from "../lib/session";

type NavItem = { href: string; label: string; minRole: FacetRole };
type NavGroup = { label: string; items: NavItem[] };

const NAV: NavGroup[] = [
  {
    label: "Workspace",
    items: [{ href: "/home", label: "Overview", minRole: "member" }],
  },
  {
    label: "Govern",
    items: [
      { href: "/tables", label: "Data & Permissions", minRole: "member" },
      { href: "/people", label: "People & Access", minRole: "editor" },
      { href: "/catalog", label: "Catalog", minRole: "editor" },
      { href: "/requests", label: "Access requests", minRole: "member" },
    ],
  },
  {
    label: "Connect",
    items: [
      { href: "/connections", label: "Database", minRole: "admin" },
      { href: "/connect", label: "AI Governance", minRole: "admin" },
      { href: "/playground", label: "Playground", minRole: "member" },
    ],
  },
  {
    label: "Observe",
    items: [{ href: "/audit", label: "Audit & Activity", minRole: "admin" }],
  },
  {
    label: "System",
    items: [{ href: "/settings", label: "Settings", minRole: "member" }],
  },
];

const EXTRA_JUMP: NavItem[] = [
  { href: "/access", label: "Access matrix", minRole: "admin" },
  { href: "/certified", label: "Certified queries", minRole: "editor" },
  { href: "/activity", label: "My activity", minRole: "member" },
  { href: "/onboarding", label: "Setup guide", minRole: "admin" },
];

function roleRank(role: FacetRole): number {
  if (role === "admin") return 3;
  if (role === "editor") return 2;
  return 1;
}

function canSee(item: NavItem, role: FacetRole): boolean {
  return roleRank(role) >= roleRank(item.minRole);
}

function navItemActive(pathname: string, href: string): boolean {
  if (pathname === href) return true;
  if (href === "/home") return false;
  return pathname.startsWith(`${href}/`);
}

type Health = { status: string; postgres?: boolean | null; mode?: string };

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [palette, setPalette] = useState(false);
  const [query, setQuery] = useState("");
  const [health, setHealth] = useState<Health | null>(null);
  const [businessPostgres, setBusinessPostgres] = useState<boolean | null>(null);
  const [email, setEmail] = useState<string | null>(null);
  const [workspaceName, setWorkspaceName] = useState("local workspace");
  const [roles, setRoles] = useState<string[]>([]);
  const [rolesReady, setRolesReady] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [unread, setUnread] = useState(0);
  const [pendingRequestCount, setPendingRequestCount] = useState(0);
  const [needsCapableDsn, setNeedsCapableDsn] = useState(false);
  const [notifications, setNotifications] = useState<
    Array<{ id: string; title: string; body: string; href?: string | null; read?: boolean }>
  >([]);

  useEffect(() => {
    const name = localStorage.getItem("facet_workspace_name");
    if (name) setWorkspaceName(name);
    if (
      !localStorage.getItem("facet_token") &&
      pathname !== "/login" &&
      pathname !== "/change-password"
    ) {
      router.replace("/login");
    }
  }, [pathname, router]);

  useEffect(() => {
    api<Health>("/health")
      .then(setHealth)
      .catch(() => setHealth({ status: "down" }));
    api<{
      principal?: { email?: string; roles?: string[] };
      must_change_password?: boolean;
    }>("/me")
      .then((r) => {
        setEmail(r.principal?.email || null);
        const nextRoles = r.principal?.roles || [];
        setRoles(nextRoles);
        setRolesReady(true);
        if (r.must_change_password && pathname !== "/change-password") {
          router.replace("/change-password");
        }
        const canCheckDb = nextRoles.includes("admin") || nextRoles.includes("editor");
        if (canCheckDb) {
          api<{ dsn_configured?: boolean }>("/connections/status")
            .then((s) => setBusinessPostgres(Boolean(s.dsn_configured)))
            .catch(() => setBusinessPostgres(null));
        } else {
          setBusinessPostgres(null);
        }
      })
      .catch(() => {
        setEmail(null);
        setRoles([]);
        setRolesReady(true);
        setBusinessPostgres(null);
        if (localStorage.getItem("facet_token")) {
          redirectToLogin();
        }
      });
    api<{
      notifications: Array<{
        id: string;
        title: string;
        body: string;
        href?: string | null;
        read?: boolean;
      }>;
      unread_count: number;
    }>("/notifications")
      .then((r) => {
        setNotifications(r.notifications || []);
        setUnread(r.unread_count || 0);
      })
      .catch(() => {
        setNotifications([]);
        setUnread(0);
      });
    api<{ count?: number; requests?: unknown[] }>("/access-requests?status=pending")
      .then((r) => setPendingRequestCount(r.count ?? r.requests?.length ?? 0))
      .catch(() => setPendingRequestCount(0));
  }, [pathname]);

  async function openNotifications() {
    setNotifOpen((v) => !v);
    try {
      const r = await api<{
        notifications: Array<{
          id: string;
          title: string;
          body: string;
          href?: string | null;
          read?: boolean;
        }>;
        unread_count: number;
      }>("/notifications");
      setNotifications(r.notifications || []);
      setUnread(r.unread_count || 0);
    } catch {
      /* ignore */
    }
  }

  async function markNotifRead(id: string, href?: string | null) {
    try {
      await api(`/notifications/${encodeURIComponent(id)}/read`, { method: "POST" });
      setNotifications((prev) =>
        prev.map((n) => (n.id === id ? { ...n, read: true } : n)),
      );
      setUnread((u) => Math.max(0, u - 1));
    } catch {
      /* ignore */
    }
    if (href) router.push(href);
    setNotifOpen(false);
  }

  async function markAllRead() {
    try {
      await api("/notifications/read-all", { method: "POST" });
      setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
      setUnread(0);
    } catch {
      /* ignore */
    }
  }

  const role = primaryRole(roles);
  const admin = isAdmin(roles);
  const reviewer = isEditor(roles);

  useEffect(() => {
    if (!rolesReady || !admin) {
      setNeedsCapableDsn(false);
      return;
    }
    api<{ connected?: boolean; needs_capable_dsn?: boolean }>("/connections/status")
      .then((r) => setNeedsCapableDsn(Boolean(r.connected && r.needs_capable_dsn)))
      .catch(() => setNeedsCapableDsn(false));
  }, [rolesReady, admin, pathname]);

  const visibleNav = useMemo(
    () =>
      NAV.map((group) => ({
        ...group,
        items: group.items.filter((item) => canSee(item, role)),
      })).filter((group) => group.items.length > 0),
    [role],
  );

  const jumpItems = useMemo(() => {
    const base = [
      ...visibleNav.flatMap((g) => g.items),
      ...EXTRA_JUMP.filter((item) => canSee(item, role)),
    ];
    const seen = new Set<string>();
    return base.filter((item) => {
      if (seen.has(item.href)) return false;
      seen.add(item.href);
      return true;
    });
  }, [visibleNav, role]);

  useEffect(() => {
    if (!rolesReady) return;
    if (!admin && isAdminOnlyPath(pathname)) {
      router.replace("/home");
    }
  }, [rolesReady, admin, pathname, router]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
        setQuery("");
      }
      if (e.key === "Escape") setPalette(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const filtered = query.trim()
    ? jumpItems.filter(
        (n) =>
          n.label.toLowerCase().includes(query.toLowerCase()) ||
          n.href.includes(query.toLowerCase()),
      )
    : jumpItems;

  const healthy = health?.status === "ok";
  const postgresLinked =
    businessPostgres === true ||
    (businessPostgres === null && health?.postgres === true);
  const postgresAbsent =
    businessPostgres === false ||
    (businessPostgres === null && health?.postgres === false);

  return (
    <div className="shell">
      <aside className="sidebar">
        <Logo href="/home" />
        <nav className="nav">
          {visibleNav.map((group) => (
            <div key={group.label} className="nav-section">
              <div className="nav-label">{group.label}</div>
              {group.items.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className={navItemActive(pathname, item.href) ? "active" : ""}
                >
                  {item.label}
                  {item.href === "/requests" && reviewer && pendingRequestCount > 0 ? (
                    <span className="nav-badge">{pendingRequestCount}</span>
                  ) : null}
                </Link>
              ))}
            </div>
          ))}
          <Slot name="nav.items" />
        </nav>
        <div className="sidebar-footer">
          <button
            type="button"
            className="btn btn-ghost cmd-trigger"
            onClick={() => setPalette(true)}
          >
            Jump to…
            <span className="kbd-hint">
              <kbd className="kbd">⌘</kbd>
              <kbd className="kbd">K</kbd>
            </span>
          </button>
        </div>
      </aside>
      <div className="shell-body">
        <header className="topbar">
          <div className="topbar-left">
            <span className="workspace-chip">
              <span className="workspace-dot" aria-hidden />
              {workspaceName}
            </span>
            {health ? (
              <Badge
                tone={
                  healthy ? (postgresLinked ? "ok" : postgresAbsent ? "warn" : "ok") : "danger"
                }
              >
                <span
                  className="status-dot"
                  style={{
                    background: healthy
                      ? postgresLinked
                        ? "var(--ok)"
                        : postgresAbsent
                          ? "var(--warn)"
                          : "var(--ok)"
                      : "var(--danger)",
                    boxShadow: "none",
                  }}
                  aria-hidden
                />
                {healthy
                  ? postgresLinked
                    ? "API · Postgres"
                    : postgresAbsent
                      ? "API · no Postgres"
                      : "API"
                  : "API unreachable"}
              </Badge>
            ) : (
              <span className="muted" style={{ fontSize: "0.78rem" }}>
                Checking health…
              </span>
            )}
          </div>
          <div className="topbar-right">
            <Slot name="shell.topbar" />
            {admin ? (
              <Link href="/onboarding" className="topbar-link muted">
                Setup guide
              </Link>
            ) : null}
            <div className="notif-wrap">
              <button
                type="button"
                className="btn btn-ghost notif-trigger"
                aria-label="Notifications"
                aria-expanded={notifOpen}
                onClick={() => void openNotifications()}
              >
                Notifications
                {unread > 0 ? <span className="notif-badge">{unread}</span> : null}
              </button>
              {notifOpen ? (
                <div className="notif-panel" role="dialog" aria-label="Notifications">
                  <header className="notif-panel-head">
                    <strong>Notifications</strong>
                    <button type="button" className="btn btn-ghost" onClick={() => void markAllRead()}>
                      Mark all read
                    </button>
                  </header>
                  {notifications.length === 0 ? (
                    <p className="muted" style={{ margin: 0, padding: "0.75rem" }}>
                      No notifications yet.
                    </p>
                  ) : (
                    <ul className="notif-list">
                      {notifications.map((n) => (
                        <li key={n.id}>
                          <button
                            type="button"
                            className={`notif-item${n.read ? "" : " unread"}`}
                            onClick={() => void markNotifRead(n.id, n.href)}
                          >
                            <strong>{n.title}</strong>
                            <span className="muted">{n.body}</span>
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ) : null}
            </div>
            <span className="topbar-user mono">{email || "signed in"}</span>
            <Slot name="shell.account">
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  void api("/auth/logout", { method: "POST" }).catch(() => undefined);
                  clearLocalSession();
                  router.push("/login");
                }}
              >
                Sign out
              </button>
            </Slot>
          </div>
        </header>
        <Slot name="shell.banner" />
        {admin && needsCapableDsn ? (
          <div className="shell-enforcement-banner" role="status">
            <div>
              <strong>Gateway-only mode</strong>
              <p className="muted">
                Facet is enforcing access without Postgres roles. Use a CREATEROLE login and
                synchronize policies for SET ROLE + RLS in the database.
              </p>
            </div>
            <Link href="/connections" className="btn">
              Fix on Database
            </Link>
          </div>
        ) : null}
        <main className="main">{children}</main>
      </div>
      {palette ? (
        <OverlayPortal>
          <div className="palette" onClick={() => setPalette(false)} role="dialog" aria-modal="true">
            <div className="palette-box" onClick={(e) => e.stopPropagation()}>
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to a page…"
                aria-label="Command palette"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && filtered[0]) {
                    router.push(filtered[0].href);
                    setPalette(false);
                  }
                }}
              />
              <div className="nav" style={{ maxHeight: 280, overflow: "auto", padding: "0.25rem" }}>
                {filtered.map((item) => (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={navItemActive(pathname, item.href) ? "active" : ""}
                    onClick={() => setPalette(false)}
                  >
                    {item.label}
                    <span className="muted mono" style={{ float: "right", opacity: 0.7 }}>
                      {item.href}
                    </span>
                  </Link>
                ))}
                {filtered.length === 0 ? (
                  <p className="muted" style={{ padding: "0.75rem" }}>
                    No matches
                  </p>
                ) : null}
              </div>
            </div>
          </div>
        </OverlayPortal>
      ) : null}
    </div>
  );
}
