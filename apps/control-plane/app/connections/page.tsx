"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Badge, Button, EmptyState, PageHeader } from "@facet/ui";
import { OverlayPortal } from "@/components/OverlayPortal";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";

type ConnectionStatus = {
  connected: boolean;
  healthy: boolean;
  dsn_configured: boolean;
  dsn_display: string | null;
  host: string | null;
  port: string | null;
  database: string | null;
  user: string | null;
  schemas: string[];
  enforcement_mode: string;
  enforcement_label: string;
  last_sync_at: number | null;
  sync_status: "up_to_date" | "never_synced" | string;
  edition: string;
  tables_in_catalog: number;
  shared_table_grants: number;
  groups: number;
  policies_applied: number;
};

function formatSync(ts: number | null): string {
  if (!ts) return "Never";
  const ms = ts < 1e12 ? ts * 1000 : ts;
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export default function ConnectionsPage() {
  const [status, setStatus] = useState<ConnectionStatus | null>(null);
  const [sql, setSql] = useState("");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [revealDsn, setRevealDsn] = useState(false);
  const [dsn, setDsn] = useState("");
  const [busy, setBusy] = useState(false);
  const [syncPhase, setSyncPhase] = useState<"idle" | "loading" | "success" | "error">("idle");
  const [lastSyncResult, setLastSyncResult] = useState<{
    policies: number;
    at: number | null;
  } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    const s = await api<ConnectionStatus>("/connections/status");
    setStatus(s);
    return s;
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        await load();
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Could not load connection status");
      } finally {
        if (!cancelled) setLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [load]);

  async function ensureSql() {
    if (sql) return;
    try {
      const r = await api<{ sql: string }>("/connections/setup-sql");
      setSql(r.sql || "");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load generated SQL");
    }
  }

  async function linkDatabase(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api<{ ok?: boolean; message?: string }>("/connections/link", {
        method: "POST",
        body: JSON.stringify({ dsn: dsn.trim() }),
      });
      setMessage(res.message || "Database linked.");
      setEditOpen(false);
      setDsn("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not link database");
    } finally {
      setBusy(false);
    }
  }

  async function synchronize() {
    setBusy(true);
    setSyncPhase("loading");
    setError(null);
    setMessage(null);
    try {
      const res = await api<{
        ok?: boolean;
        policies_applied?: number;
        last_sync_at?: number;
      }>("/connections/apply-native", {
        method: "POST",
        body: "{}",
      });
      if (!res.ok) {
        setSyncPhase("error");
        setError("Synchronization failed. Check the Postgres DSN and setup role grants, then retry.");
        return;
      }
      const policies = typeof res.policies_applied === "number" ? res.policies_applied : 0;
      setLastSyncResult({ policies, at: res.last_sync_at ?? Date.now() / 1000 });
      setSyncPhase("success");
      setMessage(
        `Last sync succeeded: ${policies} policies applied · ${formatSync(res.last_sync_at ?? null)}.`,
      );
      setSql("");
      await load();
    } catch (err) {
      setSyncPhase("error");
      setError(
        err instanceof Error
          ? `${err.message} Review Advanced SQL and setup role privileges, then retry.`
          : "Synchronization failed. Review connection and retry.",
      );
    } finally {
      setBusy(false);
    }
  }

  function maskedDsn(raw: string | null | undefined): string {
    if (!raw) return "-";
    if (revealDsn) return raw;
    // Keep host/db visible shape but obscure user and secrets.
    return raw.replace(/\/\/([^:/@]+)(:[^@]*)?@/, "//***@");
  }

  const connected = Boolean(status?.connected);
  const hostLabel =
    status?.host && status.port ? `${status.host}:${status.port}` : status?.host || "-";

  return (
    <Shell>
      <PageHeader
        title="Database"
        subtitle="Manage your database connection and security enforcement."
      />

      {!loaded ? (
        <p className="muted">Loading connection…</p>
      ) : !connected ? (
        <div className="panel stack db-empty">
          <EmptyState
            title="Connect your database"
            body="Connect your PostgreSQL database to start governing AI access to your business data."
            action={
              <Button type="button" onClick={() => setEditOpen(true)}>
                Connect PostgreSQL
              </Button>
            }
          />
          <p className="muted db-empty-note">
            <Badge tone="ok">PostgreSQL</Badge> Supported. Your business data stays in your
            infrastructure. Deployment and Docker setup live in the{" "}
            <Link href="/onboarding">Setup guide</Link>.
          </p>
        </div>
      ) : (
        <div className="stack db-page">
          <section className="panel stack">
            <div className="db-section-head">
              <div>
                <div className="db-kicker muted">Database connection</div>
                <h2 className="db-title">PostgreSQL</h2>
                <p className="muted db-sub">
                  Primary database · {status?.edition === "cloud" ? "Cloud workspace" : "Local workspace"}
                </p>
              </div>
              <Badge tone={status?.healthy ? "ok" : "danger"}>
                <span
                  className="status-dot"
                  style={{ background: status?.healthy ? "var(--ok)" : "var(--danger)" }}
                  aria-hidden
                />
                {status?.healthy ? "Healthy" : "Unreachable"}
              </Badge>
            </div>

            <dl className="db-meta-grid">
              <div>
                <dt>Host</dt>
                <dd className="mono">{hostLabel}</dd>
              </div>
              <div>
                <dt>Database</dt>
                <dd className="mono">{status?.database || "-"}</dd>
              </div>
              <div>
                <dt>Schemas</dt>
                <dd className="mono">{(status?.schemas || []).join(", ") || "-"}</dd>
              </div>
              <div>
                <dt>Enforcement</dt>
                <dd>{status?.enforcement_label || "-"}</dd>
              </div>
            </dl>

            <div className="row db-actions">
              <Button type="button" variant="ghost" onClick={() => setEditOpen(true)}>
                Edit connection
              </Button>
              <button
                type="button"
                className="linkish"
                onClick={() => setRevealDsn((v) => !v)}
              >
                {revealDsn ? "Hide DSN" : "Reveal DSN"}
              </button>
              <span className="muted mono db-dsn">{maskedDsn(status?.dsn_display)}</span>
            </div>
          </section>

          <section className="panel stack">
            <div className="db-section-head">
              <div>
                <div className="db-kicker muted">Security enforcement</div>
                <h2 className="db-title">Native PostgreSQL policies</h2>
                <p className="muted db-sub">
                  Facet enforces data access rules directly in PostgreSQL using roles, grants and
                  Row-Level Security.
                </p>
              </div>
              <Badge
                tone={
                  syncPhase === "error"
                    ? "danger"
                    : status?.sync_status === "up_to_date"
                      ? "ok"
                      : "warn"
                }
              >
                {syncPhase === "loading"
                  ? "Syncing…"
                  : syncPhase === "error"
                    ? "Sync failed"
                    : status?.sync_status === "up_to_date"
                      ? "Active"
                      : "Not synced"}
              </Badge>
            </div>

            <dl className="db-meta-grid">
              <div>
                <dt>Last synchronization</dt>
                <dd>{formatSync(status?.last_sync_at ?? null)}</dd>
              </div>
              <div>
                <dt>Policies applied</dt>
                <dd className="mono">
                  {lastSyncResult?.policies ?? status?.policies_applied ?? 0}
                </dd>
              </div>
              <div>
                <dt>Catalog tables</dt>
                <dd className="mono">{status?.tables_in_catalog ?? 0}</dd>
              </div>
              <div>
                <dt>Sync mode</dt>
                <dd>Automatic + manual</dd>
              </div>
            </dl>

            <div className="row db-actions">
              <Button type="button" onClick={synchronize} disabled={busy || syncPhase === "loading"}>
                {syncPhase === "loading" ? "Synchronizing…" : "Synchronize policies"}
              </Button>
              <Link href="/tables">
                <Button type="button" variant="ghost">
                  Manage policies
                </Button>
              </Link>
              {syncPhase === "success" ? <Badge tone="ok">Last sync confirmed</Badge> : null}
            </div>
            <p className="muted db-hint">
              Automatic: Facet re-applies native policies after Data & Permissions changes (when a
              DSN is linked). Manual: use Synchronize after a DBA change or if you need to force a
              refresh. Facet does not yet detect drift against live Postgres.
            </p>
          </section>

          <section className="panel stack">
            <button
              type="button"
              className="db-advanced-toggle"
              aria-expanded={advancedOpen}
              onClick={async () => {
                const next = !advancedOpen;
                setAdvancedOpen(next);
                if (next) await ensureSql();
              }}
            >
              <span>
                <strong>Advanced</strong>
                <span className="muted"> Technical configuration · generated SQL · runtime</span>
              </span>
              <span className="muted mono">{advancedOpen ? "−" : "+"}</span>
            </button>
            {advancedOpen ? (
              <div className="stack db-advanced">
                <p className="muted" style={{ margin: 0 }}>
                  For DevOps, DBA and security engineers. Facet never writes business rows. Superuser
                  credentials are refused when linking.
                </p>
                <div>
                  <div className="drawer-label">Setup role</div>
                  <p className="drawer-text mono">{status?.user || "facet_setup"}</p>
                </div>
                <div>
                  <div className="drawer-label">Generated SQL</div>
                  <pre className="db-sql">{sql || "Loading…"}</pre>
                </div>
                <p className="muted" style={{ margin: 0 }}>
                  Installation and Docker deployment:{" "}
                  <Link href="/onboarding">Setup guide</Link>.
                </p>
              </div>
            ) : null}
          </section>
        </div>
      )}

      {message ? <p className="muted">{message}</p> : null}
      {error ? <p className="danger">{error}</p> : null}

      {editOpen ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--center"
            role="presentation"
            onClick={() => !busy && setEditOpen(false)}
          >
            <div
              className="overlay-panel"
              role="dialog"
              aria-modal="true"
              aria-labelledby="db-link-title"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <h2 id="db-link-title">
                    {connected ? "Edit connection" : "Connect PostgreSQL"}
                  </h2>
                  <p className="muted">
                    Paste a Postgres URL. OSS keeps one connection; linking again replaces it.
                  </p>
                </div>
                <button
                  type="button"
                  className="overlay-close"
                  onClick={() => setEditOpen(false)}
                  disabled={busy}
                >
                  Close
                </button>
              </header>
              <form className="overlay-body stack" onSubmit={linkDatabase}>
                <label>
                  Connection URL
                  <input
                    value={dsn}
                    onChange={(e) => setDsn(e.target.value)}
                    placeholder="postgresql://user:pass@host:5432/dbname"
                    required
                    autoFocus
                    autoComplete="off"
                  />
                </label>
                {error ? <p className="danger">{error}</p> : null}
                <footer className="overlay-actions">
                  <Button
                    type="button"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => setEditOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button type="submit" disabled={busy || !dsn.trim()}>
                    {busy ? "Connecting…" : connected ? "Replace connection" : "Connect"}
                  </Button>
                </footer>
              </form>
            </div>
          </div>
        </OverlayPortal>
      ) : null}
    </Shell>
  );
}
