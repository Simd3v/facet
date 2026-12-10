"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Badge, Button, EmptyState, PageHeader, Slot } from "@facet/ui";
import { OverlayPortal } from "../../components/OverlayPortal";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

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
  effective_enforcement?: string;
  native_roles_active?: boolean;
  needs_capable_dsn?: boolean;
  enforcement_label: string;
  last_sync_at: number | null;
  sync_status: "up_to_date" | "never_synced" | string;
  credential_storage?: "encrypted" | "plaintext" | "missing" | string;
  credential_key?: "strong" | "weak" | "missing" | string;
  tls?: "verified" | "encrypted" | "local" | "off" | string;
  login_superuser?: boolean;
  login_createrole?: boolean;
  login_bypassrls?: boolean;
  tables_in_catalog: number;
  shared_table_grants: number;
  groups: number;
  policies_applied: number;
};

function tlsText(tls: string | undefined): string {
  if (tls === "verified") return "Verified";
  if (tls === "encrypted") return "Encrypted, certificate not verified";
  if (tls === "local") return "Local database";
  return "Not verified";
}

function storageText(status: ConnectionStatus | null): string {
  if (!status?.dsn_configured) return "Not saved";
  if (status.credential_storage === "encrypted" && status.credential_key === "strong") {
    return "Encrypted";
  }
  if (status.credential_storage === "encrypted") {
    return "Encrypted with a development key";
  }
  return "Saved in plaintext";
}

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
  const [disconnectOpen, setDisconnectOpen] = useState(false);
  const [removeObjects, setRemoveObjects] = useState(true);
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
        try {
          const pending = sessionStorage.getItem("facet_db_link_error");
          if (pending && !cancelled) {
            setError(pending);
            sessionStorage.removeItem("facet_db_link_error");
          }
        } catch {
          /* ignore */
        }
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

  async function disconnect() {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api<{
        facet_objects_removed?: {
          tables_restored?: string[];
          tables_unknown?: string[];
          roles_kept?: string[];
        } | null;
      }>("/connections/unlink", {
        method: "POST",
        body: JSON.stringify({ remove_facet_objects: removeObjects }),
      });
      const removed = res.facet_objects_removed;
      const notes: string[] = ["Database disconnected. The saved login was deleted."];
      if (removed) {
        notes.push(
          `Facet's roles, views and policies were removed; ${removed.tables_restored?.length ?? 0} table(s) are back as they were.`,
        );
        if (removed.tables_unknown?.length) {
          notes.push(
            `Check access to ${removed.tables_unknown.join(", ")}: an earlier Facet version changed them without recording how they were.`,
          );
        }
        if (removed.roles_kept?.length) {
          notes.push(`Kept roles another database still uses: ${removed.roles_kept.join(", ")}.`);
        }
      }
      setMessage(notes.join(" "));
      setDisconnectOpen(false);
      setRevealDsn(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not disconnect");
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
        native_applied?: boolean;
        policies_applied?: number;
        last_sync_at?: number;
        detail?: string;
        message?: string;
        enforcement_mode?: string;
      }>("/connections/apply-native", {
        method: "POST",
        body: "{}",
      });
      if (!res.ok) {
        setSyncPhase("error");
        setError("Postgres refused the rules. The login must be allowed to create roles.");
        return;
      }
      if (res.native_applied === false) {
        setSyncPhase("error");
        setMessage(
          res.detail ||
            res.message ||
            "Gateway-only mode is on. Queries work without Postgres roles. Use a CREATEROLE login to finish.",
        );
        await load();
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
      setError(err instanceof Error ? err.message : "Postgres refused the rules.");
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

      <Slot name="connections.lead" />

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
                <p className="muted db-sub">Primary database</p>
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
              <div>
                <dt>TLS</dt>
                <dd>{tlsText(status?.tls)}</dd>
              </div>
              <div>
                <dt>Saved login</dt>
                <dd>{storageText(status)}</dd>
              </div>
              <div>
                <dt>Role</dt>
                <dd>
                  {status?.login_superuser
                    ? "Superuser"
                    : status?.login_bypassrls
                      ? "Bypasses row security"
                      : status?.login_createrole
                        ? "Can create roles"
                        : status?.user || "-"}
                </dd>
              </div>
            </dl>

            <div className="row db-actions">
              <Button type="button" variant="ghost" onClick={() => setEditOpen(true)}>
                Edit connection
              </Button>
              <Button type="button" variant="ghost" onClick={() => setDisconnectOpen(true)} disabled={busy}>
                Disconnect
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
            {disconnectOpen ? (
              <div className="panel stack" role="group" aria-label="Disconnect the database">
                <strong>Disconnect this database?</strong>
                <label className="row" style={{ alignItems: "flex-start", gap: "0.5rem" }}>
                  <input
                    type="checkbox"
                    checked={removeObjects}
                    onChange={(e) => setRemoveObjects(e.target.checked)}
                  />
                  <span>
                    Also remove Facet from the database: its roles, views and policies, and put the
                    tables&apos; row security and public access back as they were. Your data is not
                    touched.
                  </span>
                </label>
                <p className="muted" style={{ margin: 0 }}>
                  AI clients stop getting answers until a database is linked again.
                </p>
                <div className="row">
                  <Button type="button" variant="danger" onClick={disconnect} disabled={busy}>
                    {busy ? "Disconnecting…" : "Disconnect"}
                  </Button>
                  <Button type="button" variant="ghost" onClick={() => setDisconnectOpen(false)} disabled={busy}>
                    Cancel
                  </Button>
                </div>
              </div>
            ) : null}
          </section>

          {status?.needs_capable_dsn ? (
            <section className="callout callout-warn" role="status">
              <div>
                <strong>Gateway-only enforcement</strong>
                <p className="muted" style={{ margin: "0.35rem 0 0" }}>
                  Queries work through Facet without Postgres <span className="mono">facet_g_*</span>{" "}
                  roles. For optimal protection (SET ROLE + RLS in the database), reconnect with a
                  login that has CREATEROLE, or ask a DBA to run Synchronize policies.
                </p>
              </div>
              <Badge tone="warn">{status.enforcement_label || "Gateway only"}</Badge>
            </section>
          ) : null}

          <section className="panel stack">
            <div className="db-section-head">
              <div>
                <div className="db-kicker muted">Security enforcement</div>
                <h2 className="db-title">Synchronize policies</h2>
                <p className="muted db-sub">
                  Writes Facet roles and row-level security into this database. It does not reload
                  the table list. The connected login must be allowed to create roles.
                </p>
              </div>
              <Badge
                tone={
                  syncPhase === "error"
                    ? "danger"
                    : status?.native_roles_active
                      ? "ok"
                      : "warn"
                }
              >
                {syncPhase === "loading"
                  ? "Synchronizing…"
                  : syncPhase === "error"
                    ? "Not synchronized"
                    : status?.native_roles_active
                      ? "Up to date"
                      : status?.enforcement_label || "Gateway only"}
              </Badge>
            </div>

            <dl className="db-meta-grid">
              <div>
                <dt>Last synchronization</dt>
                <dd>{formatSync(status?.last_sync_at ?? null)}</dd>
              </div>
              <div>
                <dt>Policies in Postgres</dt>
                <dd>{status?.last_sync_at || lastSyncResult ? "Yes" : "Not yet"}</dd>
              </div>
              <div>
                <dt>Catalog tables</dt>
                <dd className="mono">{status?.tables_in_catalog ?? 0}</dd>
              </div>
              <div>
                <dt>When it runs</dt>
                <dd>When you click Synchronize policies</dd>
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
              Use this when Postgres itself should enforce the access rules from Data & Permissions.
              If the login cannot create roles, leave it for a database admin. The catalog and the
              table list do not depend on it.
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
                  Installation and Docker deployment: <Link href="/onboarding">Setup guide</Link>.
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
                    placeholder="postgresql://user:pass@host:5432/dbname?sslmode=verify-full"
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
