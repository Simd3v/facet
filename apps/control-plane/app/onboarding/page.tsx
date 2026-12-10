"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Badge, Button, ProgressBar } from "@facet/ui";
import { Logo } from "../../components/Logo";
import { api } from "../../lib/api";
import {
  areRulesApplied,
  clearRulesApplied,
  getOnboardingStep,
  hydrateOnboarding,
  markOnboarded,
  markRulesApplied,
  setOnboardingStep,
} from "../../lib/onboarding";
import { databaseSetupPrompt } from "../../lib/db-setup-help";

const STEPS = [
  { id: "welcome", title: "Welcome" },
  { id: "database", title: "Database" },
  { id: "expose", title: "What to share" },
  { id: "agent", title: "Connect AI" },
  { id: "done", title: "Dashboard" },
];

type Health = {
  status: string;
  postgres?: boolean;
  dsn_display?: string | null;
  data_schemas?: string[];
};
type ColumnRow = {
  column: string;
  sensitivity?: string;
  access?: string;
  description?: string | null;
};
type TableRow = {
  schema_name: string;
  table: string;
  exposed: boolean;
  likely_personal?: boolean;
  columns?: ColumnRow[];
};

export default function OnboardingPage() {
  const router = useRouter();
  const [step, setStep] = useState(0);
  const [health, setHealth] = useState<Health | null>(null);
  const [tables, setTables] = useState<TableRow[]>([]);
  const [sqlPreview, setSqlPreview] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [snippet, setSnippet] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [showSql, setShowSql] = useState(false);
  const [dsn, setDsn] = useState("");
  const [dsnDisplay, setDsnDisplay] = useState<string | null>(null);
  const [dbPromptCopied, setDbPromptCopied] = useState(false);
  const [rulesApplied, setRulesApplied] = useState(false);
  const [schemaOptions, setSchemaOptions] = useState<string[]>(["public"]);
  const [selectedSchemas, setSelectedSchemas] = useState<string[]>(["public"]);
  const [openTable, setOpenTable] = useState<string | null>(null);
  const [shareGroupName, setShareGroupName] = useState("team");
  const [shareGroupReady, setShareGroupReady] = useState<string | null>(null);

  async function ensureShareGroup(): Promise<string> {
    const raw = shareGroupName.trim() || "team";
    if (shareGroupReady === raw.toLowerCase().replace(/[^a-z0-9_-]+/g, "_")) {
      return shareGroupReady;
    }
    try {
      const res = await api<{ group: string }>("/access/groups", {
        method: "POST",
        body: JSON.stringify({ name: raw }),
      });
      setShareGroupReady(res.group);
      return res.group;
    } catch (e) {
      // 409 already exists → normalize locally the same way the API does
      const normalized = raw.toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^[_-]+|[_-]+$/g, "");
      setShareGroupReady(normalized);
      if (e instanceof Error && e.message.toLowerCase().includes("already")) {
        return normalized;
      }
      // Try using normalized name even if create failed for other reasons
      return normalized;
    }
  }

  async function refreshSql() {
    try {
      const r = await api<{ sql: string }>("/connections/setup-sql");
      setSqlPreview(r.sql.slice(0, 1200));
    } catch {
      /* ignore */
    }
  }

  async function loadSchemas() {
    try {
      const r = await api<{ schemas: string[]; selected: string[]; dsn_display?: string }>(
        "/connections/schemas",
      );
      setSchemaOptions(r.schemas.length ? r.schemas : ["public"]);
      setSelectedSchemas(r.selected.length ? r.selected : ["public"]);
      if (r.dsn_display) setDsnDisplay(r.dsn_display);
    } catch {
      setSchemaOptions(["public"]);
    }
  }

  useEffect(() => {
    if (!localStorage.getItem("facet_token")) {
      router.replace("/login");
      return;
    }
    void Promise.all([hydrateOnboarding(), api<Health>("/health").catch(() => ({ status: "down" }) as Health)]).then(
      ([state, h]) => {
        const applied = state.rules_applied || areRulesApplied();
        setRulesApplied(applied);
        let initial = state.step || getOnboardingStep();
        // Cannot proceed past Database until security rules exist.
        if (!applied && initial > 1) initial = 1;
        setHealth(h);
        if (h.dsn_display) setDsnDisplay(h.dsn_display);
        if (h.data_schemas?.length) setSelectedSchemas(h.data_schemas);
        if (h.postgres) loadSchemas();
        // Relinking a fresh API without rules clears the gate.
        if (!h.postgres && applied) {
          clearRulesApplied();
          setRulesApplied(false);
          if (initial > 1) initial = 1;
        }
        setStep(initial);
        setOnboardingStep(initial);
      },
    );
    refreshSql();
  }, [router]);

  useEffect(() => {
    if (step !== 2) return;
    void (async () => {
      try {
        const group = await ensureShareGroup();
        await reloadTables(group);
      } catch {
        await reloadTables();
      }
    })();
    // Load the catalog for this share group whenever the step opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  function go(next: number) {
    const clamped = Math.max(0, Math.min(STEPS.length - 1, next));
    if (clamped > 1 && !rulesApplied && !areRulesApplied()) {
      setError("Apply security rules before continuing. Facet cannot govern queries without them.");
      setStep(1);
      setOnboardingStep(1);
      return;
    }
    setStep(clamped);
    setOnboardingStep(clamped);
    setError(null);
    setMessage(null);
  }

  async function linkDatabase() {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api<{ ok?: boolean; message?: string; dsn_display?: string }>(
        "/connections/link",
        {
          method: "POST",
          body: JSON.stringify({ dsn }),
        },
      );
      setMessage(res.message || "Database linked.");
      if (res.dsn_display) setDsnDisplay(res.dsn_display);
      clearRulesApplied();
      setRulesApplied(false);
      const h = await api<Health>("/health");
      setHealth(h);
      await loadSchemas();
      await refreshSql();
      await reloadTables();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not link database");
    } finally {
      setBusy(false);
    }
  }

  function toggleSchema(name: string) {
    setSelectedSchemas((prev) => {
      if (prev.includes(name)) {
        if (prev.length === 1) return prev;
        return prev.filter((s) => s !== name);
      }
      return [...prev, name];
    });
  }

  async function saveSchemas() {
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ ok?: boolean; message?: string; tables?: number }>(
        "/connections/schemas",
        {
          method: "PUT",
          body: JSON.stringify({ schemas: selectedSchemas }),
        },
      );
      setMessage(res.message || "Schema updated.");
      clearRulesApplied();
      setRulesApplied(false);
      await reloadTables();
      await refreshSql();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save schema");
    } finally {
      setBusy(false);
    }
  }

  async function applyNative() {
    setBusy(true);
    setError(null);
    try {
      await api("/connections/schemas", {
        method: "PUT",
        body: JSON.stringify({ schemas: selectedSchemas }),
      });
      const res = await api<{
        ok?: boolean;
        message?: string;
        detail?: string;
        native_applied?: boolean;
      }>("/connections/apply-native", {
        method: "POST",
        body: "{}",
      });
      markRulesApplied();
      setRulesApplied(true);
      if (res.native_applied === false) {
        setMessage(
          res.detail ||
            res.message ||
            "Continuing with Facet gateway enforcement. Install Postgres roles later with a CREATEROLE login.",
        );
      } else {
        setMessage(res.message || "Security rules applied on your database.");
      }
      const h = await api<Health>("/health");
      setHealth(h);
      await refreshSql();
      await reloadTables();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Apply failed");
    } finally {
      setBusy(false);
    }
  }

  async function continueGatewayOnly() {
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ message?: string }>("/connections/use-gateway-only", {
        method: "POST",
        body: "{}",
      });
      markRulesApplied();
      setRulesApplied(true);
      setMessage(
        res.message ||
          "Continuing with Facet gateway enforcement. Synchronize policies later from Database when you have a CREATEROLE login.",
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not enable gateway-only mode");
    } finally {
      setBusy(false);
    }
  }

  async function reloadTables(group?: string | null) {
    const subject = (group ?? shareGroupReady ?? "").trim();
    const path = subject ? `/tables?group=${encodeURIComponent(subject)}` : "/tables";
    const res = await api<{ tables: TableRow[] }>(path);
    const next = res.tables || [];
    setTables(next);
    setOpenTable((prev) => {
      if (prev && next.some((t) => `${t.schema_name}.${t.table}` === prev)) return prev;
      const first = next[0];
      return first ? `${first.schema_name}.${first.table}` : null;
    });
    return next;
  }

  async function toggleTable(t: TableRow) {
    setBusy(true);
    setError(null);
    try {
      const group = await ensureShareGroup();
      await api("/tables/expose", {
        method: "POST",
        body: JSON.stringify({
          schema_name: t.schema_name,
          table: t.table,
          exposed: !t.exposed,
          group,
        }),
      });
      await reloadTables(group);
      setOpenTable(`${t.schema_name}.${t.table}`);
      setMessage(
        !t.exposed
          ? `Shared ${t.schema_name}.${t.table}. Personal columns default to masked.`
          : `Made ${t.schema_name}.${t.table} private again.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update table");
    } finally {
      setBusy(false);
    }
  }

  async function setColumnAccess(t: TableRow, column: string, access: string) {
    setBusy(true);
    setError(null);
    try {
      const group = await ensureShareGroup();
      await api("/tables/column-access", {
        method: "POST",
        body: JSON.stringify({
          schema_name: t.schema_name,
          table: t.table,
          column,
          access,
          group,
        }),
      });
      await reloadTables(group);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update column");
    } finally {
      setBusy(false);
    }
  }

  async function exposeTables() {
    setBusy(true);
    setError(null);
    try {
      const preferred = tables.filter((t) => !t.likely_personal && !t.exposed).slice(0, 2);
      const pick = preferred.length ? preferred : tables.filter((t) => !t.exposed).slice(0, 2);
      for (const t of pick) {
        const group = await ensureShareGroup();
        await api("/tables/expose", {
          method: "POST",
          body: JSON.stringify({
            schema_name: t.schema_name,
            table: t.table,
            exposed: true,
            group,
          }),
        });
      }
      const group = await ensureShareGroup();
      const next = await reloadTables(group);
      if (pick[0]) setOpenTable(`${pick[0].schema_name}.${pick[0].table}`);
      setMessage(
        pick.length
          ? `Shared ${pick.length} table(s). Review columns: personal fields stay masked.`
          : next.some((t) => t.exposed)
            ? "Tables already shared. Review column access below."
            : "No tables to share yet.",
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update tables");
    } finally {
      setBusy(false);
    }
  }

  const [connectClient, setConnectClient] = useState<
    "claude-code" | "copilot" | "cursor" | null
  >("claude-code");
  const [copied, setCopied] = useState(false);
  const [watchId, setWatchId] = useState<string | null>(null);
  const [listenState, setListenState] = useState<"idle" | "waiting" | "seen">("idle");
  const [setupPrompt, setSetupPrompt] = useState("");
  const [showRawJson, setShowRawJson] = useState(false);

  async function mintConnect(client: "claude-code" | "copilot" | "cursor") {
    setBusy(true);
    setError(null);
    setCopied(false);
    setConnectClient(client);
    setListenState("idle");
    setWatchId(null);
    setShowRawJson(false);
    setSetupPrompt("");
    try {
      const res = await api<{
        snippet: unknown;
        prompt?: string;
        consent: string;
        watch_id?: string;
      }>("/connect", {
        method: "POST",
        body: JSON.stringify({ client }),
      });
      setSnippet(JSON.stringify(res.snippet, null, 2));
      setSetupPrompt(res.prompt || "");
      setMessage(res.consent);
      if (res.watch_id) {
        setWatchId(res.watch_id);
        setListenState("waiting");
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Connect failed");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (step !== 3 || listenState !== "waiting" || !watchId) return;
    let cancelled = false;

    async function poll() {
      try {
        const res = await api<{ seen?: boolean; unknown?: boolean }>(
          `/connect/status?watch_id=${encodeURIComponent(watchId!)}`,
        );
        if (cancelled || !res.seen) return;
        setListenState("seen");
        setMessage("First request received. Workspace is ready.");
      } catch {
        /* keep waiting */
      }
    }

    void poll();
    const id = window.setInterval(() => void poll(), 2000);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [step, listenState, watchId]);

  async function copySetupPrompt() {
    const text = setupPrompt || snippet;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setError("Could not copy. Select the prompt and copy manually.");
    }
  }

  function clientLabel(client: typeof connectClient) {
    if (client === "claude-code") return "Claude Code";
    if (client === "copilot") return "Copilot";
    if (client === "cursor") return "Cursor";
    return "client";
  }

  function finish() {
    markOnboarded();
    router.push("/home");
  }

  const exposed = tables.filter((t) => t.exposed).length;

  return (
    <div className="onboard">
      <header className="onboard-top">
        <Logo href="/home" />
        <nav className="onboard-hsteps" aria-label="Setup steps">
          {STEPS.map((s, i) => {
            const locked = i > 1 && !rulesApplied;
            return (
              <button
                key={s.id}
                type="button"
                className={i === step ? "current" : i < step ? "done" : ""}
                onClick={() => go(i)}
                disabled={locked}
                title={locked ? "Apply security rules first" : undefined}
              >
                <span className="step-index">{i < step ? "✓" : i + 1}</span>
                <span className="step-label">{s.title}</span>
              </button>
            );
          })}
        </nav>
      </header>

      <div className="onboard-progress-bar">
        <ProgressBar value={step} max={STEPS.length - 1} label={`${step + 1} / ${STEPS.length}`} />
      </div>

      <main className="onboard-main">
        {step === 0 ? (
          <div className="onboard-card stack">
            <h1>Let anyone ask the database for insights, safely</h1>
            <p className="lead">
              Connect your Postgres, choose what people can see, then let anyone on the team ask
              Claude or Cursor in plain language. Facet keeps every answer inside the rules you set.
            </p>
            <ul className="feature-ticks plain">
              <li>
                <strong>Safe by default</strong>
                <span className="muted">Nothing is visible to AI until you opt in</span>
              </li>
              <li>
                <strong>Plain-language questions</strong>
                <span className="muted">People ask; agents query; you stay in control</span>
              </li>
              <li>
                <strong>Proof for security</strong>
                <span className="muted">
                  Rules live in Postgres<span className="tech-hint"> (native RLS)</span> with a full
                  audit trail
                </span>
              </li>
            </ul>
            <div className="onboard-actions">
              <Button type="button" onClick={() => go(1)}>
                Start setup
              </Button>
            </div>
          </div>
        ) : null}

        {step === 1 ? (
          <div className="onboard-card stack">
            <h1>Link your database</h1>
            <p className="lead">
              Paste your Postgres URL so Facet can talk to the database. Then install security rules
              so AI tools never act as a full admin. Your business data stays untouched.
            </p>
            <div className="row">
              {health?.status === "ok" ? (
                <Badge tone={health.postgres ? "ok" : "warn"}>
                  {health.postgres ? "Database linked" : "Waiting for a Postgres URL"}
                </Badge>
              ) : (
                <Badge tone="danger">API unreachable</Badge>
              )}
              {rulesApplied ? <Badge tone="ok">Security rules applied</Badge> : null}
            </div>

            {!health?.postgres ? (
              <>
                <label className="onboard-label">
                  Postgres URL
                  <input
                    className="onboard-input"
                    value={dsn}
                    onChange={(e) => setDsn(e.target.value)}
                    placeholder="postgresql://user:password@host:5432/dbname"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
                <p className="muted" style={{ margin: 0, fontSize: "0.85rem" }}>
                  Prefer role <code className="mono">facet_link</code> with{" "}
                  <code className="mono">CREATEROLE</code> (never superuser). Facet will query later
                  with a restricted runtime role.
                </p>
                <div className="onboard-actions" style={{ gap: "0.5rem" }}>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(databaseSetupPrompt());
                        setDbPromptCopied(true);
                        window.setTimeout(() => setDbPromptCopied(false), 2000);
                      } catch {
                        setError("Could not copy. Select the prompt text manually.");
                      }
                    }}
                  >
                    {dbPromptCopied ? "Copied DBA prompt" : "Copy DBA / agent prompt"}
                  </Button>
                </div>
                <div className="onboard-actions">
                  <Button type="button" onClick={linkDatabase} disabled={busy || !dsn.trim()}>
                    {busy ? "Connecting…" : "Connect database"}
                  </Button>
                  <p className="onboard-actions-lock muted">
                    Required. Without a linked database, Facet has nothing to govern.
                  </p>
                </div>
              </>
            ) : (
              <>
                <div className="onboard-dsn">
                  <span className="muted">Linked URI</span>
                  <code className="mono">{dsnDisplay || "postgresql://…"}</code>
                </div>

                <fieldset className="onboard-schemas">
                  <legend>Business schema</legend>
                  <p className="muted" style={{ margin: "0 0 0.55rem", fontSize: "0.85rem" }}>
                    Choose where your app tables live. Not always <span className="mono">public</span>.
                  </p>
                  <div className="onboard-schema-list">
                    {schemaOptions.map((name) => (
                      <label key={name} className="onboard-schema-item">
                        <input
                          type="checkbox"
                          checked={selectedSchemas.includes(name)}
                          onChange={() => toggleSchema(name)}
                        />
                        <span className="mono">{name}</span>
                      </label>
                    ))}
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={saveSchemas}
                    disabled={busy || selectedSchemas.length === 0}
                  >
                    Refresh tables from schema
                  </Button>
                </fieldset>

                <aside className="onboard-trust" aria-label="What this apply does">
                  <h2 className="onboard-trust-title">Before you apply</h2>
                  <p className="onboard-trust-lead">
                    This installs locks on Postgres. It does not rewrite your business rows.
                  </p>
                  <dl className="onboard-trust-list">
                    <div>
                      <dt>Does it change my data?</dt>
                      <dd>No. Only roles, grants, and RLS policies.</dd>
                    </div>
                    <div>
                      <dt>Can AI read everything?</dt>
                      <dd>No. Tables start revoked until you explicitly share them.</dd>
                    </div>
                    <div>
                      <dt>Is this an admin backdoor?</dt>
                      <dd>
                        No. After you apply native policies, AI queries use a restricted
                        group role (via <span className="mono">facet_runtime</span> when
                        you set <span className="mono">FACET_RUNTIME_DSN</span>). Prefer
                        that over the database owner login.
                      </dd>
                    </div>
                  </dl>
                  <div className="onboard-trust-sql">
                    <button
                      type="button"
                      className="onboard-trust-sql-toggle"
                      onClick={() => setShowSql((v) => !v)}
                      aria-expanded={showSql}
                    >
                      {showSql ? "Hide SQL preview" : "Optional: review the SQL"}
                    </button>
                    {showSql ? (
                      <pre className="onboard-sql">{sqlPreview || "Loading…"}</pre>
                    ) : (
                      <p className="onboard-trust-sql-hint">
                        For DBAs who want to read every role, grant, and policy before apply.
                      </p>
                    )}
                  </div>
                </aside>

                <div className="onboard-actions">
                  {!rulesApplied ? (
                    <>
                      <Button type="button" onClick={applyNative} disabled={busy}>
                        {busy ? "Applying…" : "Apply security rules"}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        onClick={continueGatewayOnly}
                        disabled={busy}
                      >
                        Continue with Facet enforcement only
                      </Button>
                    </>
                  ) : (
                    <Button type="button" onClick={() => go(2)} disabled={busy}>
                      Continue to what to share
                    </Button>
                  )}
                  {!rulesApplied ? (
                    <p className="onboard-actions-lock muted">
                      Prefer a CREATEROLE login so Postgres can enforce SET ROLE and RLS. If you
                      cannot, continue with Facet gateway enforcement and upgrade later.
                    </p>
                  ) : (
                    <p className="onboard-actions-lock muted">
                      You can continue. Upgrade to Postgres policies anytime from Database.
                    </p>
                  )}
                </div>
              </>
            )}

            {!health?.postgres ? (
              <>
                <button
                  type="button"
                  className="onboard-trust-sql-toggle"
                  onClick={() => setShowSql((v) => !v)}
                  aria-expanded={showSql}
                  style={{ alignSelf: "flex-start" }}
                >
                  {showSql ? "Hide SQL preview" : "Optional: review the SQL"}
                </button>
                {showSql ? <pre className="onboard-sql">{sqlPreview || "Loading…"}</pre> : null}
              </>
            ) : null}
            {message ? <p className="muted">{message}</p> : null}
            {error ? <p className="danger">{error}</p> : null}
          </div>
        ) : null}

        {step === 2 ? (
          <div className="onboard-card onboard-card-wide stack">
            <h1>Choose what to share with AI</h1>
            <p className="lead">
              Create a group name for this first share (your team or function). You can add more
              groups later under People & Access. Permissions depend on who asks, not on the
              database itself.
            </p>
            <label className="onboard-label">
              Share with group
              <input
                className="onboard-input"
                value={shareGroupName}
                onChange={(e) => {
                  setShareGroupName(e.target.value);
                  setShareGroupReady(null);
                }}
                placeholder="e.g. finance"
                required
              />
            </label>

            {(() => {
              const selected =
                tables.find((t) => `${t.schema_name}.${t.table}` === openTable) || tables[0] || null;
              const selectedKey = selected ? `${selected.schema_name}.${selected.table}` : null;
              const cols = selected?.columns || [];
              const allowed = cols.filter((c) => (c.access || "visible") === "visible").length;
              const pseudonymized = cols.filter((c) => c.access === "masked").length;
              const excluded = cols.filter((c) => c.access === "hidden").length;

              return (
                <>
                  <div className="share-split">
                    <section className="share-pane share-pane-tables" aria-label="Expose tables">
                      <header className="share-pane-head">
                        <h2>1. Expose tables</h2>
                        <p className="muted">Off = AI cannot query this table at all</p>
                      </header>
                      <ul className="share-table-list">
                        {tables.map((t) => {
                          const key = `${t.schema_name}.${t.table}`;
                          const active = key === selectedKey;
                          const colCount = t.columns?.length || 0;
                          return (
                            <li key={key}>
                              <div className={`share-table-card${active ? " active" : ""}`}>
                                <button
                                  type="button"
                                  className="share-table-select"
                                  onClick={() => setOpenTable(key)}
                                >
                                  <span className="mono share-table-name">{t.table}</span>
                                  <span className="muted share-table-sub">
                                    {t.schema_name} · {colCount} columns
                                  </span>
                                </button>
                                <label className={`share-expose${t.exposed ? " on" : ""}`}>
                                  <input
                                    type="checkbox"
                                    checked={t.exposed}
                                    disabled={busy}
                                    onChange={() => {
                                      setOpenTable(key);
                                      toggleTable(t);
                                    }}
                                  />
                                  <span>{t.exposed ? "Exposed" : "Expose"}</span>
                                </label>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    </section>

                    <section className="share-pane share-pane-cols" aria-label="Column rules">
                      {selected ? (
                        selected.exposed ? (
                          <>
                            <header className="share-pane-head">
                              <h2 className="mono">2. Columns in {selected.table}</h2>
                              <p className="muted">
                                What may AI use from this exposed table?
                              </p>
                            </header>
                            <div className="share-legend" aria-label="Column rule meanings">
                              <div>
                                <strong>Allow</strong>
                                <span>AI sees the real value</span>
                              </div>
                              <div>
                                <strong>Pseudonymize</strong>
                                <span>AI sees a redacted stand-in, not the raw value</span>
                              </div>
                              <div>
                                <strong>Exclude</strong>
                                <span>Column is unavailable to AI</span>
                              </div>
                            </div>
                            {cols.length === 0 ? (
                              <p className="share-cols-empty muted">
                                No columns found. Refresh the schema on the Database step.
                              </p>
                            ) : (
                              <ul className="share-col-list">
                                {cols.map((c) => {
                                  const current =
                                    c.access ||
                                    (c.sensitivity === "personal" || c.sensitivity === "financial"
                                      ? "masked"
                                      : "visible");
                                  return (
                                    <li key={c.column} className="share-col-row">
                                      <div className="share-col-name">
                                        <span className="mono">{c.column}</span>
                                        {c.sensitivity === "personal" ||
                                        c.sensitivity === "financial" ? (
                                          <Badge tone="warn">
                                            {c.sensitivity === "personal"
                                              ? "likely personal"
                                              : "likely financial"}
                                          </Badge>
                                        ) : null}
                                      </div>
                                      <div
                                        className="share-col-actions"
                                        role="radiogroup"
                                        aria-label={`Rule for ${c.column}`}
                                      >
                                        {(
                                          [
                                            ["visible", "Allow"],
                                            ["masked", "Pseudonymize"],
                                            ["hidden", "Exclude"],
                                          ] as const
                                        ).map(([access, label]) => (
                                          <button
                                            key={access}
                                            type="button"
                                            role="radio"
                                            aria-checked={current === access}
                                            className={`share-access-chip${current === access ? ` is-${access}` : ""}`}
                                            disabled={busy}
                                            onClick={() =>
                                              setColumnAccess(selected, c.column, access)
                                            }
                                          >
                                            {label}
                                          </button>
                                        ))}
                                      </div>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                            <p className="share-col-summary muted">
                              {allowed} allowed · {pseudonymized} pseudonymized · {excluded}{" "}
                              excluded
                            </p>
                          </>
                        ) : (
                          <div className="share-locked">
                            <h2 className="mono">{selected.table}</h2>
                            <p>
                              This table is <strong>not exposed</strong>. AI cannot query it.
                            </p>
                            <p className="muted">
                              Turn on <strong>Expose</strong> on the left. Then you will choose,
                              for each column, Allow / Pseudonymize / Exclude.
                            </p>
                            <Button
                              type="button"
                              onClick={() => toggleTable(selected)}
                              disabled={busy}
                            >
                              Expose {selected.table}
                            </Button>
                          </div>
                        )
                      ) : (
                        <p className="share-cols-empty muted">No tables in the catalog yet.</p>
                      )}
                    </section>
                  </div>

                  <footer className="share-footer">
                    <div className="share-footer-meta">
                      <span>
                        {exposed} exposed table{exposed === 1 ? "" : "s"}
                      </span>
                      <span className="muted">Default: nothing exposed</span>
                    </div>
                    <div className="onboard-actions">
                      <Button type="button" onClick={() => go(3)} disabled={busy || exposed === 0}>
                        Continue to Connect AI
                      </Button>
                      {exposed === 0 ? (
                        <p className="onboard-actions-lock muted">
                          Expose at least one table before continuing.
                        </p>
                      ) : null}
                    </div>
                  </footer>
                </>
              );
            })()}

            {message ? <p className="muted">{message}</p> : null}
            {error ? <p className="danger">{error}</p> : null}
          </div>
        ) : null}

        {step === 3 ? (
          <div className="onboard-card onboard-card-wide stack">
            <div className="connect-title-row">
              <span className="connect-optional">Optional</span>
              <h1>Connect an AI client</h1>
            </div>
            <p className="lead">
              Your database rules are already set. Connecting an AI client is optional: useful to
              try a first question, not required to finish admin setup. You can do this later from
              Connect.
            </p>

            <ul className="connect-list">
              {(
                [
                  {
                    id: "claude-code" as const,
                    title: "Claude Code",
                    body: "Recommended. Copy a setup prompt, paste it into Claude Code in the project you want: it configures MCP for that project only.",
                    note: null,
                    primary: true,
                    cta: "Generate setup prompt",
                  },
                  {
                    id: "copilot" as const,
                    title: "GitHub Copilot",
                    body: "Copy a setup prompt and paste it into Copilot Chat for this workspace.",
                    note: null,
                    primary: false,
                    cta: "Generate setup prompt",
                  },
                  {
                    id: "cursor" as const,
                    title: "Cursor",
                    body: "Copy a setup prompt and paste it into Cursor Agent for this project.",
                    note: null,
                    primary: false,
                    cta: "Generate setup prompt",
                  },
                ] as const
              ).map((item) => {
                const open = connectClient === item.id && Boolean(setupPrompt || snippet);
                return (
                  <li key={item.id} className={`connect-item${open ? " active" : ""}`}>
                    <div className="connect-item-main">
                      <div className="connect-item-copy">
                        <strong>{item.title}</strong>
                        <span className="muted">{item.body}</span>
                        {item.note ? <span className="muted">{item.note}</span> : null}
                      </div>
                      <Button
                        type="button"
                        variant={item.primary ? "primary" : "ghost"}
                        onClick={() => mintConnect(item.id)}
                        disabled={busy}
                      >
                        {busy && connectClient === item.id ? "Preparing…" : item.cta}
                      </Button>
                    </div>
                    {open ? (
                      <div className="connect-config">
                        <ol className="connect-howto">
                          <li>
                            <strong>Copy</strong> the prompt below.
                          </li>
                          <li>
                            Open {clientLabel(item.id)} <strong>inside the project</strong> where
                            Facet should be available.
                          </li>
                          <li>
                            Paste the prompt and let it configure MCP{" "}
                            <strong>for that project only</strong>
                            {item.id === "claude-code" ? (
                              <>
                                {" "}
                                (never <code className="mono">--scope user</code>)
                              </>
                            ) : null}
                            .
                          </li>
                          <li>
                            When it answers with your tables, Facet detects the handshake and opens
                            Ready.
                          </li>
                        </ol>
                        <div className="connect-config-bar">
                          <span className="muted">Paste this into {clientLabel(item.id)}</span>
                          <button
                            type="button"
                            className="connect-copy"
                            onClick={copySetupPrompt}
                          >
                            {copied ? "Copied" : "Copy prompt"}
                          </button>
                        </div>
                        <pre className="onboard-sql connect-config-pre connect-prompt-pre">
                          {setupPrompt || snippet}
                        </pre>
                        <button
                          type="button"
                          className="connect-raw-toggle"
                          onClick={() => setShowRawJson((v) => !v)}
                        >
                          {showRawJson ? "Hide raw MCP JSON" : "Show raw MCP JSON"}
                        </button>
                        {showRawJson ? (
                          <pre className="onboard-sql connect-config-pre">{snippet}</pre>
                        ) : null}
                        {message ? <p className="muted connect-config-msg">{message}</p> : null}
                        {listenState === "waiting" ? (
                          <div className="connect-listen waiting" role="status">
                            <span className="connect-listen-dot" aria-hidden />
                            <div>
                              <strong>Waiting for first request</strong>
                              <p className="muted">
                                Paste the prompt in {clientLabel(item.id)}. This page stays here and
                                confirms when Facet receives the handshake.
                              </p>
                            </div>
                          </div>
                        ) : null}
                        {listenState === "seen" ? (
                          <div className="connect-listen seen" role="status">
                            <strong>First request received</strong>
                            <p className="muted">
                              Facet saw the MCP handshake from {clientLabel(item.id)}. Connection
                              looks good. Continue when you are ready.
                            </p>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>

            {error ? <p className="danger">{error}</p> : null}

            <div className="onboard-actions">
              <Button type="button" onClick={() => go(4)} disabled={busy}>
                {listenState === "seen"
                  ? "Continue"
                  : listenState === "waiting"
                    ? "Skip and continue"
                    : "Continue"}
              </Button>
              <p className="onboard-actions-lock muted">
                {listenState === "seen"
                  ? "AI client connected. Next step opens the dashboard."
                  : listenState === "waiting"
                    ? "Still waiting for the first AI request, or skip and finish now."
                    : "You can skip AI setup and finish workspace configuration now."}
              </p>
            </div>
          </div>
        ) : null}

        {step === 4 ? (
          <div className="onboard-card stack">
            <div className="connect-title-row">
              <span className="connect-optional connect-done-pill">Setup complete</span>
              <h1>Open the dashboard</h1>
            </div>
            <p className="lead">
              Your workspace is configured. Overview shows health, what is shared, and recent
              questions.
            </p>
            <div className="onboard-actions">
              <Button type="button" onClick={finish}>
                Open the dashboard
              </Button>
            </div>
          </div>
        ) : null}
      </main>
    </div>
  );
}
