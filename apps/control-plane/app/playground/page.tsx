"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";
import { isAdmin, isEditor } from "../../lib/roles";

type ColumnPolicyEffect = {
  column: string;
  action: "excluded" | "masked";
  table?: string | null;
  message?: string;
};

type QueryResult = {
  ok: boolean;
  rows?: Array<Record<string, unknown>>;
  message?: string;
  rewritten_sql?: string;
  row_count?: number;
  notes?: string[];
  column_policy?: {
    excluded?: ColumnPolicyEffect[];
    masked?: ColumnPolicyEffect[];
  };
  meta?: { plan_cost?: number; role?: string };
  acting_as_group?: string | null;
  acting_as_self?: boolean;
  intent?: string;
};

type SubjectGroup = { id: string; label: string };

type PlaygroundDraft = {
  intent: string;
  sql: string;
  asGroup: string;
};

type PlaygroundRun = {
  id: string;
  ts: number;
  intent: string;
  sql: string;
  asGroup: string;
  result: QueryResult;
};

const DRAFT_KEY = "facet_playground_draft";
const HISTORY_KEY = "facet_playground_history";
const HISTORY_MAX = 30;

// Drafts and history are kept per signed-in user: on a shared browser the next
// person must not see the previous one's SQL.
function scopedKey(base: string, userId: string): string {
  return `${base}:${userId}`;
}

function dropUnscopedKeys() {
  try {
    localStorage.removeItem(DRAFT_KEY);
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    /* ignore */
  }
}

function loadDraft(key: string): PlaygroundDraft {
  if (typeof window === "undefined") return { intent: "", sql: "", asGroup: "" };
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return { intent: "", sql: "", asGroup: "" };
    const parsed = JSON.parse(raw) as PlaygroundDraft;
    return {
      intent: parsed.intent || "",
      sql: parsed.sql || "",
      asGroup: parsed.asGroup || "",
    };
  } catch {
    return { intent: "", sql: "", asGroup: "" };
  }
}

function loadHistory(key: string): PlaygroundRun[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as PlaygroundRun[];
    return Array.isArray(parsed) ? parsed.slice(0, HISTORY_MAX) : [];
  } catch {
    return [];
  }
}

function effectsFromResult(result: QueryResult | null): {
  excluded: ColumnPolicyEffect[];
  masked: ColumnPolicyEffect[];
} {
  if (!result) return { excluded: [], masked: [] };
  const excluded = [...(result.column_policy?.excluded || [])];
  const masked = [...(result.column_policy?.masked || [])];
  // Defensive: recover from notes if an older gateway omitted column_policy
  for (const note of result.notes || []) {
    const ex = note.match(/Column `([^`]+)` was excluded/i);
    if (ex && !excluded.some((e) => e.column === ex[1])) {
      excluded.push({
        column: ex[1],
        action: "excluded",
        message: note,
      });
    }
    const msk = note.match(/Column `([^`]+)` was pseudonymized/i);
    if (msk && !masked.some((e) => e.column === msk[1])) {
      masked.push({
        column: msk[1],
        action: "masked",
        message: note,
      });
    }
  }
  return { excluded, masked };
}

/** Highlight excluded / masked identifiers inside the displayed SQL. */
function AnnotatedSql({
  sql,
  excluded,
  masked,
}: {
  sql: string;
  excluded: string[];
  masked: string[];
}) {
  const patterns = [
    ...excluded.map((c) => ({ col: c, kind: "excluded" as const })),
    ...masked.map((c) => ({ col: c, kind: "masked" as const })),
  ].filter((p) => p.col);
  if (!patterns.length) {
    return <pre className="pg-sql">{sql}</pre>;
  }
  const re = new RegExp(
    `\\b(${patterns.map((p) => p.col.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})\\b`,
    "gi",
  );
  const kindByLower = new Map(
    patterns.map((p) => [p.col.toLowerCase(), p.kind] as const),
  );
  const parts: Array<{ text: string; kind?: "excluded" | "masked" }> = [];
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(sql))) {
    if (m.index > last) parts.push({ text: sql.slice(last, m.index) });
    parts.push({
      text: m[0],
      kind: kindByLower.get(m[0].toLowerCase()),
    });
    last = m.index + m[0].length;
  }
  if (last < sql.length) parts.push({ text: sql.slice(last) });
  return (
    <pre className="pg-sql">
      {parts.map((p, i) =>
        p.kind ? (
          <mark key={i} className={p.kind === "excluded" ? "pg-sql-ex" : "pg-sql-msk"}>
            {p.text}
          </mark>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </pre>
  );
}

export default function PlaygroundPage() {
  const [intent, setIntent] = useState("");
  const [sql, setSql] = useState("");
  const [asGroup, setAsGroup] = useState<string>("");
  const [groups, setGroups] = useState<SubjectGroup[]>([]);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [reveal, setReveal] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [history, setHistory] = useState<PlaygroundRun[]>([]);
  const [hydrated, setHydrated] = useState(false);
  const [sqlOpen, setSqlOpen] = useState(true);
  const [viewerIsAdmin, setViewerIsAdmin] = useState(false);
  // Only admins and editors may run as a data group; the API refuses everyone else.
  const [canImpersonate, setCanImpersonate] = useState(false);
  const [userId, setUserId] = useState<string>("");

  useEffect(() => {
    dropUnscopedKeys();
    api<{ principal?: { id?: string; roles?: string[] } }>("/me")
      .then((r) => {
        const roles = r.principal?.roles;
        const id = r.principal?.id || "anonymous";
        const editor = isEditor(roles);
        setViewerIsAdmin(isAdmin(roles));
        setCanImpersonate(editor);
        setUserId(id);
        const draft = loadDraft(scopedKey(DRAFT_KEY, id));
        setIntent(draft.intent);
        setSql(draft.sql);
        setAsGroup(editor ? draft.asGroup : "");
        setHistory(loadHistory(scopedKey(HISTORY_KEY, id)));
        setHydrated(true);
        if (editor) {
          api<{ groups: SubjectGroup[] }>("/access/subjects")
            .then((res) => setGroups(res.groups || []))
            .catch(() => setGroups([]));
        }
      })
      .catch(() => {
        setViewerIsAdmin(false);
        setCanImpersonate(false);
      });
  }, []);

  useEffect(() => {
    if (!hydrated || !userId) return;
    try {
      localStorage.setItem(
        scopedKey(DRAFT_KEY, userId),
        JSON.stringify({ intent, sql, asGroup } satisfies PlaygroundDraft),
      );
    } catch {
      /* ignore quota */
    }
  }, [intent, sql, asGroup, hydrated, userId]);

  async function run() {
    setLoading(true);
    setError(null);
    setReveal(null);
    try {
      const res = await api<QueryResult>("/playground", {
        method: "POST",
        body: JSON.stringify({
          sql,
          intent,
          as_group: asGroup || null,
        }),
      });
      setResult(res);
      setSqlOpen(true);
      const entry: PlaygroundRun = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        ts: Date.now(),
        intent,
        sql,
        asGroup,
        result: res,
      };
      setHistory((prev) => {
        const next = [entry, ...prev].slice(0, HISTORY_MAX);
        try {
          // Persist SQL metadata only. Result rows stay in memory for this session.
          localStorage.setItem(
            scopedKey(HISTORY_KEY, userId),
            JSON.stringify(
              next.map((run) => ({
                id: run.id,
                ts: run.ts,
                intent: run.intent,
                sql: run.sql,
                asGroup: run.asGroup,
                result: {
                  ok: run.result.ok,
                  rows: [],
                  row_count: run.result.row_count,
                  rewritten_sql: run.result.rewritten_sql,
                  notes: run.result.notes,
                },
              })),
            ),
          );
        } catch {
          /* ignore */
        }
        return next;
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Query failed");
    } finally {
      setLoading(false);
    }
  }

  async function openReveal(token: string) {
    const res = await api<{ ok: boolean; value?: string; message?: string }>(
      `/reveal?token=${encodeURIComponent(token)}`,
    );
    setReveal(res.ok ? String(res.value) : res.message || "Reveal failed");
  }

  function restoreRun(run: PlaygroundRun) {
    setIntent(run.intent);
    setSql(run.sql);
    setAsGroup(run.asGroup);
    setResult(run.result);
    setReveal(null);
    setError(null);
    setSqlOpen(true);
  }

  function clearHistory() {
    setHistory([]);
    try {
      if (userId) localStorage.removeItem(scopedKey(HISTORY_KEY, userId));
    } catch {
      /* ignore */
    }
  }

  const { excluded, masked } = useMemo(() => effectsFromResult(result), [result]);
  const hasColumnPolicy = excluded.length > 0 || masked.length > 0;
  const dataKeys = Object.keys(result?.rows?.[0] || {}).filter(
    (k) => !k.endsWith("__reveal"),
  );
  const tableHeaders = [
    ...excluded.map((e) => e.column),
    ...dataKeys.filter((k) => !excluded.some((e) => e.column === k)),
  ];
  const leftoverNotes = (result?.notes || []).filter(
    (n) => !n.includes("was excluded") && !n.includes("was pseudonymized"),
  );
  const subjectLabel = result?.acting_as_group
    ? `group ${result.acting_as_group}`
    : "your identity";

  return (
    <Shell>
      <PageHeader
        title="Playground"
        subtitle="Run SQL through Facet as yourself or as a data group - same pipeline as an AI client."
      />
      <div className="panel stack">
        {canImpersonate ? (
        <div className="pg-run-as">
          <span className="pg-run-as-label" id="pg-run-as-label">
            Run as
          </span>
          <div
            className="pg-run-as-chips"
            role="radiogroup"
            aria-labelledby="pg-run-as-label"
          >
            <button
              type="button"
              role="radio"
              aria-checked={!asGroup}
              className={`pg-run-as-chip${!asGroup ? " active" : ""}`}
              onClick={() => setAsGroup("")}
            >
              Myself
              <span className="pg-run-as-hint">Your session</span>
            </button>
            {(canImpersonate ? groups : []).map((g) => (
              <button
                key={g.id}
                type="button"
                role="radio"
                aria-checked={asGroup === g.id}
                className={`pg-run-as-chip${asGroup === g.id ? " active" : ""}`}
                onClick={() => setAsGroup(g.id)}
              >
                {g.label}
                <span className="pg-run-as-hint">Data group</span>
              </button>
            ))}
          </div>
        </div>
        ) : null}
        {asGroup ? (
          <p className="muted" style={{ margin: 0 }}>
            Impersonating <span className="mono">{asGroup}</span>. Results match what a member of
            that group would get via an AI client.
          </p>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            Running as your signed-in identity
            {viewerIsAdmin
              ? ", including Workspace admin table rules from Data & Permissions."
              : "."}
          </p>
        )}
        {canImpersonate && groups.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No data groups yet. Create one under People & Access to test group permissions here.
          </p>
        ) : null}
        <label>
          Intent (plain language for audit)
          <input
            value={intent}
            onChange={(e) => setIntent(e.target.value)}
            placeholder="Why is this query being run?"
          />
        </label>
        <label>
          SQL
          <textarea
            rows={6}
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            className="mono"
            placeholder="SELECT …"
          />
        </label>
        <div className="row">
          <Button type="button" onClick={run} disabled={loading || !sql.trim()}>
            {loading ? "Running…" : asGroup ? `Run as ${asGroup}` : "Run query"}
          </Button>
          <span className="muted" style={{ fontSize: "0.8rem" }}>
            Draft auto-saved locally. Runs stay here
            {viewerIsAdmin ? " and in Audit" : " and in My activity"}.
          </span>
        </div>
        {error ? <p className="danger">{error}</p> : null}
      </div>

      {result ? (
        <div className="panel stack">
          <div className="row" style={{ gap: "0.5rem", flexWrap: "wrap" }}>
            {result.acting_as_group ? (
              <Badge tone="warn">as group · {result.acting_as_group}</Badge>
            ) : (
              <Badge tone="neutral">as self</Badge>
            )}
            {result.ok ? (
              <Badge tone="ok">Allowed</Badge>
            ) : (
              <Badge tone="danger">Blocked / failed</Badge>
            )}
            {result.ok && excluded.length > 0 ? (
              <Badge tone="danger">
                {excluded.length} column{excluded.length > 1 ? "s" : ""} hidden
              </Badge>
            ) : null}
            {result.ok && masked.length > 0 ? (
              <Badge tone="warn">
                {masked.length} masked
              </Badge>
            ) : null}
          </div>

          {result.ok ? (
            <>
              {hasColumnPolicy ? (
                <div className="pg-column-policy" role="status" aria-live="polite">
                  <div className="pg-column-policy-head">
                    <Badge tone="danger">Hidden by policy</Badge>
                    <strong>
                      Facet removed{" "}
                      {excluded.map((e) => e.column).join(", ") || "columns"} before returning
                      rows
                    </strong>
                  </div>
                  <p className="pg-column-policy-lead">
                    {subjectLabel} cannot read{" "}
                    {excluded.length === 1 ? (
                      <>
                        <code className="mono">{excluded[0].column}</code>
                      </>
                    ) : (
                      "these fields"
                    )}
                    {excluded[0]?.table ? (
                      <>
                        {" "}
                        on <span className="mono">{excluded[0].table}</span>
                      </>
                    ) : null}
                    . The SQL below still mentions them, but values were stripped so the AI
                    client never sees them.
                  </p>
                  {excluded.length ? (
                    <ul className="pg-column-policy-list">
                      {excluded.map((e) => (
                        <li key={`ex-${e.column}`}>
                          <code className="mono">{e.column}</code>
                          <span className="pg-col-excluded-tag">excluded</span>
                          {e.table ? <span className="muted"> · {e.table}</span> : null}
                          <span className="muted">
                            {" "}
                            - no access for {subjectLabel}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  {masked.length ? (
                    <ul className="pg-column-policy-list">
                      {masked.map((e) => (
                        <li key={`msk-${e.column}`}>
                          <code className="mono">{e.column}</code>
                          <span className="pg-col-masked-tag">masked</span>
                          {e.table ? <span className="muted"> · {e.table}</span> : null}
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              ) : null}

              <p className="muted" style={{ margin: 0 }}>
                {result.row_count} rows
                {result.meta?.plan_cost != null ? ` · plan cost ${result.meta.plan_cost}` : ""}
                {result.meta?.role ? ` · db role ${result.meta.role}` : ""}
              </p>

              {leftoverNotes.length ? (
                <ul className="muted" style={{ margin: 0, paddingLeft: "1.1rem" }}>
                  {leftoverNotes.map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
              ) : null}

              {result.rewritten_sql ? (
                <div className="pg-sql-block">
                  <button
                    type="button"
                    className="pg-sql-toggle"
                    aria-expanded={sqlOpen}
                    onClick={() => setSqlOpen((v) => !v)}
                  >
                    {sqlOpen ? "Hide processed SQL" : "Show processed SQL"}
                    {excluded.length ? (
                      <span className="muted">
                        · {excluded.map((e) => e.column).join(", ")} marked as excluded
                      </span>
                    ) : null}
                  </button>
                  {sqlOpen ? (
                    <AnnotatedSql
                      sql={result.rewritten_sql}
                      excluded={excluded.map((e) => e.column)}
                      masked={masked.map((e) => e.column)}
                    />
                  ) : null}
                </div>
              ) : null}

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      {tableHeaders.map((k) => {
                        const isExcluded = excluded.some((e) => e.column === k);
                        return (
                          <th
                            key={k}
                            className={isExcluded ? "pg-col-excluded" : undefined}
                            title={
                              isExcluded
                                ? "Excluded by column policy for this group"
                                : undefined
                            }
                          >
                            {k}
                            {isExcluded ? (
                              <span className="pg-col-excluded-tag">excluded</span>
                            ) : null}
                          </th>
                        );
                      })}
                    </tr>
                  </thead>
                  <tbody>
                    {(result.rows || []).map((row, i) => (
                      <tr key={i}>
                        {tableHeaders.map((k) => {
                          const isExcluded = excluded.some((e) => e.column === k);
                          if (isExcluded) {
                            return (
                              <td key={k} className="pg-col-excluded">
                                <span
                                  className="pg-col-excluded-cell"
                                  title="Not returned for this group"
                                >
                                  hidden
                                </span>
                              </td>
                            );
                          }
                          const v = row[k];
                          const revealKey = row[`${k}__reveal`];
                          return (
                            <td key={k}>
                              {typeof revealKey === "string" ? (
                                <button
                                  type="button"
                                  className="btn btn-ghost"
                                  onClick={() =>
                                    openReveal(
                                      String(revealKey).split("token=").pop() || "",
                                    )
                                  }
                                >
                                  Open in Facet
                                </button>
                              ) : (
                                <span className="mono">{String(v)}</span>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {reveal ? (
                <p>
                  Revealed value (never sent to the AI):{" "}
                  <strong className="mono">{reveal}</strong>
                </p>
              ) : null}
            </>
          ) : (
            <p className="danger">{result.message}</p>
          )}
        </div>
      ) : null}

      {history.length > 0 ? (
        <section className="pg-history" aria-label="Playground history">
          <div className="pg-history-head">
            <div>
              <h2>Saved runs</h2>
              <p className="muted">
                Kept in this browser. Each run is also recorded in Audit & Activity as client
                playground.
              </p>
            </div>
            <button type="button" className="pg-history-clear" onClick={clearHistory}>
              Clear local history
            </button>
          </div>
          <div className="pg-history-list">
            {history.map((run) => {
              const fx = effectsFromResult(run.result);
              const when = new Date(run.ts).toLocaleString(undefined, {
                month: "short",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              });
              return (
                <button
                  key={run.id}
                  type="button"
                  className="pg-history-item"
                  onClick={() => restoreRun(run)}
                >
                  <span className="mono muted">{when}</span>
                  <span className="pg-history-main">
                    <strong>{run.asGroup ? `as ${run.asGroup}` : "as self"}</strong>
                    <span className="muted">
                      {run.intent || "Playground query"}
                      {fx.excluded.length
                        ? ` · hid ${fx.excluded.map((e) => e.column).join(", ")}`
                        : ""}
                    </span>
                  </span>
                  <Badge
                    tone={
                      !run.result.ok
                        ? "danger"
                        : fx.excluded.length
                          ? "warn"
                          : "ok"
                    }
                  >
                    {!run.result.ok
                      ? "Blocked"
                      : fx.excluded.length
                        ? `${fx.excluded.length} hidden`
                        : "Allowed"}
                  </Badge>
                </button>
              );
            })}
          </div>
        </section>
      ) : null}
    </Shell>
  );
}
