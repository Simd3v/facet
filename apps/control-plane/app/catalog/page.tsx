"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge, Button, EmptyState, PageHeader } from "@facet/ui";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";

type CatalogColumn = {
  column: string;
  data_type?: string | null;
  description?: string | null;
  synonyms?: string[];
  documented?: boolean;
};

type CatalogTable = {
  schema: string;
  table: string;
  key: string;
  label: string;
  description?: string | null;
  column_count: number;
  queries: number;
  coverage: number;
  status: string;
  undocumented_columns: string[];
  columns: CatalogColumn[];
};

type CatalogSummary = {
  tables: number;
  documentation: number;
  queries: number;
  needs_work: number;
};

type CatalogResponse = {
  summary: CatalogSummary;
  tables: CatalogTable[];
  groups: string[];
};

type PreviewColumn = {
  column: string;
  description?: string | null;
  visibility: "accessible" | "masked" | string;
};

type PreviewTable = {
  table: string;
  label: string;
  description?: string | null;
  access_label: string;
  aggregate_only?: boolean;
  columns: PreviewColumn[];
};

type PreviewResponse = {
  group: string;
  tables: PreviewTable[];
  raw?: unknown;
};

function statusTone(status?: string): "ok" | "warn" | "danger" | "neutral" {
  if (status === "complete") return "ok";
  if (status === "partial") return "warn";
  if (status === "incomplete" || status === "missing") return "danger";
  return "neutral";
}

function statusLabel(status?: string): string {
  if (status === "complete") return "Documented";
  if (status === "partial") return "Partial";
  if (status === "incomplete") return "Incomplete";
  if (status === "missing") return "Needs documentation";
  return status || "Unknown";
}

function pct(n: number): string {
  return `${Math.round((n || 0) * 100)}%`;
}

export default function CatalogPage() {
  const [data, setData] = useState<CatalogResponse | null>(null);
  const [selectedKey, setSelectedKey] = useState("");
  const [filter, setFilter] = useState("");
  const [previewGroup, setPreviewGroup] = useState("");
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [rawOpen, setRawOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [label, setLabel] = useState("");
  const [description, setDescription] = useState("");
  const [colDocs, setColDocs] = useState<
    Record<string, { description: string; synonyms: string }>
  >({});

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api<CatalogResponse>("/catalog?period_days=7");
      setData(res);
      const groups = res.groups || [];
      setPreviewGroup((g) => g || groups[0] || "");
      setSelectedKey((prev) => {
        if (prev && res.tables.some((t) => t.key === prev)) return prev;
        return res.tables[0]?.key || "";
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load catalog");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!previewGroup || !previewOpen) return;
    api<PreviewResponse>(`/catalog/preview?group=${encodeURIComponent(previewGroup)}`)
      .then(setPreview)
      .catch(() => setPreview(null));
  }, [previewGroup, previewOpen]);

  const selected = useMemo(
    () => data?.tables.find((t) => t.key === selectedKey) || null,
    [data, selectedKey],
  );

  const navTables = useMemo(() => {
    const tables = [...(data?.tables || [])];
    // Already sorted by urgency from API; keep that order.
    const q = filter.trim().toLowerCase();
    if (!q) return tables;
    return tables.filter(
      (t) =>
        t.label.toLowerCase().includes(q) ||
        t.key.toLowerCase().includes(q) ||
        t.table.toLowerCase().includes(q),
    );
  }, [data, filter]);

  useEffect(() => {
    if (!selected) return;
    setLabel(selected.label || "");
    setDescription(selected.description || "");
    const next: Record<string, { description: string; synonyms: string }> = {};
    for (const c of selected.columns) {
      next[c.column] = {
        description: c.description || "",
        synonyms: (c.synonyms || []).join(", "),
      };
    }
    setColDocs(next);
    setSavedMsg(null);
  }, [selected]);

  async function saveDocs() {
    if (!selected) return;
    setSaving(true);
    setError(null);
    setSavedMsg(null);
    try {
      await api("/catalog/docs", {
        method: "POST",
        body: JSON.stringify({
          schema: selected.schema,
          table: selected.table,
          label,
          description,
          columns: Object.entries(colDocs).map(([column, v]) => ({
            column,
            description: v.description,
            synonyms: v.synonyms,
          })),
        }),
      });
      await load();
      setSavedMsg("Saved");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  const summary = data?.summary;
  const previewForTable = preview?.tables.find((t) => t.table === selected?.key);

  return (
    <Shell>
      <PageHeader
        title="Catalog"
        subtitle="Business knowledge and schema documentation for AI agents."
      />

      <div className="cat">
        <header className="cat-kpis" aria-label="Catalog summary">
          <div className="cat-kpi">
            <span className="cat-kpi-label">Tables</span>
            <strong className="cat-kpi-value">{summary?.tables ?? "-"}</strong>
          </div>
          <div className="cat-kpi">
            <span className="cat-kpi-label">Documentation</span>
            <strong className="cat-kpi-value">
              {summary ? pct(summary.documentation) : "-"}
            </strong>
          </div>
          <div className="cat-kpi">
            <span className="cat-kpi-label">Queries / 7d</span>
            <strong className="cat-kpi-value">{summary?.queries ?? "-"}</strong>
          </div>
          <div className="cat-kpi">
            <span className="cat-kpi-label">Needs work</span>
            <strong className="cat-kpi-value">{summary?.needs_work ?? "-"}</strong>
          </div>
        </header>

        {error ? <p className="danger">{error}</p> : null}
        {loading && !data ? <p className="muted">Loading catalog…</p> : null}

        {!loading && (!data?.tables || data.tables.length === 0) ? (
          <EmptyState
            title="No exposed tables yet"
            body="Expose tables under Data & Permissions, then document their meaning here."
          />
        ) : (
          <div className="cat-work">
            <nav className="cat-nav" aria-label="Tables">
              <div className="cat-nav-head">
                <h2>Tables</h2>
                <input
                  className="cat-nav-filter"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="Filter…"
                  aria-label="Filter tables"
                />
              </div>
              <ul className="cat-nav-list">
                {navTables.map((t) => {
                  const on = t.key === selectedKey;
                  return (
                    <li key={t.key}>
                      <button
                        type="button"
                        className={on ? "cat-nav-item is-on" : "cat-nav-item"}
                        onClick={() => setSelectedKey(t.key)}
                      >
                        <span className="cat-nav-title">
                          <strong>{t.label}</strong>
                          <span className="mono muted">{t.key}</span>
                        </span>
                        <span className="cat-nav-meta">
                          <span className="muted">
                            {t.queries} {t.queries === 1 ? "query" : "queries"} ·{" "}
                            {pct(t.coverage)}
                          </span>
                          <Badge tone={statusTone(t.status)}>
                            {statusLabel(t.status)}
                          </Badge>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </nav>

            <main className="cat-editor" aria-label="Documentation editor">
              {!selected ? (
                <p className="muted">Select a table to document.</p>
              ) : (
                <>
                  <header className="cat-editor-head">
                    <div>
                      <p className="cat-tech mono muted">{selected.key}</p>
                      <h2>{label || selected.label}</h2>
                      <div className="cat-editor-meta">
                        <Badge tone={statusTone(selected.status)}>
                          {statusLabel(selected.status)}
                        </Badge>
                        <span className="muted">
                          {selected.column_count} columns · {selected.queries} queries ·{" "}
                          {pct(selected.coverage)} documented
                        </span>
                      </div>
                    </div>
                    <div className="cat-editor-actions">
                      {savedMsg ? <span className="ok-msg">{savedMsg}</span> : null}
                      <Button type="button" onClick={saveDocs} disabled={saving}>
                        {saving ? "Saving…" : "Save documentation"}
                      </Button>
                    </div>
                  </header>

                  <section className="cat-block" aria-labelledby="cat-biz">
                    <h3 id="cat-biz">Business context</h3>
                    <label className="cat-field">
                      Business name
                      <input
                        value={label}
                        onChange={(e) => setLabel(e.target.value)}
                        placeholder="e.g. Invoices"
                      />
                    </label>
                    <label className="cat-field">
                      Business description
                      <textarea
                        rows={3}
                        value={description}
                        onChange={(e) => setDescription(e.target.value)}
                        placeholder="Describe the business meaning of this table…"
                      />
                    </label>
                  </section>

                  <section className="cat-block" aria-labelledby="cat-cols">
                    <div className="cat-block-head">
                      <h3 id="cat-cols">Column definitions</h3>
                      <p className="muted">
                        Business meaning and synonyms. Types stay technical metadata.
                      </p>
                    </div>
                    <div className="cat-cols">
                      <div className="cat-cols-row cat-cols-head" aria-hidden>
                        <span>Column</span>
                        <span>Type</span>
                        <span>Description</span>
                        <span>Synonyms</span>
                      </div>
                      {selected.columns.map((c) => {
                        const doc = colDocs[c.column] || {
                          description: "",
                          synonyms: "",
                        };
                        const empty = !doc.description.trim();
                        return (
                          <div
                            key={c.column}
                            className={empty ? "cat-cols-row is-gap" : "cat-cols-row"}
                          >
                            <span className="mono cat-cols-name">{c.column}</span>
                            <span className="mono muted">{c.data_type || "-"}</span>
                            <input
                              value={doc.description}
                              onChange={(e) =>
                                setColDocs((prev) => ({
                                  ...prev,
                                  [c.column]: { ...doc, description: e.target.value },
                                }))
                              }
                              placeholder="Business meaning"
                              aria-label={`Description for ${c.column}`}
                            />
                            <input
                              value={doc.synonyms}
                              onChange={(e) =>
                                setColDocs((prev) => ({
                                  ...prev,
                                  [c.column]: { ...doc, synonyms: e.target.value },
                                }))
                              }
                              placeholder="CA, revenue…"
                              aria-label={`Synonyms for ${c.column}`}
                            />
                          </div>
                        );
                      })}
                    </div>
                  </section>

                  <section className="cat-secondary" aria-label="Secondary tools">
                    <button
                      type="button"
                      className="cat-disclosure"
                      aria-expanded={previewOpen}
                      onClick={() => setPreviewOpen((v) => !v)}
                    >
                      <span>
                        Agent preview
                        <span className="muted"> · Advanced</span>
                      </span>
                      <span className="muted">
                        {previewOpen ? "Hide" : "Show"} · permissions from Data & Permissions
                      </span>
                    </button>

                    {previewOpen ? (
                      <div className="cat-preview">
                        <div className="cat-preview-toolbar">
                          <label className="cat-field cat-field-inline">
                            Preview as
                            <select
                              value={previewGroup}
                              onChange={(e) => setPreviewGroup(e.target.value)}
                            >
                              {(data?.groups || []).map((g) => (
                                <option key={g} value={g}>
                                  {g}
                                </option>
                              ))}
                            </select>
                          </label>
                          <p className="muted cat-preview-note">
                            What this group’s agent can understand and see. Access rules are
                            owned by Data & Permissions.
                          </p>
                        </div>

                        {!previewForTable ? (
                          <p className="muted">
                            {preview
                              ? `No access to ${selected.key} for ${previewGroup}.`
                              : "Loading preview…"}
                          </p>
                        ) : (
                          <div className="cat-preview-body">
                            <div className="cat-preview-status">
                              <strong>{previewForTable.label}</strong>
                              <Badge
                                tone={previewForTable.aggregate_only ? "warn" : "ok"}
                              >
                                {previewForTable.access_label}
                              </Badge>
                            </div>
                            <ul className="cat-preview-cols">
                              {previewForTable.columns.map((c) => (
                                <li key={c.column}>
                                  <code className="mono">{c.column}</code>
                                  <Badge
                                    tone={c.visibility === "masked" ? "warn" : "ok"}
                                  >
                                    {c.visibility === "masked" ? "Masked" : "Accessible"}
                                  </Badge>
                                  <span className="muted">
                                    {c.description || "No description"}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        <button
                          type="button"
                          className="cat-disclosure cat-disclosure-nested"
                          aria-expanded={rawOpen}
                          onClick={() => setRawOpen((v) => !v)}
                        >
                          <span>Technical JSON</span>
                          <span className="muted">
                            {rawOpen ? "Hide" : "Show"} agent schema payload
                          </span>
                        </button>
                        {rawOpen ? (
                          <pre className="cat-raw">
                            {JSON.stringify(
                              previewForTable || preview?.raw || preview?.tables,
                              null,
                              2,
                            )}
                          </pre>
                        ) : null}
                      </div>
                    ) : null}
                  </section>
                </>
              )}
            </main>
          </div>
        )}
      </div>
    </Shell>
  );
}
