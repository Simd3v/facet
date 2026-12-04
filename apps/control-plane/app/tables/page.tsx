"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { Suspense, useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "next/navigation";
import { Badge, Button, EmptyState, PageHeader } from "@facet/ui";
import { OverlayPortal } from "@/components/OverlayPortal";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { isAdmin, isEditor } from "@/lib/roles";

type PendingRequest = {
  id: string;
  group: string;
  schema_name: string;
  table: string;
  column?: string | null;
  status: string;
};

type ColumnRow = {
  column: string;
  sensitivity?: string;
  access?: string;
  admin_access?: string;
  description?: string | null;
};

type AccessMode = "full" | "aggregate_only" | "denied";

type TableRow = {
  schema_name: string;
  table: string;
  exposed: boolean;
  shared?: boolean;
  access_mode?: AccessMode;
  admin_access_mode?: AccessMode;
  diverged_from_admin?: boolean;
  aggregate_only?: boolean;
  min_group_size?: number;
  in_catalog?: boolean;
  likely_personal?: boolean;
  description?: string;
  columns?: ColumnRow[];
};

type SubjectGroup = {
  id: string;
  label: string;
  kind: "group";
  shared_tables: number;
};

type SubjectPerson = {
  id: string;
  label: string;
  kind: "person";
  groups: string[];
  roles?: string[];
};

/** Virtual subject: IAM Admin role (not a data group). */
const ADMIN_SUBJECT = "__role:admin__";

function modeOf(t: TableRow): AccessMode {
  if (t.access_mode === "full" || t.access_mode === "aggregate_only" || t.access_mode === "denied") {
    return t.access_mode;
  }
  if (t.aggregate_only) return "aggregate_only";
  return t.shared || t.exposed ? "full" : "denied";
}

/** Higher = more restrictive. Editors may only move access upward. */
function modeRank(mode: AccessMode): number {
  if (mode === "denied") return 2;
  if (mode === "aggregate_only") return 1;
  return 0;
}

function columnRank(access: string): number {
  if (access === "hidden") return 2;
  if (access === "masked") return 1;
  return 0;
}

function TablesPageInner() {
  const searchParams = useSearchParams();
  const groupParam = searchParams.get("group");
  const [tables, setTables] = useState<TableRow[]>([]);
  const [groups, setGroups] = useState<SubjectGroup[]>([]);
  const [people, setPeople] = useState<SubjectPerson[]>([]);
  const [subject, setSubject] = useState<string>(groupParam || ADMIN_SUBJECT);
  const [openTable, setOpenTable] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [workspaceMinGroup, setWorkspaceMinGroup] = useState(5);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [viewerIsAdmin, setViewerIsAdmin] = useState(false);
  const [viewerCanEdit, setViewerCanEdit] = useState(false);
  const [requestOpen, setRequestOpen] = useState<{
    schema_name: string;
    table: string;
    column?: string;
  } | null>(null);
  const [requestMode, setRequestMode] = useState<AccessMode>("full");
  const [requestAccess, setRequestAccess] = useState<"visible" | "masked">("visible");
  const [requestReason, setRequestReason] = useState("");
  const [requestFlash, setRequestFlash] = useState<string | null>(null);
  const [pendingRequests, setPendingRequests] = useState<PendingRequest[]>([]);

  const isAdminView = subject === ADMIN_SUBJECT;
  const readOnly = !viewerCanEdit;

  const pendingByKey = useMemo(() => {
    const map = new Map<string, PendingRequest>();
    for (const r of pendingRequests) {
      if (r.status !== "pending") continue;
      if (subject && subject !== ADMIN_SUBJECT && r.group !== subject) continue;
      const key = r.column
        ? `${r.schema_name}.${r.table}.${r.column}`
        : `${r.schema_name}.${r.table}`;
      map.set(key, r);
    }
    return map;
  }, [pendingRequests, subject]);

  function pendingFor(schema: string, table: string, column?: string) {
    const key = column ? `${schema}.${table}.${column}` : `${schema}.${table}`;
    return pendingByKey.get(key) || null;
  }

  async function loadSubjects() {
    const res = await api<{
      groups: SubjectGroup[];
      people: SubjectPerson[];
      can_edit?: boolean;
    }>("/access/subjects");
    setGroups(res.groups);
    setPeople(res.people || []);
    return res;
  }

  async function loadPendingRequests() {
    try {
      const res = await api<{ requests: PendingRequest[] }>(
        "/access-requests?status=pending",
      );
      setPendingRequests(res.requests || []);
    } catch {
      setPendingRequests([]);
    }
  }

  async function loadTables(group: string) {
    const admin = group === ADMIN_SUBJECT;
    const res = await api<{
      tables: TableRow[];
      group: string | null;
      min_aggregation_group_size?: number;
      can_edit?: boolean;
      read_only?: boolean;
    }>(admin ? "/tables" : `/tables?group=${encodeURIComponent(group)}`);
    if (typeof res.min_aggregation_group_size === "number") {
      setWorkspaceMinGroup(res.min_aggregation_group_size);
    }
    if (typeof res.can_edit === "boolean") setViewerCanEdit(res.can_edit);
    const next = admin
      ? res.tables.map((t) => ({
          ...t,
          shared: true,
          exposed: true,
          access_mode: "full" as const,
          aggregate_only: false,
          columns: (t.columns || []).map((c) => ({ ...c, access: "visible" })),
        }))
      : res.tables;
    setTables(next);
    setOpenTable((prev) => {
      if (prev && next.some((t) => `${t.schema_name}.${t.table}` === prev)) return prev;
      const firstShared = next.find((t) => modeOf(t) !== "denied");
      const first = firstShared || next[0];
      return first ? `${first.schema_name}.${first.table}` : null;
    });
    setLoaded(true);
    return next;
  }

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const me = await api<{ principal?: { roles?: string[]; groups?: string[] } }>("/me");
        const asAdmin = isAdmin(me.principal?.roles);
        const canEdit = isEditor(me.principal?.roles);
        if (cancelled) return;
        setViewerIsAdmin(asAdmin);
        setViewerCanEdit(canEdit);
        const res = await loadSubjects();
        if (cancelled) return;
        const initial =
          groupParam && res.groups.some((g) => g.id === groupParam)
            ? groupParam
            : asAdmin
              ? ADMIN_SUBJECT
              : res.groups[0]?.id || "";
        setSubject(initial);
        if (initial) {
          await loadTables(initial);
          if (!canEdit) await loadPendingRequests();
        } else setLoaded(true);
      } catch (e) {
        console.error(e);
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "Could not load subjects");
        setLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!loaded || !subject) return;
    setBusy(true);
    setError(null);
    Promise.all([
      loadTables(subject),
      !viewerCanEdit ? loadPendingRequests() : Promise.resolve(),
    ])
      .catch((e) => setError(e instanceof Error ? e.message : "Could not load tables"))
      .finally(() => setBusy(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subject]);

  async function submitAccessRequest(e: FormEvent) {
    e.preventDefault();
    if (!requestOpen || !subject || subject === ADMIN_SUBJECT) return;
    setBusy(true);
    setError(null);
    setRequestFlash(null);
    try {
      await api("/access-requests", {
        method: "POST",
        body: JSON.stringify({
          group: subject,
          schema_name: requestOpen.schema_name,
          table: requestOpen.table,
          column: requestOpen.column || null,
          requested_table_mode: requestOpen.column ? "full" : requestMode,
          requested_column_access: requestOpen.column ? requestAccess : null,
          reason: requestReason,
        }),
      });
      setRequestFlash("Request sent. Editors and admins will review it.");
      setRequestOpen(null);
      setRequestReason("");
      await loadPendingRequests();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not submit request");
    } finally {
      setBusy(false);
    }
  }

  async function setTableMode(t: TableRow, mode: AccessMode) {
    if (isAdminView || readOnly) return;
    setBusy(true);
    setError(null);
    try {
      await api("/tables/expose", {
        method: "POST",
        body: JSON.stringify({
          schema_name: t.schema_name,
          table: t.table,
          mode,
          group: subject,
        }),
      });
      await loadTables(subject);
      await loadSubjects();
      setOpenTable(`${t.schema_name}.${t.table}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update table access");
    } finally {
      setBusy(false);
    }
  }

  async function setTableMinGroup(t: TableRow, value: number) {
    if (isAdminView || readOnly) return;
    const mode = modeOf(t);
    if (mode === "denied") return;
    setBusy(true);
    setError(null);
    try {
      await api("/tables/expose", {
        method: "POST",
        body: JSON.stringify({
          schema_name: t.schema_name,
          table: t.table,
          mode,
          group: subject,
          min_group_size: value,
        }),
      });
      await loadTables(subject);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update threshold");
    } finally {
      setBusy(false);
    }
  }

  async function setWorkspaceMin(value: number) {
    if (readOnly) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ min_aggregation_group_size: number }>("/workspace/privacy", {
        method: "PATCH",
        body: JSON.stringify({ min_aggregation_group_size: value }),
      });
      setWorkspaceMinGroup(res.min_aggregation_group_size);
      await loadTables(subject);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update workspace privacy");
    } finally {
      setBusy(false);
    }
  }

  async function setColumnAccess(t: TableRow, column: string, access: string) {
    if (isAdminView || readOnly) return;
    setBusy(true);
    setError(null);
    try {
      await api("/tables/column-access", {
        method: "POST",
        body: JSON.stringify({
          schema_name: t.schema_name,
          table: t.table,
          column,
          access,
          group: subject,
        }),
      });
      await loadTables(subject);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update column");
    } finally {
      setBusy(false);
    }
  }

  async function resetToAdmin(scope: "table" | "group") {
    if (isAdminView || readOnly || !subject) return;
    if (scope === "table" && !selected) return;
    setBusy(true);
    setError(null);
    try {
      await api("/tables/reset-to-admin", {
        method: "POST",
        body: JSON.stringify(
          scope === "table" && selected
            ? {
                group: subject,
                schema_name: selected.schema_name,
                table: selected.table,
              }
            : { group: subject },
        ),
      });
      await loadTables(subject);
      await loadSubjects();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not reset to admin baseline");
    } finally {
      setBusy(false);
    }
  }

  const selected =
    tables.find((t) => `${t.schema_name}.${t.table}` === openTable) || tables[0] || null;
  const selectedKey = selected ? `${selected.schema_name}.${selected.table}` : null;
  const selectedMode = selected ? modeOf(selected) : "denied";
  const selectedCeiling: AccessMode =
    selected?.admin_access_mode === "full" ||
    selected?.admin_access_mode === "aggregate_only" ||
    selected?.admin_access_mode === "denied"
      ? selected.admin_access_mode
      : "denied";
  const cols = selected?.columns || [];
  const isShared = selectedMode !== "denied";
  const isAggregate = selectedMode === "aggregate_only";
  const isFull = selectedMode === "full";
  const allowed = cols.filter((c) => (c.access || "visible") === "visible").length;
  const pseudonymized = cols.filter((c) => c.access === "masked").length;
  const excluded = cols.filter((c) => c.access === "hidden").length;
  const sharedCount = tables.filter((t) => modeOf(t) !== "denied").length;
  const divergedCount = tables.filter((t) => t.diverged_from_admin).length;
  const selectedDiverged = Boolean(selected?.diverged_from_admin);
  const members = isAdminView
    ? people.filter((p) => (p.roles || []).includes("admin"))
    : people.filter((p) => p.groups.includes(subject));
  const subjectLabel = isAdminView ? "Workspace admins" : subject;
  const tableMin =
    selected?.min_group_size != null ? selected.min_group_size : workspaceMinGroup;

  return (
    <Shell>
      <PageHeader
        title="Data & Permissions"
        subtitle={
          readOnly
            ? "Tables and columns you can query through Facet. Request more access when you need it."
            : "What data can each group access through AI clients?"
        }
      />

      {requestFlash ? <p className="people-flash">{requestFlash}</p> : null}

      <div className="perm-legend panel">
        <div>
          <strong>{readOnly ? "Your access" : "Workspace role"}</strong>
          <p className="muted">
            {readOnly
              ? "Read-only view of grants on your data groups. Denied or excluded items can be requested."
              : "What someone can do inside Facet (invite, configure, administer)."}
          </p>
        </div>
        <div>
          <strong>Data access group</strong>
          <p className="muted">
            {readOnly
              ? "Showing only groups you belong to."
              : viewerIsAdmin
                ? "Full access, aggregate-only analysis, or no access - per table, for AI clients."
                : "Editors can only tighten access (full → aggregate → denied). Ask an admin to grant more."}
          </p>
        </div>
      </div>

      <div className="perm-subject panel stack">
        <div className="perm-subject-head">
          <strong>{readOnly ? "Your data groups" : "Who gets access"}</strong>
          <span className="muted">
            {readOnly
              ? "Pick a group to see what you can query."
              : "Pick a subject, then set table access modes."}
          </span>
        </div>
        <div className="perm-subject-chips" role="listbox" aria-label="Access subject">
          {viewerIsAdmin ? (
            <button
              type="button"
              role="option"
              aria-selected={isAdminView}
              className={`perm-subject-chip perm-subject-chip-role${isAdminView ? " active" : ""}`}
              onClick={() => setSubject(ADMIN_SUBJECT)}
            >
              <span className="perm-subject-name">Workspace admins</span>
              <span className="perm-subject-kind">Role</span>
            </button>
          ) : null}
          {groups.map((g) => (
            <button
              key={g.id}
              type="button"
              role="option"
              aria-selected={subject === g.id}
              className={`perm-subject-chip${subject === g.id ? " active" : ""}`}
              onClick={() => setSubject(g.id)}
            >
              <span className="perm-subject-name">{g.label}</span>
              <span className="muted mono">{g.shared_tables}</span>
            </button>
          ))}
        </div>
        {isAdminView ? (
          <div className="perm-admin-banner" role="note">
            <strong>Admin exception</strong>
            <p className="muted">
              Workspace admins have full catalog access and bypass group-level data restrictions.
              Column rules below are read-only for this role. Configure real limits on data groups.
            </p>
          </div>
        ) : null}
        {groups.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No data groups yet.{" "}
            {viewerIsAdmin ? (
              <>
                <a href="/people">Create a group in People & Access</a> to scope tables for editors
                and members.
              </>
            ) : (
              <>Ask a workspace admin to create a data group, then share tables here.</>
            )}
          </p>
        ) : null}
        {members.length > 0 ? (
          <p className="perm-subject-members muted">
            {isAdminView ? "Admins" : (
              <>
                People in <span className="mono">{subject}</span>
              </>
            )}
            : {members.map((m) => m.label).join(", ")}
          </p>
        ) : (
          <p className="perm-subject-members muted">
            {isAdminView ? (
              "No workspace admins found."
            ) : viewerIsAdmin ? (
              <>
                No people in <span className="mono">{subject}</span> yet. Invite them under People
                & Access.
              </>
            ) : (
              <>
                No people in <span className="mono">{subject}</span> yet. An admin can invite them
                under People & Access.
              </>
            )}
          </p>
        )}
      </div>

      {!loaded ? (
        <p className="muted">Loading permissions…</p>
      ) : tables.length === 0 ? (
        <EmptyState
          title={isAdminView ? "No tables in the catalog yet" : "No tables in the catalog yet"}
          body={
            isAdminView
              ? "Connect a database first. Workspace admins get full query access to every catalog table via the Admin role (not via group rules)."
              : "Connect a database first. Then share specific tables with this group."
          }
          action={
            groups.length === 0 && isAdminView ? (
              <a href="/people">
                <Button type="button" variant="ghost">
                  Create a data group
                </Button>
              </a>
            ) : undefined
          }
        />
      ) : (
        <div className="stack">
          <div className="share-split">
            <section className="share-pane share-pane-tables" aria-label="Share tables">
              <header className="share-pane-head">
                <h2>{isAdminView ? "Catalog for Workspace admins" : `Tables for ${subject}`}</h2>
                <p className="muted">
                  {isAdminView
                    ? "Admin role bypasses group policies. Read-only overview."
                    : "Full access · Aggregate only · No access"}
                </p>
              </header>
              <ul className="share-table-list">
                {tables.map((t) => {
                  const key = `${t.schema_name}.${t.table}`;
                  const active = key === selectedKey;
                  const mode = modeOf(t);
                  const colCount = t.columns?.length || 0;
                  const tablePending = pendingFor(t.schema_name, t.table);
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
                            {t.likely_personal ? " · sensitive columns" : ""}
                            {tablePending ? " · request pending" : ""}
                          </span>
                        </button>
                        {isAdminView ? (
                          <Badge tone="ok">Full access</Badge>
                        ) : tablePending ? (
                          <Badge tone="warn">Pending</Badge>
                        ) : (
                          <span
                            className={`share-mode-pill share-mode-${mode}`}
                            aria-label={`Access: ${mode}`}
                          >
                            {mode === "full"
                              ? "Full"
                              : mode === "aggregate_only"
                                ? "Aggregate"
                                : "None"}
                          </span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            </section>

            <section className="share-pane share-pane-cols" aria-label="Table access rules">
              {selected ? (
                isAdminView ? (
                  <>
                    <header className="share-pane-head">
                      <h2 className="mono">
                        {selected.schema_name}.{selected.table}
                      </h2>
                      <p className="muted">
                        Workspace admins see every column. Access modes apply to{" "}
                        <strong>data groups</strong>, not to the Admin role.
                      </p>
                    </header>
                    {cols.length === 0 ? (
                      <p className="share-cols-empty muted">
                        No columns found for this table. Re-link the database to refresh the schema.
                      </p>
                    ) : (
                      <ul className="share-col-list">
                        {cols.map((c) => (
                          <li key={c.column} className="share-col-row">
                            <div className="share-col-name">
                              <span className="mono">{c.column}</span>
                              {c.sensitivity === "personal" || c.sensitivity === "financial" ? (
                                <Badge tone="warn">
                                  {c.sensitivity === "personal"
                                    ? "likely personal"
                                    : "likely financial"}
                                </Badge>
                              ) : null}
                            </div>
                            <div className="share-col-actions">
                              <span className="share-access-chip is-visible">Allow</span>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                    <p className="share-col-summary muted">
                      Admin role: full column access · {cols.length} column
                      {cols.length === 1 ? "" : "s"}
                    </p>
                  </>
                ) : (
                  <>
                    <header className="share-pane-head">
                      <div>
                        <h2 className="mono">
                          {selected.schema_name}.{selected.table}
                        </h2>
                        <p className="muted">
                          Access mode for <strong>{subject}</strong>
                          {selectedDiverged ? " · tightened vs admin baseline" : ""}
                        </p>
                      </div>
                      {!viewerIsAdmin && viewerCanEdit ? (
                        <div className="row" style={{ gap: "0.4rem", flexWrap: "wrap" }}>
                          <Button
                            type="button"
                            variant="ghost"
                            disabled={busy || !selectedDiverged}
                            onClick={() => void resetToAdmin("table")}
                          >
                            Reset table to admin
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            disabled={busy || divergedCount === 0}
                            onClick={() => void resetToAdmin("group")}
                          >
                            Reset group to admin
                          </Button>
                        </div>
                      ) : null}
                      {readOnly && selectedMode === "denied" ? (
                        pendingFor(selected.schema_name, selected.table) ? (
                          <div className="row" style={{ gap: "0.4rem", flexWrap: "wrap" }}>
                            <Badge tone="warn">Request pending</Badge>
                            <Link href="/requests" className="muted">
                              View request
                            </Link>
                          </div>
                        ) : (
                          <Button
                            type="button"
                            onClick={() => {
                              setRequestMode("full");
                              setRequestOpen({
                                schema_name: selected.schema_name,
                                table: selected.table,
                              });
                            }}
                          >
                            Request table access
                          </Button>
                        )
                      ) : null}
                    </header>

                    <div
                      className="share-mode-selector"
                      role="radiogroup"
                      aria-label={`Access mode for ${selected.table}`}
                    >
                      {(
                        [
                          ["full", "Full access"],
                          ["aggregate_only", "Aggregate only"],
                          ["denied", "No access"],
                        ] as const
                      ).map(([mode, label]) => {
                        const locked =
                          readOnly ||
                          (!viewerIsAdmin && modeRank(mode) < modeRank(selectedCeiling));
                        return (
                          <button
                            key={mode}
                            type="button"
                            role="radio"
                            aria-checked={selectedMode === mode}
                            className={`share-mode-option${selectedMode === mode ? " active" : ""}`}
                            disabled={busy || locked}
                            title={
                              readOnly
                                ? "Read-only. Request access if you need more."
                                : locked
                                  ? "Above the admin baseline. Reset to admin, or ask an admin to grant more."
                                  : undefined
                            }
                            onClick={() => setTableMode(selected, mode)}
                          >
                            {label}
                          </button>
                        );
                      })}
                    </div>

                    {isAggregate ? (
                      <p className="share-mode-explain" role="note">
                        Users can perform analytical queries on this table, but cannot retrieve
                        individual records.
                      </p>
                    ) : null}

                    {isFull ? (
                      <>
                        <div className="share-legend" aria-label="Column rule meanings">
                          <div>
                            <strong>Allow</strong>
                            <span>This group sees the real value</span>
                          </div>
                          <div>
                            <strong>Pseudonymize</strong>
                            <span>This group sees a redacted stand-in</span>
                          </div>
                          <div>
                            <strong>Exclude</strong>
                            <span>Column unavailable to this group</span>
                          </div>
                        </div>
                        <p className="muted share-mode-hint">
                          Column rules control disclosure of individual values. Under Full access,
                          only Allowed columns may be returned as row values.
                        </p>
                        {cols.length === 0 ? (
                          <p className="share-cols-empty muted">
                            No columns found for this table. Re-link the database to refresh the
                            schema.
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
                                    aria-label={`Rule for ${c.column} · ${subject}`}
                                  >
                                    {(
                                      [
                                        ["visible", "Allow"],
                                        ["masked", "Pseudonymize"],
                                        ["hidden", "Exclude"],
                                      ] as const
                                    ).map(([access, label]) => {
                                      const ceiling = c.admin_access || "visible";
                                      const locked =
                                        readOnly ||
                                        (!viewerIsAdmin &&
                                          columnRank(access) < columnRank(ceiling));
                                      return (
                                        <button
                                          key={access}
                                          type="button"
                                          role="radio"
                                          aria-checked={current === access}
                                          className={`share-access-chip${current === access ? ` is-${access}` : ""}`}
                                          disabled={busy || locked}
                                          title={
                                            readOnly
                                              ? "Read-only"
                                              : locked
                                                ? "Above the admin baseline for this column."
                                                : undefined
                                          }
                                          onClick={() =>
                                            setColumnAccess(selected, c.column, access)
                                          }
                                        >
                                          {label}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  {readOnly && current === "hidden" ? (
                                    pendingFor(
                                      selected.schema_name,
                                      selected.table,
                                      c.column,
                                    ) ? (
                                      <Badge tone="warn">Pending</Badge>
                                    ) : (
                                      <Button
                                        type="button"
                                        variant="ghost"
                                        onClick={() => {
                                          setRequestAccess("visible");
                                          setRequestOpen({
                                            schema_name: selected.schema_name,
                                            table: selected.table,
                                            column: c.column,
                                          });
                                        }}
                                      >
                                        Request column
                                      </Button>
                                    )
                                  ) : null}
                                </li>
                              );
                            })}
                          </ul>
                        )}
                        <p className="share-col-summary muted">
                          For {subject}: {allowed} allowed · {pseudonymized} pseudonymized ·{" "}
                          {excluded} excluded
                        </p>
                      </>
                    ) : null}

                    {isAggregate ? (
                      <div className="share-agg-panel stack">
                        <p className="muted" style={{ margin: 0 }}>
                          All columns may be used as inputs to approved aggregates (COUNT, SUM, AVG,
                          MIN/MAX, GROUP BY). Individual values (names, emails, identifiers) are never
                          returned. Column Allow / Pseudonymize / Exclude does not apply here.
                        </p>
                        <details
                          className="share-advanced"
                          open={showAdvanced}
                          onToggle={(e) => setShowAdvanced((e.target as HTMLDetailsElement).open)}
                        >
                          <summary>Advanced privacy settings</summary>
                          <label className="share-threshold">
                            <span>Minimum aggregation group size</span>
                            <input
                              type="number"
                              min={1}
                              max={10000}
                              value={tableMin}
                              disabled={busy}
                              onChange={(e) => {
                                const n = Number(e.target.value);
                                if (!Number.isFinite(n) || n < 1) return;
                                setTableMinGroup(selected, Math.floor(n));
                              }}
                            />
                          </label>
                          <p className="muted" style={{ margin: 0 }}>
                            Groups smaller than this threshold are suppressed (default workspace
                            value: {workspaceMinGroup}).
                          </p>
                          <label className="share-threshold">
                            <span>Workspace default threshold</span>
                            <input
                              type="number"
                              min={1}
                              max={10000}
                              value={workspaceMinGroup}
                              disabled={busy}
                              onChange={(e) => {
                                const n = Number(e.target.value);
                                if (!Number.isFinite(n) || n < 1) return;
                                setWorkspaceMin(Math.floor(n));
                              }}
                            />
                          </label>
                        </details>
                      </div>
                    ) : null}

                    {!isShared ? (
                      <div className="share-locked" style={{ marginTop: "1rem" }}>
                        <p>
                          No access for <strong>{subject}</strong>. Their AI clients cannot query
                          this table.
                        </p>
                        <p className="muted">
                          Other groups may still have access. Changing the mode here only affects{" "}
                          <span className="mono">{subject}</span>.
                        </p>
                      </div>
                    ) : null}
                  </>
                )
              ) : (
                <p className="share-cols-empty muted">Select a table to manage access.</p>
              )}
            </section>
          </div>

          <footer className="share-footer">
            <div className="share-footer-meta">
              <span>
                {isAdminView ? (
                  <>
                    {tables.length} table{tables.length === 1 ? "" : "s"} · full access via{" "}
                    <span className="mono">Admin</span> role
                  </>
                ) : (
                  <>
                    {sharedCount} table{sharedCount === 1 ? "" : "s"} accessible to{" "}
                    <span className="mono">{subjectLabel}</span>
                  </>
                )}
              </span>
              <span className="muted">
                {isAdminView
                  ? "IAM role · not a data group"
                  : "Default for every group: no access"}
              </span>
            </div>
          </footer>
          {error ? <p className="danger">{error}</p> : null}
        </div>
      )}

      {requestOpen ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--center"
            role="presentation"
            onClick={() => !busy && setRequestOpen(null)}
          >
            <div
              className="overlay-panel"
              role="dialog"
              aria-modal="true"
              aria-labelledby="access-request-title"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <h2 id="access-request-title">Request access</h2>
                  <p className="muted mono">
                    {requestOpen.schema_name}.{requestOpen.table}
                    {requestOpen.column ? `.${requestOpen.column}` : ""}
                  </p>
                </div>
                <button
                  type="button"
                  className="overlay-close"
                  onClick={() => setRequestOpen(null)}
                  disabled={busy}
                >
                  Close
                </button>
              </header>
              <form className="overlay-body stack" onSubmit={submitAccessRequest}>
                {!requestOpen.column ? (
                  <label>
                    Access level
                    <select
                      value={requestMode}
                      onChange={(e) => setRequestMode(e.target.value as AccessMode)}
                    >
                      <option value="full">Full access</option>
                      <option value="aggregate_only">Aggregate only</option>
                    </select>
                  </label>
                ) : (
                  <label>
                    Column access
                    <select
                      value={requestAccess}
                      onChange={(e) =>
                        setRequestAccess(e.target.value as "visible" | "masked")
                      }
                    >
                      <option value="visible">Allow (visible)</option>
                      <option value="masked">Pseudonymize</option>
                    </select>
                  </label>
                )}
                <label>
                  Why do you need this?
                  <textarea
                    rows={3}
                    value={requestReason}
                    onChange={(e) => setRequestReason(e.target.value)}
                    placeholder="Business reason for audit…"
                    required
                  />
                </label>
                {error ? <p className="danger">{error}</p> : null}
                <footer className="overlay-actions">
                  <Button
                    type="button"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => setRequestOpen(null)}
                  >
                    Cancel
                  </Button>
                  <Button type="submit" disabled={busy}>
                    {busy ? "Sending…" : "Send request"}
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

export default function TablesPage() {
  return (
    <Suspense fallback={<Shell><p className="muted">Loading permissions…</p></Shell>}>
      <TablesPageInner />
    </Suspense>
  );
}
