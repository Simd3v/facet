/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

"use client";

import { Fragment, useSyncExternalStore, type ButtonHTMLAttributes, type ReactNode } from "react";

export const UI_SLOTS = [
  "nav.items",
  "settings.sections",
  "settings.session",
  "access.panels",
  "catalog.sidebar",
  "connect.clients",
  "shell.topbar",
  "shell.account",
  "shell.banner",
  "connections.lead",
] as const;

export type UiSlot = (typeof UI_SLOTS)[number];

type SlotFill = () => ReactNode;

const slotFills: Partial<Record<UiSlot, SlotFill[]>> = {};
const slotListeners = new Set<() => void>();
const EMPTY_FILLS: SlotFill[] = [];

function emitSlots() {
  slotListeners.forEach((listener) => listener());
}

/** Hosts render `<Slot>`. Another package may fill a slot without the host knowing what it is. */
export function fillSlot(name: UiSlot, render: SlotFill): () => void {
  const current = slotFills[name] ?? [];
  slotFills[name] = [...current, render];
  emitSlots();
  return () => {
    slotFills[name] = (slotFills[name] ?? []).filter((item) => item !== render);
    emitSlots();
  };
}

function subscribeSlots(listener: () => void) {
  slotListeners.add(listener);
  return () => slotListeners.delete(listener);
}

export function Slot({ name, children }: { name: UiSlot; children?: ReactNode }) {
  const read = () => slotFills[name] ?? EMPTY_FILLS;
  const fills = useSyncExternalStore(subscribeSlots, read, read);
  // Fills replace the host default. Empty slot keeps children (OSS default UI).
  if (fills.length > 0) {
    return (
      <div data-facet-slot={name}>
        {fills.map((render, index) => (
          <Fragment key={index}>{render()}</Fragment>
        ))}
      </div>
    );
  }
  if (!children) return null;
  return <div data-facet-slot={name}>{children}</div>;
}

export function Button({
  variant = "primary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost" | "danger";
}) {
  const v =
    variant === "ghost" ? "btn-ghost" : variant === "danger" ? "btn-danger" : "btn-primary";
  return <button className={`btn ${v} ${className}`.trim()} {...props} />;
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {subtitle ? <p className="muted">{subtitle}</p> : null}
      </div>
      {actions ? <div className="row">{actions}</div> : null}
    </header>
  );
}

export function Badge({
  children,
  tone = "warn",
}: {
  children: ReactNode;
  tone?: "warn" | "danger" | "ok" | "neutral";
}) {
  const cls =
    tone === "danger"
      ? "badge badge-danger"
      : tone === "ok"
        ? "badge badge-ok"
        : tone === "neutral"
          ? "badge badge-neutral"
          : "badge";
  return <span className={cls}>{children}</span>;
}

export function Stat({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: "ok" | "warn" | "danger" | "neutral";
}) {
  return (
    <div className={`stat${tone ? ` stat-${tone}` : ""}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint ? <div className="stat-hint muted">{hint}</div> : null}
    </div>
  );
}

export function EmptyState({
  title,
  body,
  action,
}: {
  title: string;
  body?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-visual" aria-hidden />
      <strong>{title}</strong>
      {body ? <p className="muted">{body}</p> : null}
      {action ? <div className="row" style={{ justifyContent: "center", marginTop: "0.5rem" }}>{action}</div> : null}
    </div>
  );
}

export function ProgressBar({ value, max = 100, label }: { value: number; max?: number; label?: string }) {
  const pct = Math.max(0, Math.min(100, Math.round((value / max) * 100)));
  return (
    <div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${pct}%` }} />
      </div>
      {label ? <span className="muted mono" style={{ fontSize: "0.75rem" }}>{label}</span> : null}
    </div>
  );
}

export function Skeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="skeleton-stack" aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton-line" style={{ width: `${88 - i * 12}%` }} />
      ))}
    </div>
  );
}

export function DataTable({
  columns,
  rows,
  empty,
}: {
  columns: string[];
  rows: Array<Record<string, ReactNode>>;
  empty?: ReactNode;
}) {
  if (rows.length === 0 && empty) return <>{empty}</>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c}>{row[c]}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
