/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@facet/ui";
import { api } from "../lib/api";

type Connection = { id: string; client: string; created_at?: number | null };

const LABELS: Record<string, string> = {
  "claude-code": "Claude Code",
  cursor: "Cursor",
  "claude-desktop": "Claude Desktop",
};

function when(ts?: number | null): string {
  if (!ts) return "date unknown";
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** The signed-in person's own AI tokens, each revocable (lost laptop, old client). */
export function MyAiConnections({ refreshKey = 0 }: { refreshKey?: number }) {
  const [items, setItems] = useState<Connection[] | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await api<{ connections: Connection[] }>("/me/connections");
    setItems(res.connections || []);
  }, []);

  useEffect(() => {
    load().catch((e) => setError(e instanceof Error ? e.message : "Could not load your AI connections"));
  }, [load, refreshKey]);

  async function revoke(id: string) {
    setBusy(true);
    setError(null);
    try {
      await api(`/me/connections/${encodeURIComponent(id)}`, { method: "DELETE" });
      setConfirming(null);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not revoke this token");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel stack" id="my-ai-connections">
      <strong>Your AI connections</strong>
      <p className="muted" style={{ margin: 0 }}>
        Tokens issued to your AI clients. Revoke one if a device is lost or a client is no longer
        used: it stops working at once, and that client needs a new setup.
      </p>
      {error ? <p className="danger">{error}</p> : null}
      {items === null ? (
        <p className="muted">Loading…</p>
      ) : items.length === 0 ? (
        <p className="muted">No AI client has a token for your account.</p>
      ) : (
        <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0 }}>
          {items.map((c) => (
            <li key={c.id} className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
              <span>
                {LABELS[c.client] || c.client}{" "}
                <span className="muted">· issued {when(c.created_at)}</span>
              </span>
              {confirming === c.id ? (
                <span className="row">
                  <Button type="button" variant="danger" disabled={busy} onClick={() => void revoke(c.id)}>
                    {busy ? "Revoking…" : "Confirm revoke"}
                  </Button>
                  <Button type="button" variant="ghost" disabled={busy} onClick={() => setConfirming(null)}>
                    Cancel
                  </Button>
                </span>
              ) : (
                <Button type="button" variant="ghost" onClick={() => setConfirming(c.id)}>
                  Revoke
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
