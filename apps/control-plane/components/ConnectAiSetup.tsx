"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from "react";
import { Button, Slot } from "@facet/ui";
import { api } from "../lib/api";

const SETUP_TARGETS = [
  { id: "claude-code", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "claude-desktop", label: "Claude Desktop" },
] as const;

type SetupTarget = (typeof SETUP_TARGETS)[number]["id"];

type SetupResult = {
  consent: string;
  snippet: unknown;
  prompt?: string;
  watch_id?: string;
};

type Props = {
  /** Compact panel for Overview; omit chrome when nested in a page section. */
  title?: string;
  onDone?: () => void;
};

/**
 * Two clear layers:
 * 1. Slot `connect.clients` for optional extra clients.
 * 2. Local / IDE clients via setup token (Claude Code, Cursor, Desktop).
 */
export function ConnectAiSetup({ title = "Connect an AI client", onDone }: Props) {
  const [client, setClient] = useState<SetupTarget>("cursor");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<"snippet" | "prompt" | null>(null);
  const [result, setResult] = useState<SetupResult | null>(null);
  const [listenState, setListenState] = useState<"idle" | "waiting" | "seen">("idle");

  useEffect(() => {
    if (!result?.watch_id || listenState !== "waiting") return;
    let cancelled = false;
    const watchId = result.watch_id;
    const tick = async () => {
      try {
        const st = await api<{ seen?: boolean }>(
          `/connect/status?watch_id=${encodeURIComponent(watchId)}`,
        );
        if (!cancelled && st.seen) setListenState("seen");
      } catch {
        /* ignore transient */
      }
    };
    const id = window.setInterval(tick, 2000);
    void tick();
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [result?.watch_id, listenState]);

  async function copyText(kind: "snippet" | "prompt", text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(kind);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setError("Could not copy to clipboard");
    }
  }

  async function generateSetup() {
    setBusy(true);
    setError(null);
    setCopied(null);
    try {
      const res = await api<SetupResult & { token?: string }>("/connect", {
        method: "POST",
        body: JSON.stringify({ client }),
      });
      setResult(res);
      setListenState("waiting");
      onDone?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not prepare the connection");
    } finally {
      setBusy(false);
    }
  }

  const snippetText =
    result == null
      ? ""
      : typeof result.snippet === "string"
        ? result.snippet
        : JSON.stringify(result.snippet, null, 2);

  return (
    <div className="stack connect-ai-setup">
      {title ? <strong>{title}</strong> : null}
      <p className="muted" style={{ margin: 0 }}>
        Generate a setup token, then paste the MCP config into Claude Code, Cursor, or Desktop.
      </p>

      <Slot name="connect.clients" />

      <div className="stack" style={{ gap: "0.5rem" }}>
        <strong style={{ fontSize: "0.95rem" }}>Or use Claude Code, Cursor, Desktop</strong>
        <p className="muted" style={{ margin: 0 }}>
          Generate a setup token, paste the MCP config into the client settings, then use the
          verify prompt in chat. Keep the token out of chat.
        </p>
        <div className="ai-setup-chips" role="radiogroup" aria-label="Local AI client">
          {SETUP_TARGETS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="radio"
              aria-checked={client === t.id}
              className={`ai-setup-chip${client === t.id ? " active" : ""}`}
              onClick={() => {
                setClient(t.id);
                setResult(null);
                setListenState("idle");
              }}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="row">
          <Button type="button" disabled={busy} onClick={() => void generateSetup()}>
            {busy ? "Preparing…" : "Generate setup token"}
          </Button>
        </div>
        {error ? <p className="danger">{error}</p> : null}
        {result ? (
          <>
            <p className="muted">{result.consent}</p>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
              <strong>1. MCP config (settings only)</strong>
              <Button
                type="button"
                variant="ghost"
                onClick={() => void copyText("snippet", snippetText)}
              >
                {copied === "snippet" ? "Copied" : "Copy JSON"}
              </Button>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Paste into the client MCP settings. Do not paste this block into a chat prompt.
            </p>
            <pre className="gov-snippet">{snippetText}</pre>
            {result.prompt ? (
              <>
                <div
                  className="row"
                  style={{ justifyContent: "space-between", alignItems: "center" }}
                >
                  <strong>2. Verify prompt (no secrets)</strong>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => void copyText("prompt", result.prompt || "")}
                  >
                    {copied === "prompt" ? "Copied" : "Copy prompt"}
                  </Button>
                </div>
                <pre className="gov-snippet">{result.prompt}</pre>
              </>
            ) : null}
            <p className="muted">
              Gateway listen:{" "}
              {listenState === "seen"
                ? "Contacted"
                : listenState === "waiting"
                  ? "Waiting…"
                  : "Idle"}
            </p>
          </>
        ) : null}
      </div>
    </div>
  );
}
