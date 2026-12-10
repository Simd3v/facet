"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Button, PageHeader, Slot } from "@facet/ui";
import { MyAiConnections } from "../../components/MyAiConnections";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";
import { isAdmin } from "../../lib/roles";
import { resetOnboarding } from "../../lib/onboarding";
import { clearLocalSession } from "../../lib/session";

const CLIENTS = [
  { id: "claude-code", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "claude-desktop", label: "Claude Desktop" },
] as const;

function apiErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof Error)) return fallback;
  const raw = err.message || fallback;
  try {
    const parsed = JSON.parse(raw) as { detail?: unknown };
    if (typeof parsed.detail === "string") return parsed.detail;
  } catch {
    /* plain text */
  }
  return raw;
}

export default function SettingsPage() {
  const router = useRouter();
  const [dark, setDark] = useState(false);
  const [viewerIsAdmin, setViewerIsAdmin] = useState(false);
  const [client, setClient] = useState<(typeof CLIENTS)[number]["id"]>("cursor");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<"snippet" | "prompt" | null>(null);
  const [result, setResult] = useState<{
    consent: string;
    snippet: unknown;
    prompt?: string;
    watch_id?: string;
  } | null>(null);
  const [listenState, setListenState] = useState<"idle" | "waiting" | "seen">("idle");

  useEffect(() => {
    const theme = document.documentElement.getAttribute("data-theme");
    setDark(theme === "dark");
    api<{ principal?: { roles?: string[] } }>("/me")
      .then((r) => setViewerIsAdmin(isAdmin(r.principal?.roles)))
      .catch(() => setViewerIsAdmin(false));
    if (typeof window !== "undefined" && window.location.hash === "#connect-ai") {
      requestAnimationFrame(() => {
        document.getElementById("connect-ai")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }
  }, []);

  useEffect(() => {
    if (!result?.watch_id || listenState !== "waiting") return;
    let cancelled = false;
    const watchId = result.watch_id;
    const tick = async () => {
      try {
        const st = await api<{ seen?: boolean; unknown?: boolean }>(
          `/connect/status?watch_id=${encodeURIComponent(watchId)}`,
        );
        if (cancelled) return;
        if (st.seen) setListenState("seen");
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

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.setAttribute("data-theme", next ? "dark" : "light");
    localStorage.setItem("facet_theme", next ? "dark" : "light");
  }

  function logout() {
    void api("/auth/logout", { method: "POST" }).catch(() => undefined);
    clearLocalSession();
    router.push("/login");
  }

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
    setListenState("idle");
    try {
      const res = await api<{
        consent: string;
        snippet: unknown;
        prompt?: string;
        watch_id?: string;
      }>("/connect", {
        method: "POST",
        body: JSON.stringify({ client }),
      });
      setResult(res);
      setListenState(res.watch_id ? "waiting" : "idle");
    } catch (e) {
      setResult(null);
      setError(apiErrorMessage(e, "Setup failed"));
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
    <Shell>
      <PageHeader title="Settings" subtitle="Workspace preferences." />
      <div className="panel stack">
        <strong>Appearance</strong>
        <p className="muted" style={{ margin: 0 }}>
          Light-first product UI. Dark mode keeps the same steel accent and density.
        </p>
        <div className="row">
          <Button type="button" variant="ghost" onClick={toggleTheme}>
            {dark ? "Switch to light" : "Switch to dark"}
          </Button>
          <span className="muted mono">{dark ? "theme:dark" : "theme:light"}</span>
        </div>
      </div>

      <div className="panel stack" id="connect-ai">
        <strong>Connect your AI client</strong>
        <p className="muted" style={{ margin: 0 }}>
          Issues a Facet token labeled for your account. Paste the MCP config into client settings
          only, then use the verify prompt in chat (no secrets). Facet confirms when the gateway is
          contacted.
        </p>
        <div className="ai-setup-chips" role="radiogroup" aria-label="AI client">
          {CLIENTS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="radio"
              aria-checked={client === t.id}
              className={`ai-setup-chip${client === t.id ? " active" : ""}`}
              onClick={() => setClient(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="row">
          <Button type="button" disabled={busy} onClick={() => void generateSetup()}>
            {busy ? "Generating…" : "Generate setup token"}
          </Button>
          {result ? (
            <span className="muted">
              Gateway:{" "}
              {listenState === "seen"
                ? "Contacted"
                : listenState === "waiting"
                  ? "Waiting for first contact…"
                  : "Idle"}
            </span>
          ) : null}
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
                <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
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
          </>
        ) : null}
      </div>

      <MyAiConnections refreshKey={result ? 1 : 0} />

      <Slot name="settings.sections" />
      <div className="panel stack">
        <strong>Session</strong>
        <div className="row">
          {viewerIsAdmin ? (
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                resetOnboarding();
                router.push("/onboarding");
              }}
            >
              Replay onboarding
            </Button>
          ) : null}
          <Slot name="settings.session">
            <Button type="button" variant="danger" onClick={logout}>
              Sign out
            </Button>
          </Slot>
        </div>
      </div>
    </Shell>
  );
}
