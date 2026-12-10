"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@facet/ui";
import { Logo } from "../../components/Logo";
import { LoginIllustration } from "../../components/LoginIllustration";
import { api } from "../../lib/api";
import { hydrateOnboarding, isOnboarded } from "../../lib/onboarding";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [forgotOpen, setForgotOpen] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api<{ token: string; must_change_password?: boolean }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      localStorage.setItem("facet_token", res.token);
      if (res.must_change_password) {
        router.push("/change-password");
        return;
      }
      const state = await hydrateOnboarding();
      router.push(state.done || isOnboarded() ? "/home" : "/onboarding");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-page">
      <section className="login-visual">
        <Logo href={null} className="logo-on-dark" />
        <div className="login-visual-body">
          <div className="login-visual-copy">
            <h1>
              Ask your database from Claude,{" "}
              <em className="login-em">without a ticket</em>
            </h1>
            <p>
              Anyone on your team can question company data in plain language through their AI
              tools, while your rules decide what the model is allowed to see.
            </p>
          </div>
          <LoginIllustration />
        </div>
        <p className="login-foot">Local workspace</p>
      </section>

      <div className="login-form-wrap">
        <form className="login-card stack" onSubmit={onSubmit}>
          <div>
            <Logo href={null} />
            <h2 className="login-form-title">Sign in</h2>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              Use the account your admin created for this workspace.
            </p>
          </div>
          <label>
            Email
            <input
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              required
            />
          </label>
          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
          {error ? <p className="danger">{error}</p> : null}
          <Button type="submit" disabled={loading}>
            {loading ? "Signing in…" : "Sign in"}
          </Button>
          <div className="login-help">
            <button type="button" className="linkish" onClick={() => setForgotOpen((v) => !v)}>
              Forgot password?
            </button>
            {forgotOpen ? (
              <p className="muted login-help-body">
                There is no self-serve reset on the open-source control plane. Contact your
                workspace administrator to reset access or create a new account.
              </p>
            ) : null}
          </div>
        </form>
      </div>
    </div>
  );
}
