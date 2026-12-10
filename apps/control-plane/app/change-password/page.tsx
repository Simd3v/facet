"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@facet/ui";
import { Logo } from "../../components/Logo";
import { api } from "../../lib/api";
import { hydrateOnboarding, isOnboarded } from "../../lib/onboarding";
import { isAdmin } from "../../lib/roles";

export default function ChangePasswordPage() {
  const router = useRouter();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirm) {
      setError("New password and confirmation do not match.");
      return;
    }
    setLoading(true);
    try {
      const changed = await api<{ token?: string }>("/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      if (changed.token) localStorage.setItem("facet_token", changed.token);
      const me = await api<{
        principal?: { roles?: string[] };
        must_change_password?: boolean;
      }>("/me");
      if (me.must_change_password) {
        setError("Password was not updated. Try again.");
        return;
      }
      const admin = isAdmin(me.principal?.roles);
      const state = await hydrateOnboarding();
      router.replace(admin && !(state.done || isOnboarded()) ? "/onboarding" : "/home");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change password");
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
            <h1>Choose your own password</h1>
            <p>
              Your admin shared a temporary password. Replace it before using Facet - there is no
              email delivery in the open-source control plane.
            </p>
          </div>
        </div>
        <p className="login-foot">Local workspace</p>
      </section>

      <div className="login-form-wrap">
        <form className="login-card stack" onSubmit={onSubmit}>
          <div>
            <Logo href={null} />
            <h2 className="login-form-title">Change password</h2>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              Required after your first sign-in with a temporary password.
            </p>
          </div>
          <label>
            Temporary password
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
          <label>
            New password
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
              minLength={8}
              required
            />
          </label>
          <label>
            Confirm new password
            <input
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              minLength={8}
              required
            />
          </label>
          {error ? <p className="danger">{error}</p> : null}
          <Button type="submit" disabled={loading}>
            {loading ? "Saving…" : "Save password"}
          </Button>
        </form>
      </div>
    </div>
  );
}
