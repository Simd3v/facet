/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

const PLAYGROUND_KEYS = ["facet_playground_history", "facet_playground_draft"] as const;

/** Drop local session + Playground cache so the next browser user cannot reopen runs. */
export function clearLocalSession(): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.removeItem("facet_token");
    for (const key of PLAYGROUND_KEYS) {
      localStorage.removeItem(key);
    }
  } catch {
    /* ignore */
  }
}

export function redirectToLogin(): void {
  if (typeof window === "undefined") return;
  clearLocalSession();
  const path = window.location.pathname || "";
  if (path !== "/login" && path !== "/change-password") {
    window.location.href = "/login";
  }
}
