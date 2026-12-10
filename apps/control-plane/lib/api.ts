/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { redirectToLogin } from "./session";

const API = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("facet_token");
}

function formatApiError(status: number, body: string): string {
  const raw = (body || "").trim();
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as { detail?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) {
        return parsed.detail;
      }
      if (Array.isArray(parsed.detail)) {
        const parts = parsed.detail
          .map((item) => {
            if (typeof item === "string") return item;
            if (item && typeof item === "object" && "msg" in item) {
              return String((item as { msg: unknown }).msg);
            }
            return null;
          })
          .filter(Boolean);
        if (parts.length) return parts.join("; ");
      }
    } catch {
      /* plain text body */
    }
    if (raw.length < 400 && !raw.startsWith("<!")) return raw;
  }
  if (status === 403) return "You do not have permission for this action.";
  if (status === 401) return "Session expired. Sign in again.";
  if (status >= 500) return `Server error (${status}). Try again or check the Facet API logs.`;
  return `Request failed (${status})`;
}

export async function api<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  const token = getToken();
  if (token) headers.set("authorization", `Bearer ${token}`);
  let res: Response;
  try {
    res = await fetch(`${API}${path}`, { ...init, headers });
  } catch {
    throw new Error(`API unreachable at ${API}. Is the Facet server running?`);
  }
  if (!res.ok) {
    const body = await res.text();
    if (res.status === 401) {
      redirectToLogin();
    }
    throw new Error(formatApiError(res.status, body));
  }
  return res.json() as Promise<T>;
}
