/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/** Facet IAM roles: admin > editor > member */

export type FacetRole = "admin" | "editor" | "member";

export function rolesOf(principal?: { roles?: string[] } | null): string[] {
  return principal?.roles || [];
}

export function isAdmin(roles: string[] | undefined | null): boolean {
  return (roles || []).includes("admin");
}

export function isEditor(roles: string[] | undefined | null): boolean {
  const r = roles || [];
  return r.includes("editor") || r.includes("admin");
}

export function primaryRole(roles: string[] | undefined | null): FacetRole {
  const r = roles || [];
  if (r.includes("admin")) return "admin";
  if (r.includes("editor")) return "editor";
  return "member";
}

/** Pages reserved for workspace admins (DB, AI governance, audit, setup). */
export const ADMIN_ONLY_PATHS = [
  "/connections",
  "/connect",
  "/audit",
  "/onboarding",
  "/access",
] as const;

export function isAdminOnlyPath(pathname: string): boolean {
  return ADMIN_ONLY_PATHS.some(
    (p) => pathname === p || pathname.startsWith(`${p}/`),
  );
}
