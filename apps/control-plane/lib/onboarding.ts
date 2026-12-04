/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

const KEY = "facet_onboarded";
const STEP_KEY = "facet_onboarding_step";
const RULES_KEY = "facet_rules_applied";

export function isOnboarded(): boolean {
  if (typeof window === "undefined") return true;
  return localStorage.getItem(KEY) === "1";
}

export function markOnboarded() {
  localStorage.setItem(KEY, "1");
  localStorage.removeItem(STEP_KEY);
}

export function resetOnboarding() {
  localStorage.removeItem(KEY);
  localStorage.removeItem(STEP_KEY);
  localStorage.removeItem(RULES_KEY);
}

export function getOnboardingStep(): number {
  const n = Number(localStorage.getItem(STEP_KEY) || "0");
  return Number.isFinite(n) ? n : 0;
}

export function setOnboardingStep(step: number) {
  localStorage.setItem(STEP_KEY, String(step));
}

export function areRulesApplied(): boolean {
  if (typeof window === "undefined") return false;
  return localStorage.getItem(RULES_KEY) === "1";
}

export function markRulesApplied() {
  localStorage.setItem(RULES_KEY, "1");
}

export function clearRulesApplied() {
  localStorage.removeItem(RULES_KEY);
}
