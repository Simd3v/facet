/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { api } from "./api";

const KEY = "facet_onboarded";
const STEP_KEY = "facet_onboarding_step";
const RULES_KEY = "facet_rules_applied";

export type OnboardingState = {
  done: boolean;
  step: number;
  rules_applied: boolean;
};

function writeLocal(state: OnboardingState) {
  if (typeof window === "undefined") return;
  if (state.done) localStorage.setItem(KEY, "1");
  else localStorage.removeItem(KEY);
  localStorage.setItem(STEP_KEY, String(state.step || 0));
  if (state.rules_applied) localStorage.setItem(RULES_KEY, "1");
  else localStorage.removeItem(RULES_KEY);
}

export function isOnboarded(): boolean {
  if (typeof window === "undefined") return true;
  return localStorage.getItem(KEY) === "1";
}

export function markOnboarded() {
  localStorage.setItem(KEY, "1");
  localStorage.removeItem(STEP_KEY);
  void persistOnboarding({ done: true, step: 4 });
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
  void persistOnboarding({ step });
}

export function areRulesApplied(): boolean {
  if (typeof window === "undefined") return false;
  return localStorage.getItem(RULES_KEY) === "1";
}

export function markRulesApplied() {
  localStorage.setItem(RULES_KEY, "1");
  void persistOnboarding({ rules_applied: true });
}

export function clearRulesApplied() {
  localStorage.removeItem(RULES_KEY);
  void persistOnboarding({ rules_applied: false });
}

export async function hydrateOnboarding(): Promise<OnboardingState> {
  try {
    const state = await api<OnboardingState>("/onboarding");
    writeLocal(state);
    return state;
  } catch {
    return {
      done: isOnboarded(),
      step: getOnboardingStep(),
      rules_applied: areRulesApplied(),
    };
  }
}

async function persistOnboarding(patch: Partial<OnboardingState>) {
  if (typeof window === "undefined" || !localStorage.getItem("facet_token")) return;
  try {
    const state = await api<OnboardingState>("/onboarding", {
      method: "PUT",
      body: JSON.stringify(patch),
    });
    writeLocal(state);
  } catch {
    /* local cache already updated */
  }
}
