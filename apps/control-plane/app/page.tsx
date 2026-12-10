"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { hydrateOnboarding, isOnboarded } from "../lib/onboarding";

export default function RootPage() {
  const router = useRouter();
  useEffect(() => {
    if (!localStorage.getItem("facet_token")) {
      router.replace("/login");
      return;
    }
    void hydrateOnboarding().then((state) => {
      router.replace(state.done || isOnboarded() ? "/home" : "/onboarding");
    });
  }, [router]);
  return (
    <div className="login-form-wrap" style={{ minHeight: "100vh" }}>
      <p className="muted">Loading workspace…</p>
    </div>
  );
}
