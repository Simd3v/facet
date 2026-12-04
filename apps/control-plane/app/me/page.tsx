/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import { redirect } from "next/navigation";

/** Legacy route: My access was redundant for admins; members use Overview / Connect. */
export default function MePage() {
  redirect("/settings");
}
