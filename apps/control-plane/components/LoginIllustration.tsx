/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Image from "next/image";

/** Premium rendered hero for the login visual panel. */
export function LoginIllustration() {
  return (
    <figure className="login-hero-art">
      <Image
        src="/login-hero.jpg"
        alt="Facet gate between Claude, Cursor, and Postgres with access rules"
        fill
        className="login-hero-img"
        priority
        sizes="(max-width: 900px) 0px, 58vw"
      />
    </figure>
  );
}
