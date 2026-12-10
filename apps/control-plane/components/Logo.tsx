"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";

/** Facet mark: aperture cut in graphite with volt signal edge. */
export function FacetMark({ size = 22, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      className={`facet-mark ${className}`.trim()}
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden
    >
      <rect x="1.5" y="1.5" width="29" height="29" rx="7" fill="oklch(0.2 0.012 120)" />
      <rect
        x="1.5"
        y="1.5"
        width="29"
        height="29"
        rx="7"
        stroke="oklch(0.78 0.19 128)"
        strokeWidth="1.5"
        opacity="0.9"
      />
      <path
        d="M16 8L23.5 12.2V19.8L16 24L8.5 19.8V12.2L16 8Z"
        stroke="oklch(0.92 0.02 110)"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="M16 8V24M8.5 12.2L23.5 19.8M23.5 12.2L8.5 19.8"
        stroke="oklch(0.78 0.19 128)"
        strokeWidth="1.15"
        strokeLinecap="round"
        opacity="0.95"
      />
      <circle cx="16" cy="16" r="2.2" fill="oklch(0.78 0.19 128)" />
    </svg>
  );
}

export function Logo({
  href = "/home",
  size = 22,
  wordmark = true,
  className = "",
}: {
  href?: string | null;
  size?: number;
  wordmark?: boolean;
  className?: string;
}) {
  const inner = (
    <>
      <FacetMark size={size} />
      {wordmark ? <span className="logo-word">Facet</span> : null}
    </>
  );
  if (href) {
    return (
      <Link href={href} className={`brand logo ${className}`.trim()}>
        {inner}
      </Link>
    );
  }
  return <div className={`brand logo ${className}`.trim()}>{inner}</div>;
}
