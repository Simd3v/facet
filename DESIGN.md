# Facet design system

## Design read

**Product UI for AI data-access governance** (infra / SRE / Data / IT admins). Facet controls what AI agents can see and do with business data - not a Postgres admin console and not a Claude/Cursor settings manager. Not healthcare trust-blue, not purple AI startup.

**Core vocabulary (use consistently):** Workspace role · Data access group · AI Clients · Synchronize policies · Shared tables.

**Mood:** Modern control plane. Soft surfaces, crisp volt accent for allow/action. Geist + mono for SQL.

**Dials:** VARIANCE 3 · MOTION 3 · DENSITY 6

## Inheritance rule

All surfaces (login, onboarding, shell, dashboard) consume the same CSS tokens in `apps/control-plane/app/globals.css` (`:root`). Do not invent one-off radii, button paddings, or accent colors on a page. If a surface needs a new value, add a token first.

## Color strategy: Restrained (anti-blue)

Neutrals are **graphite** (near-zero chroma). Accent is **volt** (acid lime). Never soft medical blue. Never purple mesh.

```css
--bg / --bg-elevated / --surface
--ink / --muted / --border
--accent (volt) / --accent-fg / --accent-soft
--ok / --warn / --danger (+ soft variants)
```

## Shape scale (mandatory)

One radius system for the whole product:

| Token | Value | Use |
| --- | --- | --- |
| `--radius-sm` | 8px | inputs, small controls, nav items |
| `--radius` | 12px | buttons, panels, cards, tables |
| `--radius-lg` | 16px | large sheets, login panels, onboarding cards |
| `--radius-pill` | 999px | badges, chips, progress |

No sharp 4px Win98 corners. No 32px balloon cards.

## Typography

Geist Sans + Geist Mono. Fixed rem scale for product UI. Mono for SQL, IDs, timestamps.

## Overlay surfaces (modals + drawers)

Use the shared overlay system. Do not invent per-page widths.

| Token | Default | Use |
| --- | --- | --- |
| `--overlay-sm` | 420px | short forms (create group) |
| `--overlay-md` | 560px | standard dialogs (invite) |
| `--overlay-lg` | 720px | dense forms / previews |
| `--drawer-width` | 520px | side sheets (query detail) |

Classes: `.overlay-backdrop` + `--center` / `--end`, `.overlay-panel` (+ `--sm` / `--lg`), `.overlay-drawer`, `.overlay-head`, `.overlay-body`, `.overlay-actions`, `.overlay-close`.

**Rule:** panel width must be `min(token, calc(100vw - pad))`, never `min(token, 100%)` inside a centered shrink-wrapped parent (that collapses the dialog to content width).

**Rule:** always wrap overlays in `OverlayPortal` (renders on `document.body`). Never mount `position: fixed` under `.main` or any animated/transformed ancestor - the overlay will clip to the content column and float mid-page.

## Components that inherit tokens

- `.btn` / `.btn-primary` / `.btn-ghost` / `.btn-danger`
- `.panel`, `.stat`, `.table-wrap`
- `input`, `select`, `textarea`
- `.badge`
- `.overlay-*` (modals and drawers)
- `.onboard-card`, login panels (must use `--radius-lg` / `--radius`)

## Motion

Stateful only (150–200ms). No decorative page-load choreography.

## Anti-patterns (banned)

- Soft blue / steel-cyan enterprise gradients
- Cream / parchment backgrounds
- Purple AI glow
- Em-dash (`-`) in UI copy
- Full-width status banners that should be pills
- One-off border-radius or button styles per page
