# AGENTS.md - DMCTN Taste Gate R2

Before writing UI/frontend code, the agent must run **Taste Gate R2** (`.cursor/rules/dmctn-taste-gate.mdc`).

Skills: `skills/taste-skill`, `skills/component-taste`, `skills/ui-review-skill` (after UI implementation).

## 1. Design Read (required)

Block: product type, target user, intent, primary action, hierarchy, constraints.

A summary line:

> This brief describes a `<page/app type>` for `<user>`, with the intent `<…>`, leaning toward `<system/style>`.

Do not code before producing the block and summary line.

## 2. Taste Direction and Three Dials

- Choose **one** Developer Preset from `skills/taste-skill` (dev/SaaS/dashboard/devtool/docs/agent UI).
- `DESIGN_VARIANCE`, `MOTION_INTENSITY`, `VISUAL_DENSITY` (1-10).

Default for practical products:

```text
DESIGN_VARIANCE: 5-7
MOTION_INTENSITY: 2-4
VISUAL_DENSITY: 5-7
```

## 3. UI Plan + Pre-Flight Check Lite

- UI Plan: layout, components, responsive, a11y, states, edge cases.
- Pre-Flight: 10 YES/NO questions; only `PASS_TO_CODE` permits UI edits.

## 4. Anti-generic-AI-UI rules

FAIL for: generic SaaS heroes, three-card rows, AI gradients, meaningless glass, glowing CTAs, default Inter/slate styling, mixed emoji/icons, showy animation, poor mobile usability, or missing loading/empty/error states.

## 5. Real-product rules

- mobile-first (360 / 768 / 1280)
- Loading/empty/error/success states
- semantic heading, keyboard/focus, contrast
- No significant layout shift; do not obscure primary content

## 6. Public web and authentication (when applicable)

- SEO/metadata/OG for public pages
- Validation, CSRF/session handling, no secret/token logging, no keys in the frontend

## 7. Output before coding

```text
DESIGN_READ: ...
TASTE_DIRECTION: ...
DIALS: ...
UI_PLAN: ...
PRE_FLIGHT_LITE: ...
ANTI_SLOP_RISKS: ...
VERDICT: PASS_TO_CODE | NEEDS_MORE_BRIEF
```

## 8. After UI implementation

Use `skills/ui-review-skill` — **Design QA Score** (100) + verdict READY / NEEDS_POLISH / NEEDS_REDESIGN / FAIL.
