---
name: design-taste-frontend
description: Design Director Core — prevents generic AI-style UI for dev/SaaS/dashboard/devtool/docs/agent interfaces. Design Read → Taste Direction → UI Plan → Pre-Flight → code.
---

# DMCTN Taste Skill — Design Director Core (v0.3)

Use this skill for **developer, frontend, dashboard, SaaS, devtool, docs, AI agent workspace, and app UI** work.
Do not use vertical-industry presets (electronics, repair, local retail) in the core; reference the user's brief only when they describe it themselves.

**Rule:** Do not write UI code before completing **Pre-Flight Check Lite** with `PASS_TO_CODE`.

Reference gate: `.cursor/rules/dmctn-taste-gate.mdc` (R2).

---

## 0. Design Read (required)

Before editing a file, read and return this block:

```text
DESIGN_READ:
- Product type: (SaaS / devtool console / admin dashboard / docs portal / agent workspace / marketing dev / redesign / mobile utility)
- Target user: (dev / PM / ops / end user — be specific)
- User intent: (what should the user accomplish on this screen?)
- Primary action: (one primary action)
- Content hierarchy: (priority order of the content)
- Technical constraints: (stack, existing design system, accessibility, performance, API/route stability)
```

A summary line:

> This brief describes a `<product type>` for `<user>`, with the intent `<intent>`, leaning toward `<style/system>`.

Additional signals: available assets (logo, colors, fonts, current UI) and constraints (accessibility, legal requirements, speed).

---

## 1. Taste Direction

```text
TASTE_DIRECTION:
- Developer preset: (choose one from the Developer Preset Pack)
- Visual density: (1-10)
- Motion level: (1-10)
- Color direction:
- Typography direction:
- Component direction:
DIALS:
- DESIGN_VARIANCE: (1-10) — 1 is safe, 10 is unconventional
- MOTION_INTENSITY: (1-10) — 1 is static, 10 is cinematic
- VISUAL_DENSITY: (1-10) — 1 is spacious, 10 is dense
```

Suggested dials by **developer** context:

| Context | Variance | Motion | Density |
|---|---:|---:|---:|
| Devtool console | 5-6 | 2-4 | 6-7 |
| SaaS product | 6-7 | 3-5 | 4-5 |
| Admin dashboard | 4-6 | 1-3 | 6-8 |
| Docs / portal | 4-5 | 1-2 | 5-6 |
| AI agent workspace | 6-7 | 3-5 | 5-6 |
| Design system starter | 5-6 | 2-3 | 5-6 |
| Redesign existing | 5-7 | 2-4 | 5-7 |

---

## 2. UI Plan

```text
UI_PLAN:
- Layout structure:
- Component list:
- Responsive plan: (360 / 768 / 1280)
- Accessibility plan:
- State plan: (loading / empty / error / success)
- Edge cases:
```

---

## 3. Pre-Flight Check Lite

Return **YES/NO** for every item:

```text
PRE_FLIGHT_LITE:
1. Brief understood? YES/NO
2. Page type identified? YES/NO
3. Main user action clear? YES/NO
4. Visual direction selected? YES/NO
5. Anti-slop risks identified? YES/NO
6. Responsive plan ready? YES/NO
7. Accessibility risks checked? YES/NO
8. Component states considered? YES/NO
9. Copy tone selected? YES/NO
10. Verdict: PASS_TO_CODE / NEEDS_MORE_BRIEF
```

---

## 4. Anti-Slop Check

FAIL if the plan includes any of the following without a clear reason:

- default purple/cyan AI gradient
- meaningless glassmorphism
- three generic horizontal feature cards
- unjustified glowing CTA
- generic SaaS hero (headline + two CTAs + floating mockup)
- mixed emoji/icons
- meaningless looping animation
- stock copy (“revolutionary”, “seamless”, “elevate”)
- Inter, slate, and rounded cards by default when unjustified

```text
ANTI_SLOP_RISKS: ...
```

---

## 5. Design system map (choose one)

- Microsoft / enterprise → Fluent UI
- Material-flavored → Material 3
- Shopify admin → Polaris
- GitHub / devtool → Primer-style
- Trust / public sector → GOV.UK / USWDS-style
- Indie SaaS / custom → Tailwind + owned components (customize shadcn; do not use it unchanged)

**Use one system per project.**

---

## 6. Typography & layout

- Do not default to Inter.
- Give headings rhythm; keep body text around 60-75 characters per line; use at most two font families with a reason.
- Give the grid rhythm; create one visual anchor; do not make every section title + paragraph + card.
- Mobile-first; extend to desktop deliberately.

---

## 7. Motion

- Motion should guide attention, provide feedback, or communicate state changes.
- `prefers-reduced-motion` is required.
- Do not loop indefinitely unless it helps explain content.

---

## 8. Self Review (before PR or design finalization)

```text
SELF_REVIEW:
- Brief alignment: PASS/FAIL
- Visual hierarchy: PASS/FAIL
- Originality: PASS/FAIL
- Accessibility: PASS/FAIL
- Mobile: PASS/FAIL
- Component quality: PASS/FAIL
- Verdict: PASS_TO_CODE / NEEDS_POLISH / NEEDS_REDESIGN
```

After UI implementation: use `skills/ui-review-skill/SKILL.md` for the **Design QA Score**.

---

## Developer Preset Pack R1

Choose **one** preset as the north star. Component details: `skills/component-taste/SKILL.md`.

### 1. Developer Tool Console

| | |
|---|---|
| **Best for** | CLI companion, IDE panel, log viewer, config UI |
| **Avoid** | marketing hero, gradient showcase, decorative glass |
| **Color** | neutral dark/light; one accent color for actions |
| **Typography** | monospace for code; geometric sans for UI |
| **Layout** | sidebar + main; dense toolbar |
| **Components** | bordered panels, compact tables, monospace blocks |
| **CTA** | solid primary; no glow |
| **Motion** | 1-3 |
| **Density** | 6-8 |
| **PASS** | fast to scan and keyboard-friendly |
| **FAIL** | landing-style hero inside the console |

### 2. SaaS Product UI

| | |
|---|---|
| **Best for** | product app, onboarding, settings |
| **Avoid** | 3-card feature row, purple gradient hero |
| **Color** | light brand tint + neutral surfaces |
| **Typography** | readable sans; headings with clear weight contrast |
| **Layout** | app shell; sidebar or top nav with a clear reason |
| **Components** | cards with hierarchy; forms with clear labels |
| **CTA** | one primary action per view |
| **Motion** | 3-5 |
| **Density** | 4-5 |
| **PASS** | primary action is clear within three seconds |
| **FAIL** | generic SaaS template unchanged from the brief |

### 3. Admin Dashboard

| | |
|---|---|
| **Best for** | ops, analytics, CRUD admin |
| **Avoid** | cinematic motion, decorative illustration |
| **Color** | high-contrast data; semantic status colors |
| **Typography** | compact sans; tabular nums |
| **Layout** | grid widgets; filter bar sticky |
| **Components** | tables, filters, KPI tiles |
| **CTA** | secondary for bulk actions; primary for save |
| **Motion** | 1-3 |
| **Density** | 6-8 |
| **PASS** | every widget handles empty/loading/error states |
| **FAIL** | metrics disappear while “beautifying” the UI |

### 4. AI Agent Workspace

| | |
|---|---|
| **Best for** | chat + tools + run history |
| **Avoid** | sci-fi gradient, avatar carousel |
| **Color** | calm neutral; accent for send/run actions |
| **Typography** | readable 15-16px body; code blocks mono |
| **Layout** | split: thread + context panel |
| **Components** | message list, tool cards, status chips |
| **CTA** | send/stop actions are clear; no infinite pulse |
| **Motion** | 3-5 |
| **Density** | 5-6 |
| **PASS** | hierarchy message vs system vs tool |
| **FAIL** | chat bubbles look like every other AI demo |

### 5. Docs / Developer Portal

| | |
|---|---|
| **Best for** | API docs, guides, changelog |
| **Avoid** | marketing fluff on reference pages |
| **Color** | light/dark readable; link contrast cao |
| **Typography** | prose + mono code; heading anchor |
| **Layout** | left nav + content + optional TOC |
| **Components** | code blocks, callouts, version badge |
| **CTA** | copy code, try API — no glow |
| **Motion** | 1-2 |
| **Density** | 5-6 |
| **PASS** | headings are scannable and search works |
| **FAIL** | code samples lack sufficient contrast |

### 6. Marketplace Listing Page

| | |
|---|---|
| **Best for** | extension/app store listing |
| **Avoid** | fake metrics, stock hero |
| **Color** | trust + screenshot frame neutral |
| **Typography** | clear H1; scannable bullets |
| **Layout** | proof-focused hero (real screenshot) + features + install |
| **Components** | media gallery, compatibility badges |
| **CTA** | install/get — one primary action |
| **Motion** | 2-4 |
| **Density** | 4-5 |
| **PASS** | real screenshots and specific copy |
| **FAIL** | generic “boost productivity” |

### 7. Mobile Utility App

| | |
|---|---|
| **Best for** | utility, settings-light, field tool |
| **Avoid** | shrinking a desktop layout |
| **Color** | high contrast outdoor; dark mode |
| **Typography** | 16px+ body; short labels |
| **Layout** | bottom navigation or FAB with a clear reason |
| **Components** | large touch targets, sheets |
| **CTA** | thumb-zone primary |
| **Motion** | 2-4 |
| **Density** | 4-5 |
| **PASS** | one-hand primary flow |
| **FAIL** | tap target < 44px |

### 8. Design System Starter

| | |
|---|---|
| **Best for** | tokens, primitives, and internal documentation sites |
| **Avoid** | turning the design system into a marketing page |
| **Color** | token scale documented |
| **Typography** | clear type scale; no arbitrary fonts |
| **Layout** | component gallery + usage |
| **Components** | every state documented |
| **CTA** | copy token / view code |
| **Motion** | 2-3 |
| **Density** | 5-6 |
| **PASS** | buttons/cards include state matrices |
| **FAIL** | screenshots exist without specifications |

### 9. Redesign Existing UI

| | |
|---|---|
| **Best for** | improving UI while preserving flow (see `redesign-skill`) |
| **Avoid** | changing routes/fields or applying a cosmetic-only paint-over |
| **Color** | map colors from the existing brand |
| **Typography** | improve hierarchy without unjustified font changes |
| **Layout** | inventory first; choose refresh/refactor/rebrand/rebuild |
| **Components** | keep/remove/improve list |
| **CTA** | preserve familiar placement when possible |
| **Motion** | 2-4 |
| **Density** | theo brief |
| **PASS** | before/after changes have clear justification |
| **FAIL** | functionality is lost |

### 10. Image-to-Code UI

| | |
|---|---|
| **Best for** | implementation from mockups/screenshots |
| **Avoid** | guessing spacing or dropping accessibility |
| **Color** | derive colors from the image and project tokens |
| **Typography** | measure proportions; do not default to Inter |
| **Layout** | derive the grid from the image; document responsive assumptions |
| **Components** | map one-to-one with an uncertainty list |
| **CTA** | match the reference image |
| **Motion** | match the reference or keep it minimal |
| **Density** | match the reference |
| **PASS** | side-by-side result matches the primary structure |
| **FAIL** | a generic template replaces the reference |

---

## Required workflow

1. Design Read → Taste Direction → UI Plan.
2. Pre-Flight Check Lite → code only after `PASS_TO_CODE`.
3. Anti-Slop and component rules during implementation.
4. Self Review; use the UI Review Skill and Design QA Score if needed.

## Combined output (before coding)

```text
DESIGN_READ: ...
TASTE_DIRECTION: ...
DIALS: variance= / motion= / density=
UI_PLAN: ...
PRE_FLIGHT_LITE: (10 items + verdict)
ANTI_SLOP_RISKS: ...
VERDICT: PASS_TO_CODE | NEEDS_MORE_BRIEF
```
