---
name: redesign-existing-projects
description: Audits and redesigns dev/SaaS/dashboard UIs using Refresh, Refactor, Rebrand, or Rebuild without breaking features, routes, or fields.
---

# DMCTN Redesign Skill (v0.3)

Use this skill when a project **already has UI**—such as SaaS, dashboards, devtools, docs, or agent workspaces—and needs improvement.

**Rule:** Do not code immediately. Complete the audit, choose a mode, and produce the required output first.

Reference: `skills/taste-skill/SKILL.md` (preset **Redesign Existing UI**) and `.cursor/rules/dmctn-taste-gate.mdc`.

---

## Redesign modes (choose one)

| Mode | Description | When to use |
|------|--------|----------|
| **Refresh** | Make small updates to spacing, color, type, and micro-components while **preserving the main layout** | The UI structure is sound but visually outdated |
| **Refactor** | Improve structure and hierarchy and regroup sections while **preserving flow and routes** | UX is messy but the feature set is sound |
| **Rebrand** | Change visual identity, including colors, fonts, and tone, while **preserving features and layout shell** | A new brand, with existing flows retained |
| **Rebuild** | Recreate the UI when the old version is too weak, while maintaining **feature-by-feature parity** | Legacy UI cannot be rescued by refresh |

**Do not use Rebuild** unless the user or brief confirms the risk.

---

## Audit (before choosing a mode)

- Route / screen inventory
- Working features that must remain intact
- Visual, UX, mobile, accessibility, and performance issues
- **Protected points**: APIs, field names, deep links, and permissions

---

## Anti-slop (redesign)

Do not turn a redesign into:

- generic SaaS hero + 3 cards
- AI gradients + glass across the entire page
- renaming menus/routes and disorienting users
- removing loading/empty/error states

---

## Required output

```text
CURRENT_UI_INVENTORY:
- (screens / components / flows)

KEEP:
- ...

REMOVE:
- ... (reason; do not remove hidden functionality)

IMPROVE:
- ...

SELECTED_REDESIGN_MODE: Refresh | Refactor | Rebrand | Rebuild
RISK_LIST:
- (regression, training cost, a11y break, perf)

IMPLEMENTATION_PLAN:
- Phase 1: ...
- Phase 2: ...

BEFORE_AFTER_REVIEW:
- Brief alignment: PASS/FAIL
- Hierarchy delta: ...
- Mobile: PASS/FAIL
- Accessibility: PASS/FAIL

VERDICT: PASS_TO_CODE | NEEDS_MORE_AUDIT
```

After implementation, run `skills/ui-review-skill/SKILL.md` for the Design QA Score.

---

## PASS / FAIL

**PASS** when the mode is appropriate, keep/improve decisions are justified, functionality remains intact, and hierarchy improves measurably.

**FAIL** when routes/fields/states are lost, only colors change, rebuild proceeds without inventory, or mobile/accessibility is worse.

---

## Workflow

1. Inventory + audit.
2. Choose a mode (default to **Refresh** if uncertain).
3. Keep / Remove / Improve list.
4. Risk + implementation plan.
5. Taste Gate + Pre-Flight (`taste-skill`).
6. Implement incrementally by component.
7. Complete before/after review and use the UI Review Skill if needed.
