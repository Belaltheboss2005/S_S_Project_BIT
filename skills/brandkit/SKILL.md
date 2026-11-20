---
name: brandkit
description: Creates a brand kit covering color, typography, logo vibe, mockups, and visual direction beyond surface styling.
---

# Brandkit Skill VI

Use this skill to establish a brand direction before UI work.

## Brand kit components

- positioning: who uses it and why they can trust it
- feeling: strong, approachable, premium, technical, practical, or community-focused
- primary, secondary, and neutral colors
- typography: heading, body, and mono when needed
- icon style
- illustration/photo style
- usage exclusions

## Output

```text
BRAND_READ: ...
COLOR_SYSTEM: ...
TYPE_SYSTEM: ...
IMAGE_STYLE: ...
UI_APPLICATION: ...
DO_NOT_USE: ...
```

## For marketplace listings and devtools

Prioritize clarity, trust, and practical evidence: real screenshots, clear changelogs, and no fake-startup polish. Real repository, license, and publisher evidence is stronger than glossy mockups.

## Required workflow

1. Read the brief and existing inventory.
2. Identify real users instead of designing from vague personal taste.
3. Choose the brand feeling before choosing colors or components.
4. Set `DESIGN_VARIANCE`, `MOTION_INTENSITY`, and `VISUAL_DENSITY`.
5. Use effects only when they improve understanding or interaction.
6. Design mobile-first, then expand to desktop.
7. Return clear PASS/FAIL criteria before coding.

## Default anti-slop rules

Do not default to:

- purple/cyan AI-SaaS gradients
- centered hero + subtitle + two CTAs + floating mockup
- three identical horizontal feature cards
- glassmorphism across the entire interface
- default Inter/slate fonts without justification
- mixed icons and emoji
- distracting infinite animation

## Output before implementation

```text
DESIGN_READ: ...
DIALS: variance/motion/density = ...
PLAN: ...
ANTI_SLOP_RISKS: ...
VERDICT: PASS_TO_CODE or NEEDS_BRIEF
```
