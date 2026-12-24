# Accessibility readiness

**Status:**
- No formal accessibility audit (WCAG 2.2 conformance testing) has been performed, so
  Nethric AI makes **no conformance claim**.
- This page records what was designed in, what was checked, and the known gaps.

## Dashboard: implemented

- **Semantic structure:**
  - landmarks (`aside`, `nav aria-label="Main"`, `main`, `header`), headings per view, and
    `aria-current="page"` on the active navigation item;
  - tables for tabular data;
  - `role="tablist"`/`role="tab"` with `aria-selected` in Findings;
  - `aria-expanded` on expandable evidence rows.
- **Forms:** every input added in Phases 8–10 has a visible label or an `aria-label`.
  Destructive buttons say what they do ("Engage kill switch", "Deactivate").
- **Status messages:** errors render with `role="alert"` and loading states with
  `role="status"`.
- **Colour:**
  - Text on the near-black background uses the 300/400 shades of venom green and violet,
    chosen for at least 4.5:1 contrast.
  - Meaning is never conveyed by colour alone: every badge carries its text
    ("Candidate", "Reviewed finding", "Simulated").
- **Keyboard:** all actions are native `button`, `select` and `input` elements, so focus
  order follows the DOM. Inputs have a visible focus style; buttons rely on the browser's
  default focus outline, which is not removed.

## CLI: implemented

- **Plain text:** every status is spelled out (`[FAIL]`, `[WARN]`), so colour is
  decoration only; output stays meaningful without colour.
- **Machine-readable output:** `doctor --json` and `status --json` work with screen
  readers and automation.
- **Prompts** state their default, and destructive prompts ask for a typed word rather
  than relying on colour.

## Known gaps (not yet done)

- No screen-reader testing (NVDA, JAWS or VoiceOver) and no automated audit (axe,
  Lighthouse) in CI.
- **Application map:** the interactive graph (React Flow) is mouse-oriented. The feature
  tree and coverage table offer the same information in accessible form, but the graph
  itself has no keyboard navigation.
- Contrast was chosen by design and spot-checked, not measured on every component.
- No reduced-motion handling beyond what the browser provides.

## Before claiming conformance

1. Run axe-core in CI against every view, and fix the findings.
2. Do a manual keyboard-only and screen-reader pass of the full demo workflow.
3. Commission an independent WCAG 2.2 AA evaluation, and publish its scope and result.
