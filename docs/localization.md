# Localization readiness

**Status:** English only. No translations exist and none are claimed.

## What is ready

- **Unicode end to end:** UTF-8 in the API, database, DOCX reports and CLI output. The
  generated documentation is written as UTF-8 regardless of the console code page.
- **Times:** stored and transmitted as UTC ISO-8601. The dashboard renders them with the
  browser's locale (`toLocaleString`).
- **Identifiers are not text:** coverage states, verdicts and roles are stable enum
  values in the API (e.g. `needs_more_evidence`). Labels are derived from them in one
  place, so they can be mapped to translations.
- **CLI messages** are plain strings without concatenated grammar in most places, which
  eases later extraction.

## Gaps

- **Hard-coded strings:**
  - Dashboard strings are inline in React components; there is no i18n framework
    (e.g. `react-intl` or `i18next`) yet.
  - CLI strings are inline; there is no `gettext` catalog.
  - DOCX report section titles are English constants.
- **Layout:** no right-to-left layout testing, and no testing of long translated strings
  in tables and badges.
- **Formats:** numbers and percentages are formatted in code, not through the locale.

## Path to a first translation

1. Extract the dashboard strings to message catalogs, and add a locale switcher.
2. Wrap the CLI messages in `gettext`, and ship catalogs in the wheel.
3. Make the report template's language selectable per report, and keep evidence and
   finding text in its original language.
4. Add pseudo-localization (expanded, accented strings) to CI to catch truncation and
   hard-coded text.
