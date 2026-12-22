---
id: evidence-review
name: Evidence Review and Provenance Check
version: 1.0.0
description: Offline review of stored evidence items, provenance completeness, redaction hygiene, and SHA-256 integrity notes.
capabilities:
  - evidence.review
trust_level: reference
status: reviewed
---

# Evidence Review and Provenance Check Skill

## Purpose
Support analysts and independent reviewers in validating that recorded evidence meets quality, provenance, and redaction standards before drafting findings.

## Rules
- **Offline only:** Do not propose network access during evidence review.
- **Integrity vs. truth:** Always state clearly that SHA-256 hashes verify **byte integrity only**, not correctness, completeness, or exploitability.
- **Secret hygiene:** Check for leaked tokens, cookies, API keys, or session headers and flag any unredacted content for remediation.
- **Human confirmation required:** Never mark a finding as `CONFIRMED`. Only an independent human reviewer may confirm a finding against its current content digest.

## Output expectations
1. Provenance checklist (decision ID, task ID, capability ID, tool version, source references).
2. Explicit confidence rating (`low`, `medium`, `high`) and limitations statement.
3. Recommended follow-up questions for the human reviewer.
