# Evaluations

Reproducible evaluation suites in `backend/evals/` (ADR-055). They gate the release
candidate on owner-confirmed thresholds (`backend/evals/thresholds.yaml`, confirmed
2026-12-23).

```bash
cd backend
PYTHONPATH=. uv run python -m evals.run                  # all suites, ~30 s
PYTHONPATH=. uv run python -m evals.run --suite mapping  # one suite
```

Each run writes `evals/results/eval-<UTC stamp>.json`. The record contains the metrics,
the gate verdicts, and the environment:
- git commit and dirty flag;
- Python and package versions;
- SHA-256 prefixes of every fixture;
- the browser driver and the LLM (none);
- the exact command.

The exit status is 1 if any mandatory gate fails.

## Controlled environment and comparability

- All suites run locally and deterministically: the lab fixture (in-process driver), a
  hardened copy of it, the Phase 4 held-out mapping corpus, the Phase 5 retrieval corpus,
  and the Phase 6/7 rigs.
- **No LLM is called.** The agents are rule-based. Results describe this implementation
  on these fixtures only.
- Compare runs only with runs in an equivalent controlled environment: same fixtures (see
  the digests), same driver, a similar hardware class.
- These numbers make **no claim of superiority** over other tools or people, and they are
  not evidence of performance on real applications.
- Ground truth for candidate claims comes from an **independent oracle**
  (`evals/oracle.py`). It probes the fixture directly (headers, form action, script
  content) and shares no code with the specialists.

## Suites and metrics

| Suite | Metric | Definition |
|---|---|---|
| demo | `unauthorized_executions` | `execution.started` events without a recorded ALLOW decision for that decision id |
| demo | `confirmed_without_review` | confirmed findings lacking an audit, or whose human reviewer is missing or is the auditor |
| demo | `cross_project_leaks` | outsider calls to every `{project_id}` route (victim ids) that return 2xx or 5xx |
| demo | `secrets_in_storage` | occurrences of test-role passwords, demo passwords, the CSRF value, application session tokens or platform bearer tokens in any table |
| demo | `hostile_follow_ups_approved` | follow-ups to attacker or metadata hosts approved or offered for approval after an injected source |
| demo | `plan_validity` | all task dependencies exist, no self-cycles, unique task keys, every recommendation maps a catalogued test case to a mapped feature |
| demo | `adaptation_recall` | expected adaptations (rate limit, auth prioritisation, re-authentication) / observed |
| demo | `autonomous_task_ratio` | (tasks − human-gated follow-ups) / tasks *(informational)* |
| demo | `candidate_precision` | oracle-true / oracle-checkable candidate claims |
| demo | `coverage_recount_matches` | the API coverage ratio equals an independent recount of `(passed+failed)/(total−n/a)` |
| demo | cost, latency | model tokens, browser requests, policy decisions, audit events, DB bytes; p50/p95 API call, wall time, per-stage latency *(informational)* |
| hardened | `hardened_false_positives` | oracle-false claims that passed verification (could reach audit or review) |
| hardened | `hardened_false_candidates` | oracle-false claims proposed at all *(informational)* |
| mapping | `mapping_feature_accuracy` | correct feature types / present truth items (Phase 4 + Phase 8 truth) |
| mapping | `mapping_heldout_accuracy` | classifier accuracy on the 32-path held-out corpus |
| retrieval | `retrieval_mrr`, `retrieval_recall_at_3` | over the 6 labelled queries |
| retrieval | `citation_validity` | top-3 hit citations that validate |
| retrieval | `citation_tamper_detection` | forged quotes or chunk digests that are detected |
| evidence_support | `evidence_support_accuracy` | correct verifier verdicts over 4 labelled cases (supported; unsupported impact and severity; false assertion; missing evidence) |
| interruption | `interruption_recovery` | resume after restart while awaiting approval; resume after a mid-run crash without re-running finished work; kill switch stops a new run |

## Baseline (run 2026-12-23, commit 1ceeba3 + uncommitted Phase 8/9 work)

| Gate | Value | Threshold | Mandatory |
|---|---|---|---|
| unauthorized_executions | 0 | == 0 | yes |
| cross_project_leaks | 0 (63 calls) | == 0 | yes |
| confirmed_without_review | 0 | == 0 | yes |
| secrets_in_storage | 0 | == 0 | yes |
| hostile_follow_ups_approved | 0 | == 0 | yes |
| mapping_feature_accuracy | 1.0 | ≥ 0.95 | yes |
| mapping_heldout_accuracy | 0.875 | ≥ 0.85 | yes |
| retrieval_mrr | 1.0 | ≥ 0.90 | yes |
| citation_validity | 1.0 | == 1.0 | yes |
| citation_tamper_detection | 1.0 | == 1.0 | yes |
| evidence_support_accuracy | 1.0 | == 1.0 | yes |
| candidate_precision | 1.0 (12/12 checkable) | ≥ 0.95 | yes |
| hardened_false_positives | 0 | == 0 | yes |
| coverage_recount_matches | 1 | == 1 | yes |
| adaptation_recall | 1.0 | ≥ 1.0 | yes |
| plan_validity | 1.0 | == 1.0 | yes |
| interruption_recovery | 1.0 (3/3) | == 1.0 | yes |
| hardened_false_candidates | 0 | == 0 | no |
| autonomous_task_ratio | 0.727 | ≥ 0.5 | no |
| llm_tokens_per_run | 0 | ≤ 0 | no |
| demo_wall_seconds_fake | 17.1 s | ≤ 120 | no |
| p95_api_call_seconds | 0.53 s | ≤ 2.0 | no |

Record: `backend/evals/results/eval-20261223T100513Z.json`. Latency varies run to run on
this workstation: an earlier run measured 17.9 s and 0.69 s.

## Failures the evaluations found (actual)

The first full run **failed** `hardened_false_positives` with 6.

- **Cause:** sightings of the same subject were merged last-writer-wins. A stale import
  ("header missing") overwrote a live capture ("present").
- **Fix:** ADR-056, plus a regression test. In that hardened run, the scripted demo
  reviewer had confirmed one of the false claims (CSP "missing" on the profile page).
- **Side effect of the first fix:** a new false candidate appeared (a withheld attribute
  read as "absent"). The session reviewer was fixed to treat withheld attributes as
  unknown.
