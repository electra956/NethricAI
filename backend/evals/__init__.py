"""Reproducible evaluation suites for secassess / Nethric AI (Phase 9, ADR-055).

Run with ``uv run python -m evals.run`` from ``backend/``. All suites use fixed, local,
deterministic fixtures (the lab application, a hardened variant of it, the Phase 4
held-out corpus, the Phase 5 retrieval corpus and the Phase 6/7 rigs), so results are
comparable only with other runs in an equivalent controlled environment.
"""
