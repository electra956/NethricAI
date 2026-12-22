"""Concrete workers. Only this package may import browser or socket modules (ADR-016).

``playwright`` is an optional dependency (``uv sync --extra browser``); import
``secassess.workers.playwright_driver`` explicitly when a browser driver is configured.
"""
