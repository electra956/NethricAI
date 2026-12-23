"""Minimal Prometheus text-format metrics (no extra dependency, ADR-051).

Exposed at ``/metrics`` only when ``SECASSESS_METRICS_TOKEN`` is set, and then only with
that bearer token. Labels are fixed route templates and status classes, never user data.
"""

from __future__ import annotations

import threading
import time
from collections import Counter


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: Counter[tuple[str, str]] = Counter()
        self.started = time.time()

    @staticmethod
    def _area(path: str) -> str:
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 3 and parts[0] == "api":
            # /api/v1/<area>/... ; ids are never used as labels
            return parts[2] if parts[2] != "projects" or len(parts) < 5 else f"projects.{parts[4]}"
        return parts[0] if parts else "root"

    def observe_request(self, path: str, status: int) -> None:
        key = (self._area(path), f"{status // 100}xx")
        with self._lock:
            self._requests[key] += 1

    def render(self, gauges: dict[str, float]) -> str:
        lines = ["# HELP secassess_http_requests_total HTTP requests by area and status class",
                 "# TYPE secassess_http_requests_total counter"]
        with self._lock:
            for (area, cls), n in sorted(self._requests.items()):
                lines.append(f'secassess_http_requests_total{{area="{area}",status="{cls}"}} {n}')
        lines += ["# TYPE secassess_uptime_seconds gauge",
                  f"secassess_uptime_seconds {time.time() - self.started:.0f}"]
        for name, value in sorted(gauges.items()):
            lines += [f"# TYPE secassess_{name} gauge", f"secassess_{name} {value:g}"]
        return "\n".join(lines) + "\n"
