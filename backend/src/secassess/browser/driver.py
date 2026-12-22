"""Browser driver protocol: the seam between workspace policy and a real browser.

The workspace (policy, capture, lifecycle) is driver-independent. A driver MUST:

* call ``RequestInterceptor.on_request`` for every network request the browser makes,
  including each redirect hop, sub-resource, popup and analyst-typed navigation, and
  abort the request when the verdict is not ``allowed``;
* never follow a redirect itself: it hands each 3xx back to the browser, whose next
  hop is intercepted again (so scope is rechecked at every redirect);
* refuse WebSockets, service workers and downloads, reporting them as blocked channels;
* return page state as raw, untrusted data and never read form field values.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class InterceptedRequest:
    method: str
    url: str
    resource_type: str
    is_navigation: bool
    header_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class InterceptedResponse:
    request: InterceptedRequest
    status: int
    headers: Mapping[str, str]
    body: bytes | None = None  # only for scripts, capped by the driver


@dataclass(frozen=True)
class GuardVerdict:
    allowed: bool
    reason: str | None = None


class RequestInterceptor(Protocol):
    def on_request(self, request: InterceptedRequest) -> GuardVerdict: ...

    def on_response(self, response: InterceptedResponse) -> None: ...

    def on_blocked_channel(self, kind: str, url: str) -> None: ...


@dataclass(frozen=True)
class RawPageState:
    """Untrusted page state. ``forms`` items are raw dicts; capture sanitizes them."""

    url: str
    title: str | None
    forms: list[dict[str, Any]] = field(default_factory=list)


class BrowserContextHandle(Protocol):
    def goto(self, url: str) -> RawPageState: ...

    def fill(self, selector: str, value: str) -> None: ...

    def click(self, selector: str) -> RawPageState: ...

    def snapshot(self) -> RawPageState: ...

    def close(self) -> None: ...


class BrowserDriver(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...

    def new_context(self, *, interceptor: RequestInterceptor) -> BrowserContextHandle: ...

    def resolve(self, host: str) -> tuple[str, ...] | None:
        """Resolved IP strings for a hostname, or None if the driver cannot resolve."""
        ...

    def close(self) -> None: ...
