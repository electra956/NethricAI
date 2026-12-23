"""Playwright (Chromium) driver for the analyst-led browser workspace.

Per ADR-016 this package is the only place allowed to import ``playwright`` and
``socket``. The driver enforces the ``BrowserDriver`` contract:

* ``context.route("**/*")`` sends every request (navigations, sub-resources, popups,
  analyst-typed URLs) to the workspace guard before anything leaves the browser;
* allowed requests are fetched with ``max_redirects=0``. Chromium never follows a
  3xx natively (Playwright does not route natively-followed hops): a navigation 3xx
  is replaced by a client-side redirect page, so the next hop is a *new* navigation
  that is routed and re-checked; a sub-resource 3xx is followed here, hop by hop,
  with the guard consulted for every hop; method-preserving redirects of non-GET
  requests are refused;
* WebSockets, service workers and downloads are refused;
* form capture reads element *attributes* only and never ``.value``.

All Playwright calls run on one dedicated thread (the sync API is thread-bound).
Limitations: Chromium resolves DNS again after our pre-check (TOCTOU), so the
resolved-IP check is defence in depth until the egress proxy pins connections.
"""

from __future__ import annotations

import html
import json
import re
import socket
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar
from urllib.parse import urljoin

from playwright.sync_api import (
    APIResponse,
    Browser,
    BrowserContext,
    Page,
    Playwright,
    Request,
    Route,
    WebSocketRoute,
    sync_playwright,
)
from playwright.sync_api import Error as PlaywrightError

from secassess.browser.driver import (
    GuardVerdict,
    InterceptedRequest,
    InterceptedResponse,
    RawPageState,
    RequestInterceptor,
)

T = TypeVar("T")
SCRIPT_BODY_LIMIT = 1_000_000
MAX_SUBRESOURCE_HOPS = 5
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_LAUNCH_ARGS = [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--no-first-run",
    "--no-default-browser-check",
    "--safebrowsing-disable-auto-update",
    "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication",
]
# Reads attributes only. Never touches .value / .defaultValue / .checked.
_FORMS_JS = """
() => Array.from(document.forms).slice(0, 50).map(f => ({
  action: f.getAttribute('action') || '',
  method: f.getAttribute('method') || 'get',
  fields: Array.from(f.elements).slice(0, 200)
    .filter(e => e.getAttribute('name') || e.id)
    .map(e => ({
      name: e.getAttribute('name') || e.id || '',
      type: (e.getAttribute('type') || e.tagName || 'text').toLowerCase(),
      required: e.hasAttribute('required'),
      autocomplete: e.getAttribute('autocomplete'),
    })),
}))
"""


def resolve_host(host: str) -> tuple[str, ...] | None:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return None
    return tuple(sorted({str(info[4][0]) for info in infos}))


def _blocked_page(reason: str) -> str:
    return (
        "<!doctype html><title>Blocked by secassess</title>"
        f"<p>Request blocked by the workspace guard: {html.escape(reason)}</p>"
    )


def _client_redirect_page(target: str) -> str:
    return (
        "<!doctype html><head><title>Redirecting</title>"
        f'<meta http-equiv="refresh" content="0;url={html.escape(target, quote=True)}">'
        f"<script>location.replace({json.dumps(target)})</script></head>"
    )


class PlaywrightContextHandle:
    def __init__(self, driver: PlaywrightDriver, context: BrowserContext, page: Page) -> None:
        self._driver = driver
        self._context = context
        self._page = page
        self.pending_redirect = False
        self.redirect_from: str | None = None
        self.nav_blocked = False

    def _settle(self) -> None:
        """Wait for client-side redirect hops issued by ``_on_route`` (each re-checked).

        The redirect page's own URL is recorded when it is served, so a hop that has
        already happened is not waited for again, and a hop the guard blocked ends the
        wait immediately instead of running into the navigation timeout.
        """
        for _ in range(12):
            if not self.pending_redirect:
                try:  # let page scripts' XHR/fetch calls through the guard briefly
                    self._page.wait_for_load_state("networkidle", timeout=3000)
                except PlaywrightError:
                    pass
                return
            self.pending_redirect = False
            source = self.redirect_from or self._page.url
            self.redirect_from = None
            deadline = time.monotonic() + self._driver.nav_timeout_ms / 1000
            try:
                while (self._page.url == source and not self.nav_blocked
                       and time.monotonic() < deadline):
                    self._page.wait_for_timeout(25)  # dispatches route callbacks
                if self.nav_blocked or self._page.url == source:
                    return
                self._page.wait_for_load_state("load", timeout=self._driver.nav_timeout_ms)
            except PlaywrightError:
                return

    def _snapshot(self) -> RawPageState:
        page = self._page
        try:
            title: str | None = page.title()
        except PlaywrightError:
            title = None
        try:
            forms: Any = page.evaluate(_FORMS_JS)
        except PlaywrightError:
            forms = None
        raw_forms = forms if isinstance(forms, list) else []
        return RawPageState(url=page.url, title=title, forms=raw_forms)

    def goto(self, url: str) -> RawPageState:
        def run() -> RawPageState:
            self.nav_blocked = False
            try:
                self._page.goto(url, wait_until="load", timeout=self._driver.nav_timeout_ms)
            except PlaywrightError:
                pass  # blocked / failed navigations are reported by the guard
            self._settle()
            return self._snapshot()

        return self._driver.call(run)

    def fill(self, selector: str, value: str) -> None:
        self._driver.call(
            lambda: self._page.fill(selector, value, timeout=self._driver.action_timeout_ms)
        )

    def click(self, selector: str) -> RawPageState:
        def run() -> RawPageState:
            self.nav_blocked = False
            self._page.click(selector, timeout=self._driver.action_timeout_ms)
            try:
                self._page.wait_for_load_state("load", timeout=self._driver.nav_timeout_ms)
            except PlaywrightError:
                pass
            self._settle()
            return self._snapshot()

        return self._driver.call(run)

    def snapshot(self) -> RawPageState:
        return self._driver.call(self._snapshot)

    def close(self) -> None:
        def run() -> None:
            try:
                self._context.close()
            except PlaywrightError:
                pass

        self._driver.call(run)


class PlaywrightDriver:
    def __init__(
        self,
        *,
        headless: bool = True,
        egress_proxy: str | None = None,
        nav_timeout_ms: int = 15_000,
        action_timeout_ms: int = 10_000,
    ) -> None:
        self.nav_timeout_ms = nav_timeout_ms
        self.action_timeout_ms = action_timeout_ms
        self._headless = headless
        self._proxy = egress_proxy
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="secassess-browser")
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._version = "unknown"
        self.call(self._start)

    @property
    def name(self) -> str:
        return "playwright-chromium"

    @property
    def version(self) -> str:
        return self._version

    def call(self, fn: Callable[[], T]) -> T:
        timeout = (self.nav_timeout_ms + self.action_timeout_ms) / 1000 + 30
        return self._executor.submit(fn).result(timeout=timeout)

    def _start(self) -> None:
        self._pw = sync_playwright().start()
        kwargs: dict[str, Any] = {"headless": self._headless, "args": list(_LAUNCH_ARGS)}
        if self._proxy:
            kwargs["proxy"] = {"server": self._proxy}
        self._browser = self._pw.chromium.launch(**kwargs)
        self._version = self._browser.version

    def resolve(self, host: str) -> tuple[str, ...] | None:
        return resolve_host(host)

    def new_context(self, *, interceptor: RequestInterceptor) -> PlaywrightContextHandle:
        def run() -> PlaywrightContextHandle:
            assert self._browser is not None
            context = self._browser.new_context(
                service_workers="block",
                accept_downloads=False,
                ignore_https_errors=False,
                bypass_csp=False,
            )
            page = context.new_page()
            handle = PlaywrightContextHandle(self, context, page)
            context.route(
                "**/*", lambda route, request: self._on_route(interceptor, handle, route, request)
            )
            context.route_web_socket(
                re.compile(r".*"), lambda ws: self._on_websocket(interceptor, ws)
            )
            return handle

        return self.call(run)

    def _fetch(self, route: Route, url: str | None = None) -> APIResponse | None:
        try:
            if url is None:
                return route.fetch(max_redirects=0, timeout=self.nav_timeout_ms)
            return route.fetch(
                url=url, method="GET", max_redirects=0, timeout=self.nav_timeout_ms
            )
        except PlaywrightError:
            return None

    @staticmethod
    def _report(
        interceptor: RequestInterceptor, req: InterceptedRequest, resp: APIResponse
    ) -> None:
        body: bytes | None = None
        ctype = resp.headers.get("content-type", "").lower()
        if req.resource_type == "script" or "javascript" in ctype:
            try:
                body = resp.body()[:SCRIPT_BODY_LIMIT]
            except PlaywrightError:
                body = None
        interceptor.on_response(InterceptedResponse(req, resp.status, dict(resp.headers), body))

    @staticmethod
    def _check(interceptor: RequestInterceptor, req: InterceptedRequest) -> GuardVerdict:
        try:
            return interceptor.on_request(req)
        except Exception:  # guard fault => deny
            return GuardVerdict(False, "guard_error")

    def _on_route(
        self,
        interceptor: RequestInterceptor,
        handle: PlaywrightContextHandle,
        route: Route,
        request: Request,
    ) -> None:
        current = InterceptedRequest(
            method=request.method,
            url=request.url,
            resource_type=request.resource_type,
            is_navigation=request.is_navigation_request(),
            header_names=tuple(request.headers.keys()),
        )
        main_nav = current.is_navigation and request.frame == handle._page.main_frame
        if not self._check(interceptor, current).allowed:
            if main_nav:
                handle.nav_blocked = True
            route.abort("blockedbyclient")
            return
        resp = self._fetch(route)
        if resp is None:
            route.abort("failed")
            return
        self._report(interceptor, current, resp)
        hops = 0
        while resp.status in _REDIRECTS and "location" in resp.headers:
            target = urljoin(current.url, resp.headers["location"])
            if not target.startswith(("http://", "https://")):
                interceptor.on_blocked_channel("non_http_redirect", current.url)
                route.fulfill(status=403, content_type="text/html", body=_blocked_page("redirect"))
                return
            if resp.status in {307, 308} and current.method not in {"GET", "HEAD"}:
                interceptor.on_blocked_channel("method_preserving_redirect", target)
                route.fulfill(
                    status=403, content_type="text/html", body=_blocked_page("307/308 redirect")
                )
                return
            if current.is_navigation:
                # Hand Chromium a client-side redirect: the next hop becomes a fresh,
                # routed navigation, so the guard re-checks it like any other request.
                if main_nav:
                    handle.pending_redirect = True
                    handle.redirect_from = request.url
                headers = {"cache-control": "no-store"}
                if "set-cookie" in resp.headers:
                    headers["set-cookie"] = resp.headers["set-cookie"]
                route.fulfill(
                    status=200,
                    content_type="text/html",
                    headers=headers,
                    body=_client_redirect_page(target),
                )
                return
            hops += 1
            if hops > MAX_SUBRESOURCE_HOPS or current.method not in {"GET", "HEAD"}:
                interceptor.on_blocked_channel("subresource_redirect", target)
                route.abort("blockedbyclient")
                return
            current = InterceptedRequest(
                "GET", target, current.resource_type, False, current.header_names
            )
            if not self._check(interceptor, current).allowed:
                route.abort("blockedbyclient")
                return
            nxt = self._fetch(route, target)
            if nxt is None:
                route.abort("failed")
                return
            resp = nxt
            self._report(interceptor, current, resp)
        route.fulfill(response=resp)

    @staticmethod
    def _on_websocket(interceptor: RequestInterceptor, ws: WebSocketRoute) -> None:
        interceptor.on_blocked_channel("websocket", ws.url)
        ws.close()

    def close(self) -> None:
        def run() -> None:
            if self._browser is not None:
                self._browser.close()
            if self._pw is not None:
                self._pw.stop()

        try:
            self.call(run)
        finally:
            self._executor.shutdown(wait=False)
