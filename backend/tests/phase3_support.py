"""Shared Phase 3 test support: lab engagement, lab core, fixture server, fake driver."""

from __future__ import annotations

import html.parser
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secassess.browser.driver import (
    InterceptedRequest,
    InterceptedResponse,
    RawPageState,
    RequestInterceptor,
)
from secassess.browser.workspace import BrowserWorkspace, WorkspaceConfig
from secassess.contracts import (
    ApprovedEngagement,
    EngagementScope,
    Environment,
    ExecutionBudget,
    ScopeTarget,
    TargetKind,
)
from secassess.contracts.common import utcnow
from secassess.policy.service import PolicyConfig
from secassess.recon.agent import ReconAgent
from secassess.recon.recorder import ObservationRecorder
from secassess.recon.store import InMemoryObservationStore, ObservationStore
from secassess.security.redaction import InMemorySecretVault
from secassess.wiring import Core, build_core

from .conftest import ADMIN, APPROVER

LAB_HOST = "127.0.0.1"


def lab_engagement(port: int, **overrides: Any) -> ApprovedEngagement:
    now = utcnow()
    base: dict[str, Any] = dict(
        id="eng-lab",
        version=1,
        project_id="proj-lab",
        name="Acme demo fixture (isolated lab)",
        authorization_reference="LAB-FIXTURE-001 (local deterministic fixture)",
        environment=Environment.ISOLATED_LAB,
        scope=EngagementScope(
            include=(
                ScopeTarget(kind=TargetKind.WEB_ORIGIN, scheme="http", host=LAB_HOST, port=port),
            ),
            exclude=(
                ScopeTarget(
                    kind=TargetKind.WEB_ORIGIN, scheme="http", host=LAB_HOST, port=port,
                    path_prefix="/admin",
                ),
            ),
            lab_hosts=frozenset({LAB_HOST}),
        ),
        allowed_capabilities=frozenset({"inventory.import", "mapping.browser_snapshot"}),
        budget=ExecutionBudget(
            max_requests=500, max_wall_seconds=36_000, max_tokens=1000, max_tasks=50
        ),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(days=1),
        approved_by=APPROVER.id,
    )
    base.update(overrides)
    return ApprovedEngagement(**base)


@dataclass
class LabRig:
    core: Core
    store: ObservationStore
    recorder: ObservationRecorder
    agent: ReconAgent
    vault: InMemorySecretVault
    workspace: BrowserWorkspace | None = None


def build_lab_rig(
    engagement: ApprovedEngagement,
    driver: Any | None = None,
    *,
    workers_enabled: bool = True,
    enable: tuple[str, ...] = ("inventory.import", "mapping.browser_snapshot"),
    ws_config: WorkspaceConfig | None = None,
    clock: Any = None,
) -> LabRig:
    core = build_core(PolicyConfig(workers_enabled=workers_enabled))
    core.engagements.register(engagement, APPROVER)
    for cap in enable:
        core.capabilities.enable(cap, ADMIN)
    store = InMemoryObservationStore()
    recorder = ObservationRecorder(evidence=core.evidence, store=store, audit=core.audit)
    agent = ReconAgent(core, recorder)
    agent.install(ADMIN)
    vault = InMemorySecretVault()
    rig = LabRig(core, store, recorder, agent, vault)
    if driver is not None:
        kwargs: dict[str, Any] = {}
        if clock is not None:
            kwargs["clock"] = clock
        rig.workspace = BrowserWorkspace(
            core=core, recorder=recorder, driver=driver, vault=vault, config=ws_config, **kwargs
        )
        rig.workspace.install(ADMIN)
    return rig


@contextmanager
def serve(app: FastAPI) -> Iterator[int]:
    """Serve an ASGI app on an ephemeral loopback port in a background thread."""
    config = uvicorn.Config(app, host=LAB_HOST, port=0, log_level="warning", lifespan="off")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("fixture server did not start")
        time.sleep(0.02)
    port = int(server.servers[0].sockets[0].getsockname()[1])
    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(timeout=10)


class MutableClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or utcnow()

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now = self.now + timedelta(**kw)


# ------------------------------------------------------------------ fake driver
class _PageParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title: str | None = None
        self._in_title = False
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self.forms.append({"id": a.get("id", ""), "action": a.get("action", ""),
                               "method": a.get("method", "get"), "fields": []})
        elif tag in {"input", "select", "textarea", "button"} and self.forms:
            if a.get("name") or a.get("id"):
                self.forms[-1]["fields"].append({
                    "name": a.get("name") or a.get("id"),
                    "id": a.get("id", ""),
                    "type": a.get("type", tag),
                    "required": "required" in a,
                    "autocomplete": a.get("autocomplete"),
                    # A misbehaving driver leaks values: capture must drop them.
                    "value": a.get("value", ""),
                })

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title = (self.title or "") + data


@dataclass
class FakeContext:
    """A minimal 'browser' over an ASGI app that honours the driver contract."""

    client: TestClient
    interceptor: RequestInterceptor
    url: str = "about:blank"
    title: str | None = None
    forms: list[dict[str, Any]] = field(default_factory=list)
    filled: dict[str, str] = field(default_factory=dict)
    closed: bool = False

    def _fetch(self, method: str, url: str, data: dict[str, str] | None, rtype: str,
               nav: bool) -> tuple[str, Any] | None:
        for _ in range(12):
            req = InterceptedRequest(method, url, rtype, nav, ("accept", "user-agent"))
            if not self.interceptor.on_request(req).allowed:
                return None
            resp = self.client.request(method, url, data=data)
            body = resp.content if rtype == "script" else None
            self.interceptor.on_response(
                InterceptedResponse(req, resp.status_code, dict(resp.headers), body)
            )
            if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                url = urljoin(url, resp.headers["location"])
                if resp.status_code in {302, 303}:
                    method, data = "GET", None
                continue
            return url, resp
        return None

    def _load(self, method: str, url: str, data: dict[str, str] | None = None) -> RawPageState:
        assert not self.closed, "context closed"
        got = self._fetch(method, url, data, "document", True)
        if got is not None:
            self.url, resp = got
            parser = _PageParser()
            if "html" in resp.headers.get("content-type", ""):
                parser.feed(resp.text)
            self.title, self.forms = parser.title, parser.forms
            for src in parser.scripts:
                self._fetch("GET", urljoin(self.url, src), None, "script", False)
        return self.snapshot()

    def goto(self, url: str) -> RawPageState:
        return self._load("GET", url)

    def fill(self, selector: str, value: str) -> None:
        assert not self.closed
        self.filled[selector] = value

    def click(self, selector: str) -> RawPageState:
        form_id = selector.split()[0].lstrip("#")
        form = next((f for f in self.forms if f["id"] == form_id), None)
        if form is None:
            raise LookupError("selector not found")
        data: dict[str, str] = {}
        for fld in form["fields"]:
            if fld["type"] in {"submit", "button"}:
                continue
            key = f"#{fld['id']}" if fld["id"] else fld["name"]
            data[fld["name"]] = self.filled.get(key, fld.get("value", ""))
        action = urljoin(self.url, form["action"] or self.url)
        if form["method"].lower() == "post":
            return self._load("POST", action, data)
        return self._load("GET", f"{action}?{urlencode(data)}")

    def snapshot(self) -> RawPageState:
        return RawPageState(url=self.url, title=self.title, forms=[dict(f) for f in self.forms])

    def close(self) -> None:
        self.closed = True
        self.client.cookies.clear()


class FakeDriver:
    """Serves every host from one ASGI app; ``dns`` maps hostnames to fake IPs."""

    def __init__(self, app: FastAPI, dns: dict[str, tuple[str, ...]] | None = None) -> None:
        self._app = app
        self.dns = dns or {}
        self.contexts: list[FakeContext] = []

    @property
    def name(self) -> str:
        return "fake-asgi"

    @property
    def version(self) -> str:
        return "1"

    def new_context(self, *, interceptor: RequestInterceptor) -> FakeContext:
        ctx = FakeContext(TestClient(self._app, follow_redirects=False), interceptor)
        self.contexts.append(ctx)
        return ctx

    def resolve(self, host: str) -> tuple[str, ...] | None:
        return self.dns.get(host)

    def close(self) -> None:
        for c in self.contexts:
            c.close()


def host_of(url: str) -> str:
    return urlsplit(url).hostname or ""
