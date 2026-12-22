"""Analyst-led, isolated browser workspace (driver-independent policy and capture).

Concrete browser drivers live in ``secassess.workers`` (ADR-016); nothing in this
package imports a browser, socket or HTTP client.
"""

from .driver import (
    BrowserContextHandle,
    BrowserDriver,
    GuardVerdict,
    InterceptedRequest,
    InterceptedResponse,
    RawPageState,
    RequestInterceptor,
)
from .workspace import (
    BrowserActionError,
    BrowserWorkspace,
    NavigationRefusedError,
    NavigationResult,
    PendingSession,
    SessionAccessDeniedError,
    SessionDeniedError,
    SessionNotFoundError,
    SessionUnavailableError,
    WorkspaceConfig,
    WorkspaceError,
)

__all__ = [
    "BrowserActionError",
    "BrowserContextHandle",
    "BrowserDriver",
    "BrowserWorkspace",
    "GuardVerdict",
    "InterceptedRequest",
    "InterceptedResponse",
    "NavigationRefusedError",
    "NavigationResult",
    "PendingSession",
    "RawPageState",
    "RequestInterceptor",
    "SessionAccessDeniedError",
    "SessionDeniedError",
    "SessionNotFoundError",
    "SessionUnavailableError",
    "WorkspaceConfig",
    "WorkspaceError",
]
