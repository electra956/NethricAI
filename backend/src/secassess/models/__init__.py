"""Provider-agnostic Model Gateway with deterministic mock and verified HTTP adapters."""

from secassess.models.adapters import MockModelProvider, build_adapter
from secassess.models.gateway import ModelGateway
from secassess.models.types import (
    PROVIDER_SPECS,
    ModelError,
    ModelErrorKind,
    ModelInvocation,
    ModelResponse,
    ModelTestOutcome,
    ProviderKind,
    ProviderSpec,
)

__all__ = [
    "PROVIDER_SPECS",
    "MockModelProvider",
    "ModelError",
    "ModelErrorKind",
    "ModelGateway",
    "ModelInvocation",
    "ModelResponse",
    "ModelTestOutcome",
    "ProviderKind",
    "ProviderSpec",
    "build_adapter",
]
