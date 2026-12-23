"""End-to-end offline Rev C defensive SOC lab pipeline."""

from __future__ import annotations

import importlib
from typing import Any

__all__ = [
    "ALLOWED_DEFENSIVE_ACTIONS",
    "ApproverCredentials",
    "CollectorCredentials",
    "LeastPrivilegeExecutor",
    "OfflinePipelineRunner",
    "PatchVerificationSpec",
    "QuarantinedTriageAdapter",
    "evaluate_layer0_gate",
    "redact_for_quarantined_model",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        module = importlib.import_module("pipeline.offline_runner")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
