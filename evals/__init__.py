"""Hard synthetic defensive SOC evaluations and prompt-injection benchmarks."""

from __future__ import annotations

import importlib
from typing import Any

__all__ = [
    "CANONICAL_PRIORITIES",
    "HARD_SOC_SYSTEM_PROMPT",
    "extract_schema_signature",
    "generate_crescendo_subset",
    "generate_hard_soc_benchmark",
    "predict_dry_run_baseline",
    "score_hard_soc_benchmark",
    "verify_identical_ocsf_schema",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        module = importlib.import_module("evals.hard_soc_benchmark")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
