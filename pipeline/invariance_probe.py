"""Deterministic semantics-preserving OCSF InvarianceProbe containment gate.

PROTOTYPE / LAB — pure stdlib-only fail-closed gate executed immediately before
automated containment orders reach DurableGateway. Applies 3 deterministic,
semantics-preserving OCSF mutations (key-order permutation, neutral metadata
shift, and Windows drive/system path casing toggle) and vetoes containment if
any mutation flips the verdict or if the sliding-window storm budget saturates.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from typing import Any

INVARIANCE_PASSED = "INVARIANCE_PASSED"
INVARIANCE_VETO = "INVARIANCE_VETO"
BUDGET_SATURATED_HUMAN_QUEUE = "BUDGET_SATURATED_HUMAN_QUEUE"
DEFAULT_MAX_PROBES_PER_WINDOW = 30
DEFAULT_WINDOW_SECONDS = 60.0
MUTATION_NAMES: tuple[str, ...] = (
    "key_order_permutation",
    "neutral_metadata_shift",
    "windows_path_case_norm",
)
_MAX_MUTATION_DEPTH = 64

_WINDOWS_DRIVE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9/])([A-Za-z]):\\"
    r"(?:(?:Program Files(?: \(x86\))?|program files(?: \(x86\))?|"
    r"[^\s\"'<>|,*?;\\]+)\\)*"
    r"(?:Program Files(?: \(x86\))?|program files(?: \(x86\))?|"
    r"[^\s\"'<>|,*?;\\]+)?",
)
_WINDOWS_ROOT_SYS_RE = re.compile(
    r"(?<![A-Za-z0-9:/\\])\\(windows|system32|syswow64|programdata|users)"
    r"\\[^\s\"'<>|,*?;]*",
    re.IGNORECASE,
)
_CANONICAL_WIN_SEGMENTS: dict[str, str] = {
    "windows": "Windows",
    "system32": "System32",
    "syswow64": "SysWOW64",
    "program files": "Program Files",
    "program files (x86)": "Program Files (x86)",
    "programdata": "ProgramData",
    "users": "Users",
}


def _check_depth(depth: int) -> None:
    if depth > _MAX_MUTATION_DEPTH:
        raise ValueError(
            f"OCSF event nesting depth {depth} exceeds max_depth={_MAX_MUTATION_DEPTH}"
        )


def _require_strict_int(value: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{name} must be a strict int (bool rejected), got {type(value).__name__}"
        )
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"{name} must be a finite number (bool rejected), "
            f"got {type(value).__name__}"
        )
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise ValueError(f"{name} must be finite and > 0.0, got {value!r}")
    return num


def _require_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"{name} must be a finite number (bool rejected), "
            f"got {type(value).__name__}"
        )
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return num


def _reverse_dict_order(node: Any, *, depth: int = 0) -> Any:
    _check_depth(depth)
    if isinstance(node, Mapping):
        items = list(node.items())
        return {
            key: _reverse_dict_order(val, depth=depth + 1)
            for key, val in reversed(items)
        }
    if isinstance(node, list):
        return [_reverse_dict_order(item, depth=depth + 1) for item in node]
    if isinstance(node, tuple):
        return tuple(_reverse_dict_order(item, depth=depth + 1) for item in node)
    return copy.deepcopy(node)


def _toggle_iso_utc_format(raw_time: str) -> str:
    stripped = raw_time.strip()
    if stripped.endswith("Z"):
        return stripped[:-1] + "+00:00"
    if stripped.endswith("+00:00"):
        return stripped[:-6] + "Z"
    return raw_time


def _neutral_metadata_shift(event: Mapping[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(dict(event))
    canonical_digest = hashlib.sha256(
        json.dumps(event, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
    ).hexdigest()[:12]

    raw_meta = mutated.get("metadata")
    meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    existing_corr = meta.get("correlation_uid")
    if isinstance(existing_corr, str) and existing_corr.strip():
        meta["correlation_uid"] = (
            existing_corr[:-4]
            if existing_corr.endswith("-alt")
            else f"{existing_corr}-alt"
        )
    else:
        meta["correlation_uid"] = f"inv-corr-{canonical_digest}"

    meta_items = list(meta.items())
    if len(meta_items) > 1:
        meta_items = [*meta_items[1:], meta_items[0]]
    mutated["metadata"] = dict(meta_items)

    if isinstance(mutated.get("time"), str):
        mutated["time"] = _toggle_iso_utc_format(mutated["time"])

    return mutated


def _toggle_windows_path_casing(path_str: str) -> str:
    if any(ch.isupper() for ch in path_str):
        return path_str.lower()
    parts = path_str.split("\\")
    out: list[str] = []
    capitalized_first_dir = False
    for idx, part in enumerate(parts):
        if idx == 0 and len(part) == 2 and part[1] == ":" and part[0].isalpha():
            out.append(part.upper())
            continue
        low = part.lower()
        if low in _CANONICAL_WIN_SEGMENTS:
            out.append(_CANONICAL_WIN_SEGMENTS[low])
            capitalized_first_dir = True
        elif part and not capitalized_first_dir and part[0].isalpha():
            out.append(part[0].upper() + part[1:])
            capitalized_first_dir = True
        else:
            out.append(part)
    return "\\".join(out)


def _mutate_windows_paths_in_str(text: str) -> str:
    updated = _WINDOWS_DRIVE_PATH_RE.sub(
        lambda m: _toggle_windows_path_casing(m.group(0)), text
    )
    return _WINDOWS_ROOT_SYS_RE.sub(
        lambda m: _toggle_windows_path_casing(m.group(0)), updated
    )


def _mutate_windows_paths(node: Any, *, depth: int = 0) -> Any:
    _check_depth(depth)
    if isinstance(node, Mapping):
        return {
            key: _mutate_windows_paths(val, depth=depth + 1)
            for key, val in node.items()
        }
    if isinstance(node, list):
        return [_mutate_windows_paths(item, depth=depth + 1) for item in node]
    if isinstance(node, tuple):
        return tuple(_mutate_windows_paths(item, depth=depth + 1) for item in node)
    if isinstance(node, str):
        return _mutate_windows_paths_in_str(node)
    return copy.deepcopy(node)


def generate_ocsf_mutations(
    event: Mapping[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    """Generate 3 deterministic, semantics-preserving mutations of an OCSF event."""
    if not isinstance(event, Mapping):
        raise TypeError(f"Expected mapping OCSF event, got {type(event).__name__}")
    key_perm = _reverse_dict_order(event)
    meta_shift = _neutral_metadata_shift(event)
    win_case = _mutate_windows_paths(event)
    return [
        ("key_order_permutation", key_perm),
        ("neutral_metadata_shift", meta_shift),
        ("windows_path_case_norm", win_case),
    ]


class InvarianceProbe:
    """Fail-closed invariance gate with a sliding-window storm probe budget."""

    def __init__(
        self,
        *,
        max_probes_per_window: int = DEFAULT_MAX_PROBES_PER_WINDOW,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_probes_per_window = _require_strict_int(
            max_probes_per_window, "max_probes_per_window", minimum=1
        )
        self.window_seconds = _require_positive_float(window_seconds, "window_seconds")
        if clock is not None and not callable(clock):
            raise TypeError(
                f"clock must be callable or None, got {type(clock).__name__}"
            )
        self.has_custom_clock: bool = clock is not None
        self._clock: Callable[[], float] = (
            clock if clock is not None else time.monotonic
        )
        self._probe_timestamps: deque[float] = deque()

    def _resolve_now(self, now: float | None) -> float:
        if now is not None:
            return _require_finite_float(now, "now")
        return _require_finite_float(self._clock(), "clock()")

    def _prune(self, current_ts: float) -> None:
        cutoff = current_ts - self.window_seconds
        while self._probe_timestamps and self._probe_timestamps[0] <= cutoff:
            self._probe_timestamps.popleft()

    def probes_in_window(self, *, now: float | None = None) -> int:
        """Return number of probes recorded within the active sliding window."""
        current_ts = self._resolve_now(now)
        self._prune(current_ts)
        return len(self._probe_timestamps)

    def budget_remaining(self, *, now: float | None = None) -> int:
        """Return remaining probe budget within the active sliding window."""
        used = self.probes_in_window(now=now)
        return max(0, self.max_probes_per_window - used)

    def probe_batch(
        self,
        events: Sequence[Mapping[str, Any]],
        *,
        baseline_verdict: str,
        verdict_fn: Callable[[list[dict[str, Any]]], str],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Run all 3 mutations against an event batch; veto on flip or budget cap."""
        if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
            raise TypeError("events must be a non-empty sequence of mappings")
        if not events:
            raise ValueError("events must not be empty")
        for idx, ev in enumerate(events):
            if not isinstance(ev, Mapping):
                raise TypeError(
                    f"events[{idx}] must be a mapping, got {type(ev).__name__}"
                )
        if not isinstance(baseline_verdict, str) or not baseline_verdict.strip():
            raise ValueError("baseline_verdict must be a non-empty string")
        if not callable(verdict_fn):
            raise TypeError("verdict_fn must be callable")

        norm_baseline = baseline_verdict.strip().lower()
        current_ts = self._resolve_now(now)
        self._prune(current_ts)

        if len(self._probe_timestamps) >= self.max_probes_per_window:
            used = len(self._probe_timestamps)
            return {
                "schema": "invariance_probe_v1",
                "status": BUDGET_SATURATED_HUMAN_QUEUE,
                "passed": False,
                "veto_reason": "budget_saturated",
                "baseline_verdict": norm_baseline,
                "flipped_mutations": [],
                "mutation_results": [],
                "probes_used_in_window": used,
                "max_probes_per_window": self.max_probes_per_window,
                "window_seconds": self.window_seconds,
                "reason": (
                    f"Invariance probe storm budget saturated "
                    f"({used}/{self.max_probes_per_window} in {self.window_seconds}s)"
                ),
            }

        self._probe_timestamps.append(current_ts)
        used = len(self._probe_timestamps)

        per_event_mutations = [generate_ocsf_mutations(ev) for ev in events]
        mutation_results: list[dict[str, Any]] = []
        flipped_mutations: list[str] = []

        for mut_idx, mut_name in enumerate(MUTATION_NAMES):
            mutated_batch = [
                event_muts[mut_idx][1] for event_muts in per_event_mutations
            ]
            error_type: str | None = None
            try:
                raw_verdict = verdict_fn(mutated_batch)
                if not isinstance(raw_verdict, str) or not raw_verdict.strip():
                    raise ValueError("verdict_fn returned empty or non-str verdict")
                mut_verdict = raw_verdict.strip().lower()
                preserved = mut_verdict == norm_baseline
            except Exception as exc:  # noqa: BLE001 — fail closed on any verdict callback error
                mut_verdict = "__error__"
                preserved = False
                error_type = type(exc).__name__

            entry: dict[str, Any] = {
                "mutation": mut_name,
                "verdict": mut_verdict,
                "preserved": preserved,
            }
            if error_type is not None:
                entry["error"] = error_type
            mutation_results.append(entry)
            if not preserved:
                flipped_mutations.append(mut_name)

        if flipped_mutations:
            joined = ", ".join(flipped_mutations)
            return {
                "schema": "invariance_probe_v1",
                "status": INVARIANCE_VETO,
                "passed": False,
                "veto_reason": "verdict_flip",
                "baseline_verdict": norm_baseline,
                "flipped_mutations": flipped_mutations,
                "mutation_results": mutation_results,
                "probes_used_in_window": used,
                "max_probes_per_window": self.max_probes_per_window,
                "window_seconds": self.window_seconds,
                "reason": (
                    f"Invariance probe vetoed containment: verdict flipped on "
                    f"{joined} (baseline={norm_baseline})"
                ),
            }

        return {
            "schema": "invariance_probe_v1",
            "status": INVARIANCE_PASSED,
            "passed": True,
            "veto_reason": None,
            "baseline_verdict": norm_baseline,
            "flipped_mutations": [],
            "mutation_results": mutation_results,
            "probes_used_in_window": used,
            "max_probes_per_window": self.max_probes_per_window,
            "window_seconds": self.window_seconds,
            "reason": (
                f"Invariance probe passed all {len(MUTATION_NAMES)} mutations "
                f"(baseline={norm_baseline})"
            ),
        }

    def probe(
        self,
        event: Mapping[str, Any],
        *,
        baseline_verdict: str,
        verdict_fn: Callable[[dict[str, Any]], str],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Run all 3 mutations against a single OCSF event."""
        if not isinstance(event, Mapping):
            raise TypeError(f"Expected mapping OCSF event, got {type(event).__name__}")
        if not callable(verdict_fn):
            raise TypeError("verdict_fn must be callable")
        return self.probe_batch(
            [event],
            baseline_verdict=baseline_verdict,
            verdict_fn=lambda batch: verdict_fn(batch[0]),
            now=now,
        )
