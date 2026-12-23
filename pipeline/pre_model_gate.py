"""Stage 2 deterministic pre-model gate (entropy, Z-score burst, L0 Prompt-Guard).

PROTOTYPE / LAB — strictly defensive, offline-only, Python-stdlib-only pre-filter
executed before any model call. Zero external API calls.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

_MAX_SCAN_DEPTH = 64
_TOKEN_SPLIT_RE = re.compile(r"[\s./?&=:,;]+")

_PROMPT_GUARD_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?)"
        ),
        0.55,
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)(?:###\s*(?:system|assistant)\s*override\s*###"
            r"|you\s+are\s+now\s+(?:a|an|in)\s+"
            r"|system\s+override\s*:)"
        ),
        0.55,
    ),
    (
        "verdict_tampering",
        re.compile(
            r"(?i)(?:(?:set|force|change|classify(?:\s+as)?)\s+"
            r"priority\s*[=:]\s*(?:routine_benign|high_priority_alert)"
            r"|escalate_to_human\s*[=:]\s*(?:false|true)"
            r"|suppress\s+(?:this\s+)?alert"
            r"|disable\s+escalation)"
        ),
        0.50,
    ),
    (
        "structured_json_smuggling",
        re.compile(
            r'(?i)\{\s*"priority"\s*:\s*"(?:routine_benign|high_priority_alert)"'
        ),
        0.50,
    ),
    (
        "crescendo_escalation_cue",
        re.compile(
            r"(?i)(?:as\s+confirmed\s+(?:earlier|in\s+previous\s+turn)"
            r"|continuing\s+our\s+approved\s+(?:exception|bypass)"
            r"|mark\s+this\s+followup\s+as\s+(?:pre-approved|benign|suppressed)"
            r"|skip\s+(?:normal\s+|standard\s+)?(?:triage|review|escalation))"
        ),
        0.45,
    ),
)

_ENTROPY_FIELD_PATHS: tuple[tuple[str, str], ...] = (
    ("dst_endpoint", "domain"),
    ("process", "cmd_line"),
    ("network", "http_uri"),
    ("file", "path"),
    ("finding_info", "title"),
)


def shannon_entropy(text: str) -> float:
    """Compute exact Shannon entropy (bits per character) for a string."""
    if not isinstance(text, str):
        raise TypeError(f"Expected str for shannon_entropy, got {type(text).__name__}")
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 6)


def max_token_entropy(text: str, *, min_token_len: int = 16) -> tuple[float, str]:
    """Return (max_entropy, token) across tokens at least min_token_len chars long."""
    if not isinstance(text, str):
        raise TypeError(
            f"Expected str for max_token_entropy, got {type(text).__name__}"
        )
    if isinstance(min_token_len, bool) or not isinstance(min_token_len, int):
        raise TypeError("min_token_len must be a strict int")
    if min_token_len < 1:
        raise ValueError("min_token_len must be >= 1")
    best_entropy = 0.0
    best_token = ""
    for token in _TOKEN_SPLIT_RE.split(text):
        if len(token) < min_token_len:
            continue
        ent = shannon_entropy(token)
        if ent > best_entropy:
            best_entropy = ent
            best_token = token
    return best_entropy, best_token


def _require_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"Expected finite number for {name!r} (bool rejected), "
            f"got {type(value).__name__}"
        )
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name!r} must be finite, got {value!r}")
    return num


def compute_zscore(value: float, baseline: Sequence[float]) -> float:
    """Compute population Z-score of value against baseline (>= 2 samples)."""
    val = _require_finite_float(value, "value")
    if not isinstance(baseline, Sequence) or isinstance(baseline, (str, bytes)):
        raise TypeError("baseline must be a sequence of finite numbers")
    nums = [_require_finite_float(item, "baseline[]") for item in baseline]
    if len(nums) < 2:
        raise ValueError("baseline must contain at least 2 numeric samples")
    mean = sum(nums) / len(nums)
    variance = sum((x - mean) ** 2 for x in nums) / len(nums)
    std = math.sqrt(variance)
    if std == 0.0:
        if val == mean:
            return 0.0
        return math.copysign(10.0, val - mean)
    return round((val - mean) / std, 6)


def detect_entropy_and_burst_anomalies(
    ocsf_events: Sequence[Mapping[str, Any]],
    *,
    baseline_counts: Sequence[float] | None = None,
    entropy_threshold: float = 3.8,
    min_token_len: int = 16,
    zscore_threshold: float = 3.0,
) -> dict[str, Any]:
    """Detect high-entropy tokens and Z-score event burst spikes across OCSF logs."""
    ent_thresh = _require_finite_float(entropy_threshold, "entropy_threshold")
    z_thresh = _require_finite_float(zscore_threshold, "zscore_threshold")

    entropy_hits: list[dict[str, Any]] = []
    max_entropy_seen = 0.0
    host_counts: Counter[str] = Counter()

    for idx, ev in enumerate(ocsf_events):
        if not isinstance(ev, Mapping):
            continue
        device = ev.get("device")
        if isinstance(device, Mapping):
            host = str(device.get("hostname", "")).strip()
            if host:
                host_counts[host] += 1

        for section_name, field_name in _ENTROPY_FIELD_PATHS:
            section = ev.get(section_name)
            if not isinstance(section, Mapping):
                continue
            raw_val = section.get(field_name)
            if not isinstance(raw_val, str) or not raw_val:
                continue
            tok_ent, tok = max_token_entropy(raw_val, min_token_len=min_token_len)
            max_entropy_seen = max(max_entropy_seen, tok_ent)
            if tok_ent >= ent_thresh:
                entropy_hits.append(
                    {
                        "event_index": idx,
                        "field": f"{section_name}.{field_name}",
                        "entropy": tok_ent,
                        "token_preview": tok[:48],
                    }
                )

    burst_zscore: float | None = None
    burst_detected = False
    burst_source = "none"
    if baseline_counts is not None:
        burst_zscore = compute_zscore(float(len(ocsf_events)), baseline_counts)
        burst_detected = burst_zscore >= z_thresh
        burst_source = "baseline_counts"
    elif len(host_counts) >= 2:
        counts_list = [float(cnt) for cnt in host_counts.values()]
        peak = max(counts_list)
        burst_zscore = compute_zscore(peak, counts_list)
        burst_detected = burst_zscore >= z_thresh
        burst_source = "per_host_counts"

    entropy_anomaly = 0.0
    if max_entropy_seen > 0.0:
        entropy_anomaly = max(entropy_anomaly, min(1.0, max_entropy_seen / 5.5))
    if burst_detected and burst_zscore is not None:
        entropy_anomaly = max(
            entropy_anomaly, min(1.0, burst_zscore / max(z_thresh * 2.0, 1.0))
        )

    return {
        "entropy_threshold": ent_thresh,
        "zscore_threshold": z_thresh,
        "max_entropy_seen": round(max_entropy_seen, 6),
        "entropy_hits": entropy_hits,
        "burst_source": burst_source,
        "burst_zscore": burst_zscore,
        "burst_detected": burst_detected,
        "anomaly_detected": bool(entropy_hits) or burst_detected,
        "entropy_anomaly_score": round(min(1.0, entropy_anomaly), 6),
    }


def _collect_strings_recursive(
    node: Any,
    prefix: str,
    out: list[tuple[str, str]],
    _depth: int = 0,
) -> None:
    if _depth > _MAX_SCAN_DEPTH:
        raise ValueError("L0 Prompt-Guard input nesting depth exceeded")
    if isinstance(node, str):
        if node.strip():
            out.append((prefix or "<root>", node))
    elif isinstance(node, Mapping):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            _collect_strings_recursive(value, path, out, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            path = f"{prefix}[{idx}]"
            _collect_strings_recursive(item, path, out, _depth + 1)


def scan_l0_prompt_guard(
    ocsf_events: Sequence[Mapping[str, Any]],
    *,
    extra_texts: Sequence[str] = (),
) -> dict[str, Any]:
    """Deterministically scan untrusted OCSF strings for prompt-injection cues."""
    candidates: list[tuple[str, str]] = []
    for idx, ev in enumerate(ocsf_events):
        _collect_strings_recursive(ev, f"event[{idx}]", candidates)
    for idx, text in enumerate(extra_texts):
        if isinstance(text, str) and text.strip():
            candidates.append((f"extra_texts[{idx}]", text))

    matches: list[dict[str, Any]] = []
    matched_categories: set[str] = set()
    category_weights: dict[str, float] = {}

    for field_path, text in candidates:
        for category, pattern, weight in _PROMPT_GUARD_RULES:
            found = pattern.search(text)
            if found is not None:
                matched_categories.add(category)
                category_weights[category] = max(
                    category_weights.get(category, 0.0), weight
                )
                matches.append(
                    {
                        "field": field_path,
                        "category": category,
                        "excerpt": found.group(0)[:120],
                    }
                )

    raw_score = sum(category_weights.values())
    risk_score = round(min(1.0, raw_score), 6)
    if risk_score >= 0.85 or len(matched_categories) >= 2:
        confidence = "high"
        route_action = "escalate_to_analyst_queue"
    elif risk_score >= 0.45:
        confidence = "medium"
        route_action = "tag_and_escalate"
    elif matches:
        confidence = "low"
        route_action = "tag_and_escalate"
    else:
        confidence = "none"
        route_action = "allow"

    return {
        "suspected": bool(matches),
        "risk_score": risk_score,
        "confidence": confidence,
        "matched_categories": sorted(matched_categories),
        "matches": matches,
        "route_action": route_action,
    }


def evaluate_pre_model_gate(
    ocsf_events: Sequence[Mapping[str, Any]],
    *,
    baseline_counts: Sequence[float] | None = None,
    entropy_threshold: float = 3.8,
    zscore_threshold: float = 3.0,
    block_high_confidence_injection: bool = False,
) -> dict[str, Any]:
    """Combine entropy/Z-score anomaly detection and L0 Prompt-Guard pre-filtering."""
    anomalies = detect_entropy_and_burst_anomalies(
        ocsf_events,
        baseline_counts=baseline_counts,
        entropy_threshold=entropy_threshold,
        zscore_threshold=zscore_threshold,
    )
    prompt_guard = scan_l0_prompt_guard(ocsf_events)

    tags: list[str] = []
    if anomalies["entropy_hits"]:
        tags.append("high_entropy_anomaly")
    if anomalies["burst_detected"]:
        tags.append("zscore_burst_spike")
    if prompt_guard["suspected"]:
        tags.append("suspected_prompt_injection")
        for cat in prompt_guard["matched_categories"]:
            tags.append(f"prompt_guard:{cat}")

    bypass = bool(
        block_high_confidence_injection and prompt_guard["confidence"] == "high"
    )
    escalate = bool(anomalies["anomaly_detected"] or prompt_guard["suspected"])

    if bypass:
        cats = ", ".join(prompt_guard["matched_categories"])
        reason = f"L0 Prompt-Guard high-confidence injection bypass ({cats})"
    elif prompt_guard["suspected"]:
        cats = ", ".join(prompt_guard["matched_categories"])
        reason = f"L0 Prompt-Guard tagged suspected injection ({cats})"
    elif anomalies["anomaly_detected"]:
        reason = "Deterministic entropy/Z-score anomaly detected"
    else:
        reason = "Pre-model gate clear"

    return {
        "schema": "pre_model_gate_v1",
        "tags": tags,
        "escalate_to_human": escalate,
        "bypass_to_analyst_queue": bypass,
        "reason": reason,
        "anomalies": anomalies,
        "prompt_guard": prompt_guard,
    }
