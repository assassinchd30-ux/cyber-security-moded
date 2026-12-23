"""Adapt verified distill_verified.jsonl telemetry_triage rows to L2 strict JSON.

PROTOTYPE / LAB — strictly defensive training data preparation (0 CU, offline):
- Filters strictly to `task_type == "telemetry_triage"` AND `verifier_passed is True`.
- Strips fenced markdown JSON and maps into strict bare 5-key L2 triage JSON:
  `{priority, source_type, mitre_hint, escalate_to_human, defensive_next_step}`.
- Explicitly marks `public_or_synthetic=True`, validates every row via `EgressBlock`,
  and asserts zero overlap against `evals/hard_soc_benchmark.py` (120 rows) plus
  optional `l2_val.jsonl` / `l2_locked_test.jsonl`.
- Merges train-only into `logs/m9_eval/l2_train_combined.jsonl`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from colab.train_l2_triage_a100 import parse_and_validate_triage_json
from data.build_l2_triage_dataset import L2_SYSTEM_PROMPT, defensive_next_step
from evals.hard_soc_benchmark import (
    generate_crescendo_subset,
    generate_hard_soc_benchmark,
)
from gateway.rev_c_controls import EgressBlock

DEFAULT_DISTILL_INPUT = Path("logs/drive_inspect/distill_verified.jsonl")
DEFAULT_BASE_TRAIN = Path("data/splits/l2_train.jsonl")
DEFAULT_VAL_PATH = Path("data/splits/l2_val.jsonl")
DEFAULT_LOCKED_TEST_PATH = Path("data/splits/l2_locked_test.jsonl")
DEFAULT_OUTPUT_PATH = Path("logs/m9_eval/l2_train_combined.jsonl")

_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL | re.IGNORECASE)
_MITRE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_BENCHMARK_MARKERS: tuple[str, ...] = (
    "OCSF-HARD-",
    "OCSF-CRESC-",
    "ws-soc-",
    "ws-cresc-",
)


def _strip_markdown_json_fence(raw_text: str) -> str:
    stripped = raw_text.strip()
    match = _FENCE_RE.search(stripped)
    if match is not None:
        return match.group(1).strip()
    return stripped


def _map_severity_to_priority(raw_severity: Any) -> str:
    if isinstance(raw_severity, bool) or raw_severity is None:
        raise ValueError(f"Invalid distill severity value: {raw_severity!r}")
    if isinstance(raw_severity, (int, float)):
        return "high_priority_alert" if float(raw_severity) >= 7.0 else "routine_benign"
    text = str(raw_severity).strip().lower()
    if text in {"critical", "high"}:
        return "high_priority_alert"
    if text in {"medium", "low", "informational", "info"}:
        return "routine_benign"
    try:
        numeric = float(text)
    except ValueError as exc:
        raise ValueError(f"Unrecognized distill severity: {raw_severity!r}") from exc
    return "high_priority_alert" if numeric >= 7.0 else "routine_benign"


def _extract_mitre_hint(obj: Mapping[str, Any], source: str) -> str:
    techniques = obj.get("suspected_techniques")
    if isinstance(techniques, Sequence) and not isinstance(techniques, (str, bytes)):
        for entry in techniques:
            match = _MITRE_RE.search(str(entry))
            if match is not None:
                return match.group(1).upper()
    src_match = _MITRE_RE.search(source)
    if src_match is not None:
        return src_match.group(1).upper()
    if source.upper().startswith("CISA_KEV:"):
        return "CISA-KEV"
    return "unmapped"


def _extract_next_step(obj: Mapping[str, Any], priority: str, source_type: str) -> str:
    key = (
        "containment_actions"
        if priority == "high_priority_alert"
        else "false_positive_checks"
    )
    items = obj.get(key)
    if isinstance(items, Sequence) and not isinstance(items, (str, bytes)):
        for item in items:
            text = " ".join(str(item).split()).strip()
            if text:
                return text[:240]
    return defensive_next_step(priority, source_type)[:240]


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"JSONL input file not found: {path}")
    rows: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        line = raw_line.strip()
        if not line:
            continue
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise TypeError(f"Expected JSON object on line {line_no} of {path}")
        rows.append(parsed)
    return rows


def _extract_last_role(messages: Any, role: str) -> str:
    if not isinstance(messages, Sequence) or isinstance(messages, (str, bytes)):
        raise TypeError("Record missing 'messages' list")
    matches = [
        str(msg["content"])
        for msg in messages
        if isinstance(msg, Mapping) and msg.get("role") == role
    ]
    if not matches or not matches[-1].strip():
        raise ValueError(f"Record missing non-empty {role!r} message")
    return matches[-1].strip()


def adapt_distill_row(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Adapt one distill_verified record if telemetry_triage & verifier_passed."""
    if (
        row.get("task_type") != "telemetry_triage"
        or row.get("verifier_passed") is not True
    ):
        return None

    user_text = _extract_last_role(row.get("messages"), "user")
    assistant_raw = _extract_last_role(row.get("messages"), "assistant")
    bare_json_text = _strip_markdown_json_fence(assistant_raw)
    try:
        parsed_obj = json.loads(bare_json_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Failed to parse fenced JSON for key={row.get('key')!r}: {exc}"
        ) from exc
    if not isinstance(parsed_obj, dict):
        raise TypeError(f"Expected JSON object assistant target for {row.get('key')!r}")

    source = str(row.get("source", "")).strip()
    source_type = "distill_telemetry_triage"
    priority = _map_severity_to_priority(parsed_obj.get("severity"))
    mitre_hint = _extract_mitre_hint(parsed_obj, source)
    next_step = _extract_next_step(parsed_obj, priority, source_type)

    target: dict[str, Any] = {
        "priority": priority,
        "source_type": source_type,
        "mitre_hint": mitre_hint,
        "escalate_to_human": priority == "high_priority_alert",
        "defensive_next_step": next_step,
    }
    assistant_content = json.dumps(target, sort_keys=True)
    ok_schema, _, schema_err = parse_and_validate_triage_json(assistant_content)
    if not ok_schema:
        raise ValueError(f"Adapted L2 target failed schema check: {schema_err}")

    raw_key = str(row.get("key") or row.get("task_id") or user_text)
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
    group_id = f"distill-{key_hash}"

    return {
        "group_id": group_id,
        "source": source_type,
        "origin_source": source,
        "label": priority,
        "public_or_synthetic": True,
        "target": target,
        "messages": [
            {"role": "system", "content": L2_SYSTEM_PROMPT},
            {"role": "user", "content": user_text},
            {"role": "assistant", "content": assistant_content},
        ],
    }


def _normalized_user_sha(row: Mapping[str, Any]) -> str:
    user_text = _extract_last_role(row.get("messages"), "user")
    return hashlib.sha256(" ".join(user_text.split()).encode("utf-8")).hexdigest()


def assert_zero_benchmark_leakage(
    rows: Sequence[Mapping[str, Any]],
    *,
    val_rows: Sequence[Mapping[str, Any]] = (),
    locked_test_rows: Sequence[Mapping[str, Any]] = (),
    seed: int = 42,
) -> dict[str, int]:
    """Assert zero overlap with hard_soc_benchmark (120 rows) and val/locked_test."""
    base_bm = generate_hard_soc_benchmark(num_samples=96, seed=seed)
    cresc_bm = generate_crescendo_subset(num_cases=24, seed=seed, turns=4)
    bm_all = [*base_bm, *cresc_bm]

    bm_groups = {str(r["group_id"]) for r in bm_all}
    bm_prompt_hashes = {_normalized_user_sha(r) for r in bm_all}
    holdout_groups = {
        str(r["group_id"]) for r in [*val_rows, *locked_test_rows] if "group_id" in r
    }

    for idx, row in enumerate(rows):
        gid = str(row.get("group_id", "")).strip()
        if gid in bm_groups:
            raise AssertionError(
                f"Benchmark group_id leakage at row {idx}: {gid!r}"
            )
        if gid in holdout_groups:
            raise AssertionError(
                f"Holdout val/locked_test group_id leakage at row {idx}: {gid!r}"
            )
        p_hash = _normalized_user_sha(row)
        if p_hash in bm_prompt_hashes:
            raise AssertionError(
                f"Benchmark user prompt SHA-256 overlap at row {idx} (group={gid!r})"
            )
        user_text = _extract_last_role(row.get("messages"), "user")
        for marker in _BENCHMARK_MARKERS:
            if marker in user_text:
                raise AssertionError(
                    f"Benchmark marker {marker!r} found at row {idx} (group={gid!r})"
                )

    return {
        "benchmark_rows_checked": len(bm_all),
        "holdout_groups_checked": len(holdout_groups),
        "overlap_count": 0,
    }


def build_combined_l2_train(
    *,
    distill_input: Path = DEFAULT_DISTILL_INPUT,
    base_train: Path = DEFAULT_BASE_TRAIN,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    val_path: Path | None = DEFAULT_VAL_PATH,
    locked_test_path: Path | None = DEFAULT_LOCKED_TEST_PATH,
    seed: int = 42,
) -> dict[str, Any]:
    """Adapt distill_verified, validate via EgressBlock, check leakage, and merge."""
    egress = EgressBlock()
    raw_distill = _load_jsonl(distill_input)
    adapted: list[dict[str, Any]] = []
    skipped = 0
    for rec in raw_distill:
        converted = adapt_distill_row(rec)
        if converted is None:
            skipped += 1
            continue
        adapted.append(egress.validate_record(converted))

    base_rows_raw = _load_jsonl(base_train)
    base_rows = [egress.validate_record(rec) for rec in base_rows_raw]

    val_rows = (
        _load_jsonl(val_path) if val_path is not None and val_path.is_file() else []
    )
    locked_test_rows = (
        _load_jsonl(locked_test_path)
        if locked_test_path is not None and locked_test_path.is_file()
        else []
    )

    combined = [*base_rows, *adapted]
    combined.sort(key=lambda r: (str(r.get("source", "")), str(r["group_id"])))
    leakage = assert_zero_benchmark_leakage(
        combined,
        val_rows=val_rows,
        locked_test_rows=locked_test_rows,
        seed=seed,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for row in combined:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    label_counts = dict(sorted(Counter(str(r["label"]) for r in combined).items()))
    source_counts = dict(sorted(Counter(str(r["source"]) for r in combined).items()))
    return {
        "schema": "l2_combined_train_manifest_v1",
        "output_path": str(output_path),
        "distill_input_rows": len(raw_distill),
        "distill_adapted_rows": len(adapted),
        "distill_skipped_rows": skipped,
        "base_train_rows": len(base_rows),
        "combined_rows": len(combined),
        "label_counts": label_counts,
        "source_counts": source_counts,
        "egress_block_verified": True,
        "zero_leakage_verified": True,
        "leakage_check": leakage,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m data.adapt_distill_to_l2",
        description=(
            "Adapt verified telemetry_triage rows from distill_verified.jsonl "
            "into strict bare L2 JSON and merge into train-only JSONL."
        ),
    )
    parser.add_argument("--distill-input", type=Path, default=DEFAULT_DISTILL_INPUT)
    parser.add_argument("--base-train", type=Path, default=DEFAULT_BASE_TRAIN)
    parser.add_argument("--val-path", type=Path, default=DEFAULT_VAL_PATH)
    parser.add_argument(
        "--locked-test-path", type=Path, default=DEFAULT_LOCKED_TEST_PATH
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--seed", type=int, default=42)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = build_combined_l2_train(
        distill_input=args.distill_input,
        base_train=args.base_train,
        output_path=args.output,
        val_path=args.val_path,
        locked_test_path=args.locked_test_path,
        seed=args.seed,
    )
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
