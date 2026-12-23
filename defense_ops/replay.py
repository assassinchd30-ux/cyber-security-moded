"""Deterministic synthetic detection replay runner (stdlib only).

Audit Fix 5:
- Normalizes `must_detect` (and `must_not_detect` / detected) technique and
  rule IDs to uppercase.
- Raises `OpsError` (CLI exit code 2) if a case's `events/` directory contains
  zero valid event files.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from defense_ops.alerts import AlertSink, build_alert
from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    OpsError,
    emit_cli_json,
    load_json_object,
    load_records,
)

DetectorFn = Callable[[Sequence[Mapping[str, Any]]], Sequence[str] | set[str]]

_VALID_EVENT_SUFFIXES: frozenset[str] = frozenset({".json", ".jsonl"})


def _normalize_id_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise OpsError(f"{field_name} must be a list of technique/rule IDs")
    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise OpsError(f"{field_name} contains blank or non-str entry")
        upper = item.strip().upper()
        if upper not in seen:
            seen.add(upper)
            normalized.append(upper)
    return normalized


def _extract_metadata_ids(event: Mapping[str, Any], hits: set[str]) -> None:
    for key in ("mitre_techniques", "detected_rules", "rule_ids"):
        val = event.get(key)
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            for item in val:
                if isinstance(item, str) and item.strip():
                    hits.add(item.strip().upper())
    single_tech = event.get("technique_id")
    if isinstance(single_tech, str) and single_tech.strip():
        hits.add(single_tech.strip().upper())


def _match_builtin_patterns(event: Mapping[str, Any], hits: set[str]) -> None:
    event_type = str(event.get("event_type", "")).strip().lower()
    if event_type == "defense_ops_heartbeat":
        hits.add("DEFENSE_OPS_HEARTBEAT")

    cmdline = str(event.get("command_line", event.get("cmdline", ""))).lower()
    if "powershell" in cmdline and ("-enc" in cmdline or "-encodedcommand" in cmdline):
        hits.add("T1059.001")
    if "schtasks" in cmdline and "/create" in cmdline:
        hits.add("T1053.005")

    target_image = str(event.get("target_image", event.get("target", ""))).lower()
    if target_image.endswith("lsass.exe"):
        hits.add("T1003.001")

    dns_query = str(event.get("query", event.get("dns_query", ""))).lower()
    if dns_query.endswith(".invalid") and len(dns_query) >= 48:
        hits.add("T1071.004")


def default_detector(
    events: Sequence[Mapping[str, Any]],
    *,
    rules: Sequence[Mapping[str, Any]] | None = None,
) -> set[str]:
    """Run deterministic defensive pattern, metadata, and JSON-rule matching."""
    hits: set[str] = set()
    for event in events:
        if not isinstance(event, Mapping):
            continue
        _extract_metadata_ids(event, hits)
        _match_builtin_patterns(event, hits)
        if rules:
            for rule in rules:
                if not isinstance(rule, Mapping):
                    raise OpsError("Each rule entry must be a JSON object")
                rule_id = rule.get("id")
                field = rule.get("field")
                needle = rule.get("contains")
                if (
                    not isinstance(rule_id, str)
                    or not rule_id.strip()
                    or not isinstance(field, str)
                    or not field.strip()
                    or not isinstance(needle, str)
                    or not needle
                ):
                    raise OpsError(
                        "Rule objects require non-empty 'id', 'field', and 'contains'"
                    )
                haystack = str(event.get(field, "")).casefold()
                if needle.casefold() in haystack:
                    hits.add(rule_id.strip().upper())
    return hits


def load_case_events(events_dir: Path) -> tuple[list[dict[str, Any]], int]:
    """Load events from a case's events/ dir; fail with OpsError if zero valid."""
    target = Path(events_dir)
    if not target.is_dir():
        raise OpsError(f"Case events directory not found: {target}")

    all_events: list[dict[str, Any]] = []
    valid_file_count = 0
    for child in sorted(target.iterdir()):
        if not child.is_file():
            continue
        if child.suffix.lower() not in _VALID_EVENT_SUFFIXES:
            continue
        records = load_records(child)
        if not records:
            continue
        valid_file_count += 1
        all_events.extend(records)

    if valid_file_count == 0:
        raise OpsError(f"Case events directory has zero valid event files: {target}")
    return all_events, valid_file_count


def evaluate_case(
    case_dir: Path,
    *,
    detector: DetectorFn | None = None,
    rules: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay one synthetic case directory and assert uppercased expectations."""
    target = Path(case_dir)
    meta = load_json_object(target / "case.json")
    case_id = str(meta.get("case_id", target.name)).strip() or target.name
    must_detect = _normalize_id_list(meta.get("must_detect"), "must_detect")
    must_not_detect = _normalize_id_list(
        meta.get("must_not_detect"), "must_not_detect"
    )
    if not must_detect and not must_not_detect:
        raise OpsError(
            f"Case {case_id!r} must specify non-empty 'must_detect' or "
            "'must_not_detect'"
        )

    events, valid_file_count = load_case_events(target / "events")
    if detector is not None:
        raw_detected = detector(events)
        detected = {
            item.strip().upper()
            for item in raw_detected
            if isinstance(item, str) and item.strip()
        }
    else:
        detected = default_detector(events, rules=rules)

    missed = [item for item in must_detect if item not in detected]
    false_positives = [item for item in must_not_detect if item in detected]
    passed = not missed and not false_positives

    return {
        "case_id": case_id,
        "case_dir": str(target),
        "passed": passed,
        "valid_file_count": valid_file_count,
        "event_count": len(events),
        "must_detect": must_detect,
        "must_not_detect": must_not_detect,
        "detected": sorted(detected),
        "missed": missed,
        "false_positives": false_positives,
    }


def _discover_case_dirs(cases_dir: Path) -> list[Path]:
    target = Path(cases_dir)
    if not target.is_dir():
        raise OpsError(f"Cases directory not found: {target}")
    if (target / "case.json").is_file():
        return [target]
    found = [
        child
        for child in sorted(target.iterdir())
        if child.is_dir() and (child / "case.json").is_file()
    ]
    if not found:
        raise OpsError(f"No replay cases (case.json) found under: {target}")
    return found


def run_replay(
    cases_dir: Path,
    *,
    detector: DetectorFn | None = None,
    rules: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run all replay cases under cases_dir and aggregate pass/fail status."""
    case_dirs = _discover_case_dirs(cases_dir)
    results = [
        evaluate_case(case_dir, detector=detector, rules=rules)
        for case_dir in case_dirs
    ]
    passed_count = sum(1 for item in results if item["passed"])
    failed_count = len(results) - passed_count
    ok = failed_count == 0
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "cases_total": len(results),
        "cases_passed": passed_count,
        "cases_failed": failed_count,
        "results": results,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for synthetic detection replay verification."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.replay",
        description="Replay synthetic defensive detection regression cases.",
    )
    parser.add_argument(
        "--cases-dir",
        required=True,
        type=Path,
        help="Path to a case directory or parent directory containing cases.",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Optional JSON/JSONL rule list for default_detector.",
    )
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when any case fails.",
    )
    args = parser.parse_args(argv)

    try:
        rules = load_records(args.rules) if args.rules is not None else None
        result = run_replay(args.cases_dir, rules=rules)
        if not result["ok"] and args.alert_jsonl is not None:
            alert = build_alert(
                check="replay",
                severity="high",
                title="Detection replay regression failed",
                summary=(
                    f"{result['cases_failed']}/{result['cases_total']} "
                    "replay case(s) failed."
                ),
                details={
                    "failed_cases": [
                        item["case_id"]
                        for item in result["results"]
                        if not item["passed"]
                    ]
                },
            )
            AlertSink(jsonl_path=args.alert_jsonl).emit(alert)
        emit_cli_json(result)
        return int(result["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
