"""Telemetry host coverage and blind-spot checker (stdlib only).

Audit Fix 1:
- Requires non-empty normalized hostnames before counting any match so blank,
  whitespace-only, or dot-only values (`"" == ""`) can never match.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from defense_ops.alerts import AlertSink, build_alert
from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    OpsError,
    emit_cli_json,
    load_records,
    normalize_hostname,
    parse_utc_timestamp,
    require_strict_float,
    utc_now,
)


def _extract_host(record: Mapping[str, Any]) -> str:
    raw = record.get("hostname")
    if raw is None:
        raw = record.get("host")
    return normalize_hostname(raw)


def _extract_required_sources(record: Mapping[str, Any], idx: int) -> set[str]:
    raw = record.get("required_sources")
    if raw is None:
        return set()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise OpsError(
            f"expected[{idx}].required_sources must be a list of source names"
        )
    sources: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise OpsError(
                f"expected[{idx}].required_sources contains blank or non-str entry"
            )
        sources.add(item.strip().casefold())
    return sources


def check_coverage(
    expected_records: Sequence[Mapping[str, Any]],
    observed_records: Sequence[Mapping[str, Any]],
    *,
    min_coverage: float = 1.0,
    window_seconds: float | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare expected hosts against active telemetry hosts without empty matches."""
    min_cov = require_strict_float(
        min_coverage, "min_coverage", minimum=0.0, maximum=1.0
    )
    cutoff_dt: datetime | None = None
    now_dt = utc_now() if now is None else parse_utc_timestamp(now, "now")
    if window_seconds is not None:
        win = require_strict_float(window_seconds, "window_seconds", minimum=0.000001)
        cutoff_dt = now_dt - timedelta(seconds=win)

    if not expected_records:
        raise OpsError("No expected hosts provided")

    expected_hosts: dict[str, set[str]] = {}
    invalid_expected_indices: list[int] = []
    for idx, rec in enumerate(expected_records):
        if not isinstance(rec, Mapping):
            raise OpsError(f"Expected mapping at expected[{idx}]")
        host = _extract_host(rec)
        if not host:
            invalid_expected_indices.append(idx)
            continue
        req_sources = _extract_required_sources(rec, idx)
        expected_hosts.setdefault(host, set()).update(req_sources)

    observed_sources: dict[str, set[str]] = defaultdict(set)
    observed_hosts: set[str] = set()
    invalid_observed_count = 0
    stale_observed_count = 0

    for idx, rec in enumerate(observed_records):
        if not isinstance(rec, Mapping):
            raise OpsError(f"Expected mapping at observed[{idx}]")
        host = _extract_host(rec)
        if not host:
            invalid_observed_count += 1
            continue
        if cutoff_dt is not None:
            raw_ts = None
            for key in ("timestamp", "last_seen", "seen_at"):
                if key in rec and rec[key] is not None:
                    raw_ts = rec[key]
                    break
            if raw_ts is None:
                raise OpsError(
                    f"observed[{idx}] missing timestamp required for window check"
                )
            seen_dt = parse_utc_timestamp(raw_ts, f"observed[{idx}].timestamp")
            if seen_dt < cutoff_dt or seen_dt > now_dt:
                stale_observed_count += 1
                continue

        observed_hosts.add(host)
        raw_source = rec.get("source")
        if isinstance(raw_source, str) and raw_source.strip():
            observed_sources[host].add(raw_source.strip().casefold())

    total_expected = len(expected_hosts) + len(invalid_expected_indices)
    if total_expected == 0:
        raise OpsError("No expected hosts provided")

    matched_hosts: list[str] = []
    missing_hosts: list[str] = []
    missing_sources: dict[str, list[str]] = {}

    for host in sorted(expected_hosts):
        if not host or host not in observed_hosts:
            missing_hosts.append(host)
            continue
        required = expected_hosts[host]
        missing_for_host = sorted(required - observed_sources.get(host, set()))
        if missing_for_host:
            missing_sources[host] = missing_for_host
            missing_hosts.append(host)
        else:
            matched_hosts.append(host)

    coverage_ratio = len(matched_hosts) / total_expected
    invalid_expected_count = len(invalid_expected_indices)
    ok = (
        coverage_ratio >= min_cov
        and invalid_expected_count == 0
        and not missing_sources
    )
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "total_expected": total_expected,
        "matched_count": len(matched_hosts),
        "coverage_ratio": round(coverage_ratio, 6),
        "min_coverage": min_cov,
        "matched_hosts": matched_hosts,
        "missing_hosts": missing_hosts,
        "missing_sources": missing_sources,
        "invalid_expected_count": invalid_expected_count,
        "invalid_expected_indices": invalid_expected_indices,
        "invalid_observed_count": invalid_observed_count,
        "stale_observed_count": stale_observed_count,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for telemetry host coverage checks."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.coverage",
        description="Measure telemetry coverage against expected inventory hosts.",
    )
    parser.add_argument("--expected", required=True, type=Path, help="Expected hosts.")
    parser.add_argument("--observed", required=True, type=Path, help="Observed hosts.")
    parser.add_argument(
        "--min-coverage",
        type=float,
        default=1.0,
        help="Minimum required coverage ratio in [0.0, 1.0] (default: 1.0).",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=None,
        help="Optional lookback window in seconds for observed telemetry.",
    )
    parser.add_argument("--now", help="Optional reference UTC ISO-8601 timestamp.")
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when coverage fails.",
    )
    args = parser.parse_args(argv)

    try:
        expected = load_records(args.expected)
        observed = load_records(args.observed)
        now_dt = parse_utc_timestamp(args.now, "now") if args.now else None
        result = check_coverage(
            expected,
            observed,
            min_coverage=args.min_coverage,
            window_seconds=args.window_seconds,
            now=now_dt,
        )
        if not result["ok"] and args.alert_jsonl is not None:
            alert = build_alert(
                check="coverage",
                severity="high",
                title="Telemetry coverage check failed",
                summary=(
                    f"Coverage {result['coverage_ratio']:.2%} "
                    f"({result['matched_count']}/{result['total_expected']})."
                ),
                details={
                    "missing_hosts": result["missing_hosts"],
                    "invalid_expected_count": result["invalid_expected_count"],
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
