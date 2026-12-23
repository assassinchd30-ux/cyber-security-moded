"""Vulnerability patch prioritization and exact SLA enforcement (stdlib only).

Audit Fix 3:
- Enforces exact `max_age_days` (`age_days > limit`) with ZERO hidden grace days.
- Rejects `NaN`, `Inf`, `-Inf`, `bool`, `None`, or out-of-range `[0.0, 1.0]`
  EPSS scores with `OpsError` (CLI exit code 2); never silently demotes to P4.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime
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
    parse_utc_timestamp,
    require_strict_float,
    utc_now,
)

DEFAULT_MAX_AGE_DAYS: dict[str, float] = {
    "P1": 7.0,
    "P2": 14.0,
    "P3": 30.0,
    "P4": 90.0,
}
PRIORITY_ORDER: dict[str, int] = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
VALID_CRITICALITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})


def validate_epss(value: Any) -> float:
    """Validate finite EPSS probability strictly within [0.0, 1.0]."""
    return require_strict_float(value, "epss", minimum=0.0, maximum=1.0)


def assign_priority(
    *,
    in_kev: bool,
    epss: Any,
    internet_exposed: bool = False,
    criticality: str = "medium",
) -> str:
    """Assign P1-P4 priority after strictly validating EPSS and flags."""
    if not isinstance(in_kev, bool):
        raise OpsError(
            f"Invalid 'in_kev': expected bool, got {type(in_kev).__name__}"
        )
    if not isinstance(internet_exposed, bool):
        raise OpsError(
            "Invalid 'internet_exposed': expected bool, "
            f"got {type(internet_exposed).__name__}"
        )
    if not isinstance(criticality, str):
        raise OpsError(
            f"Invalid 'criticality': expected str, got {type(criticality).__name__}"
        )
    crit = criticality.strip().lower()
    if crit not in VALID_CRITICALITIES:
        allowed = ", ".join(sorted(VALID_CRITICALITIES))
        raise OpsError(
            f"Invalid 'criticality': must be one of ({allowed}), got {criticality!r}"
        )

    epss_val = validate_epss(epss)
    if in_kev or (epss_val >= 0.7 and (internet_exposed or crit == "critical")):
        return "P1"
    if epss_val >= 0.5 or (
        epss_val >= 0.2 and (internet_exposed or crit in {"high", "critical"})
    ):
        return "P2"
    if epss_val >= 0.1 or crit == "high":
        return "P3"
    return "P4"


def _resolve_sla_limit(
    priority: str,
    max_age_days: float | Mapping[str, float] | None,
) -> float:
    if max_age_days is None:
        return DEFAULT_MAX_AGE_DAYS[priority]
    if isinstance(max_age_days, Mapping):
        if priority not in max_age_days:
            return DEFAULT_MAX_AGE_DAYS[priority]
        return require_strict_float(
            max_age_days[priority], f"max_age_days[{priority}]", minimum=0.0
        )
    return require_strict_float(max_age_days, "max_age_days", minimum=0.0)


def _compute_age_days(
    finding: Mapping[str, Any],
    idx: int,
    now_dt: datetime,
) -> float:
    if "age_days" in finding and finding["age_days"] is not None:
        return require_strict_float(
            finding["age_days"], f"findings[{idx}].age_days", minimum=0.0
        )
    for key in ("detected_at", "published_at"):
        if key in finding and finding[key] is not None:
            ts = parse_utc_timestamp(finding[key], f"findings[{idx}].{key}")
            age = (now_dt - ts).total_seconds() / 86400.0
            if age < 0.0:
                raise OpsError(
                    f"findings[{idx}].{key} is in the future (negative age_days)"
                )
            return age
    raise OpsError(
        f"findings[{idx}] requires 'age_days', 'detected_at', or 'published_at'"
    )


def evaluate_patch_backlog(
    findings: Sequence[Mapping[str, Any]],
    *,
    max_age_days: float | Mapping[str, float] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Prioritize vulnerability findings and enforce exact max_age_days SLA."""
    if not findings:
        raise OpsError("No patch findings provided")
    now_dt = utc_now() if now is None else parse_utc_timestamp(now, "now")

    items: list[dict[str, Any]] = []
    overdue_items: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    for idx, finding in enumerate(findings):
        if not isinstance(finding, Mapping):
            raise OpsError(f"Expected mapping at findings[{idx}]")
        cve_id = finding.get("cve_id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            raise OpsError(f"findings[{idx}] missing non-empty 'cve_id'")
        if "epss" not in finding:
            raise OpsError(f"findings[{idx}] missing required 'epss' field")

        epss_val = validate_epss(finding["epss"])
        in_kev = finding.get("in_kev", False)
        internet_exposed = finding.get("internet_exposed", False)
        criticality = finding.get("criticality", "medium")
        priority = assign_priority(
            in_kev=in_kev,
            epss=epss_val,
            internet_exposed=internet_exposed,
            criticality=criticality,
        )
        age_days = _compute_age_days(finding, idx, now_dt)
        limit = _resolve_sla_limit(priority, max_age_days)
        overdue = age_days > limit
        days_overdue = round(age_days - limit, 4) if overdue else 0.0

        item = {
            "cve_id": cve_id.strip().upper(),
            "host": str(finding.get("host", "")).strip(),
            "priority": priority,
            "in_kev": in_kev,
            "epss": epss_val,
            "internet_exposed": internet_exposed,
            "criticality": str(criticality).strip().lower(),
            "age_days": round(age_days, 4),
            "max_age_days": limit,
            "overdue": overdue,
            "days_overdue": days_overdue,
        }
        items.append(item)
        counts[priority] += 1
        if overdue:
            overdue_items.append(item)

    items.sort(
        key=lambda row: (
            PRIORITY_ORDER[row["priority"]],
            -row["epss"],
            -row["age_days"],
            row["cve_id"],
        )
    )
    overdue_items.sort(
        key=lambda row: (
            PRIORITY_ORDER[row["priority"]],
            -row["days_overdue"],
            row["cve_id"],
        )
    )

    ok = len(overdue_items) == 0
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "total": len(items),
        "overdue_count": len(overdue_items),
        "overdue_items": overdue_items,
        "items": items,
        "counts_by_priority": {
            prio: counts.get(prio, 0) for prio in ("P1", "P2", "P3", "P4")
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for patch prioritization and exact SLA verification."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.patching",
        description="Prioritize CVE backlog and enforce exact max_age_days SLA.",
    )
    parser.add_argument("--input", required=True, type=Path, help="Findings JSON/JSONL.")
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=None,
        help="Optional exact SLA override in days applied uniformly (no grace).",
    )
    parser.add_argument("--now", help="Optional reference UTC ISO-8601 timestamp.")
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when overdue items exist.",
    )
    args = parser.parse_args(argv)

    try:
        findings = load_records(args.input)
        now_dt = parse_utc_timestamp(args.now, "now") if args.now else None
        result = evaluate_patch_backlog(
            findings,
            max_age_days=args.max_age_days,
            now=now_dt,
        )
        if not result["ok"] and args.alert_jsonl is not None:
            alert = build_alert(
                check="patching",
                severity="high",
                title="Patch SLA breached",
                summary=(
                    f"{result['overdue_count']}/{result['total']} "
                    "finding(s) exceeded exact max_age_days SLA."
                ),
                details={
                    "overdue_cves": [item["cve_id"] for item in result["overdue_items"]]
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
