"""Analyst triage feedback aggregator with strict promotion gating (stdlib only).

Audit Fix 6:
- Blocks promotion if ANY analyst recorded `"unsure"` or conflicting verdicts.
- Unconditionally sets `"tainted": True` on every promoted record.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from defense_ops.alerts import AlertSink, build_alert
from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    OpsError,
    append_jsonl,
    emit_cli_json,
    load_records,
    require_strict_int,
    utc_now_iso,
)

VALID_VERDICTS: frozenset[str] = frozenset(
    {"true_positive", "false_positive", "benign_true_positive", "unsure"}
)


def aggregate_feedback(
    records: Sequence[Mapping[str, Any]],
    *,
    min_analysts: int = 2,
) -> dict[str, Any]:
    """Aggregate analyst verdicts; block unsure/conflicts and keep tainted=True."""
    req_analysts = require_strict_int(min_analysts, "min_analysts", minimum=1)
    if not records:
        raise OpsError("No analyst feedback records provided")

    verdicts_by_item: dict[str, list[str]] = defaultdict(list)
    analysts_by_item: dict[str, set[str]] = defaultdict(set)

    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            raise OpsError(f"Expected mapping at feedback[{idx}]")
        item_id = rec.get("item_id")
        analyst_id = rec.get("analyst_id")
        raw_verdict = rec.get("verdict")
        if not isinstance(item_id, str) or not item_id.strip():
            raise OpsError(f"feedback[{idx}] missing non-empty 'item_id'")
        if not isinstance(analyst_id, str) or not analyst_id.strip():
            raise OpsError(f"feedback[{idx}] missing non-empty 'analyst_id'")
        if not isinstance(raw_verdict, str) or not raw_verdict.strip():
            raise OpsError(f"feedback[{idx}] missing non-empty 'verdict'")
        verdict = raw_verdict.strip().casefold()
        if verdict not in VALID_VERDICTS:
            allowed = ", ".join(sorted(VALID_VERDICTS))
            raise OpsError(
                f"feedback[{idx}] invalid verdict {raw_verdict!r}; "
                f"expected one of ({allowed})"
            )
        norm_item = item_id.strip()
        verdicts_by_item[norm_item].append(verdict)
        analysts_by_item[norm_item].add(analyst_id.strip())

    promoted: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    promoted_at = utc_now_iso()

    for item_id in sorted(verdicts_by_item):
        all_verdicts = verdicts_by_item[item_id]
        unique_verdicts = sorted(set(all_verdicts))
        distinct_analysts = sorted(analysts_by_item[item_id])

        if "unsure" in unique_verdicts:
            blocked.append(
                {
                    "item_id": item_id,
                    "reason": "contains_unsure",
                    "verdicts": unique_verdicts,
                    "analyst_count": len(distinct_analysts),
                    "analysts": distinct_analysts,
                }
            )
            continue

        if len(unique_verdicts) > 1:
            blocked.append(
                {
                    "item_id": item_id,
                    "reason": "conflicting_verdicts",
                    "verdicts": unique_verdicts,
                    "analyst_count": len(distinct_analysts),
                    "analysts": distinct_analysts,
                }
            )
            continue

        if len(distinct_analysts) < req_analysts:
            blocked.append(
                {
                    "item_id": item_id,
                    "reason": "insufficient_analysts",
                    "verdicts": unique_verdicts,
                    "analyst_count": len(distinct_analysts),
                    "required_analysts": req_analysts,
                    "analysts": distinct_analysts,
                }
            )
            continue

        promoted.append(
            {
                "item_id": item_id,
                "consensus_verdict": unique_verdicts[0],
                "analyst_count": len(distinct_analysts),
                "analysts": distinct_analysts,
                "promoted_at": promoted_at,
                "tainted": True,
                "sanitized": True,
                "redacted": True,
            }
        )

    ok = len(blocked) == 0
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "promoted": promoted,
        "blocked": blocked,
        "counts": {
            "total_items": len(verdicts_by_item),
            "promoted": len(promoted),
            "blocked": len(blocked),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for analyst verdict aggregation and tainted promotion."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.feedback",
        description="Aggregate analyst feedback with strict consensus and taint gates.",
    )
    parser.add_argument("--input", required=True, type=Path, help="Feedback JSON/JSONL.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSONL path to write promoted (tainted=True) records.",
    )
    parser.add_argument(
        "--min-analysts",
        type=int,
        default=2,
        help="Minimum distinct agreeing analysts required for promotion (default: 2).",
    )
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when items are blocked.",
    )
    args = parser.parse_args(argv)

    try:
        records = load_records(args.input)
        result = aggregate_feedback(records, min_analysts=args.min_analysts)
        if args.output is not None:
            for item in result["promoted"]:
                append_jsonl(args.output, item)
        if not result["ok"] and args.alert_jsonl is not None:
            alert = build_alert(
                check="feedback",
                severity="medium",
                title="Analyst feedback items blocked from promotion",
                summary=(
                    f"Blocked {result['counts']['blocked']} of "
                    f"{result['counts']['total_items']} feedback item(s)."
                ),
                details={"blocked": result["blocked"]},
                tainted=True,
            )
            AlertSink(jsonl_path=args.alert_jsonl).emit(alert)
        emit_cli_json(result)
        return int(result["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
