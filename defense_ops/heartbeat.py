"""End-to-end defensive pipeline heartbeat probe checker (stdlib only).

Audit Fix 4:
- Rejects/flags `queued_at < sent` (negative latency) so backdated queue
  timestamps can never hide late delivery or pass SLO checks.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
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
    utc_now_iso,
)


def create_heartbeat_event(
    probe_id: str,
    *,
    host: str = "canary-01.lab.invalid",
    source_ip: str = "192.0.2.10",
    sent_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a synthetic defense_ops heartbeat canary event."""
    if not isinstance(probe_id, str) or not probe_id.strip():
        raise OpsError("probe_id must be a non-empty string")
    if not isinstance(host, str) or not host.strip():
        raise OpsError("host must be a non-empty string")
    if not isinstance(source_ip, str) or not source_ip.strip():
        raise OpsError("source_ip must be a non-empty string")
    ts = utc_now() if sent_at is None else parse_utc_timestamp(sent_at, "sent_at")
    return {
        "event_type": "defense_ops_heartbeat",
        "probe_id": probe_id.strip(),
        "host": host.strip(),
        "source_ip": source_ip.strip(),
        "sent": utc_now_iso(ts),
    }


def _extract_probe_id(record: Mapping[str, Any], label: str) -> str:
    if not isinstance(record, Mapping):
        raise OpsError(f"Expected mapping for {label} heartbeat record")
    probe_id = record.get("probe_id")
    if not isinstance(probe_id, str) or not probe_id.strip():
        raise OpsError(f"{label} heartbeat record missing non-empty 'probe_id'")
    return probe_id.strip()


def _extract_timestamp(
    record: Mapping[str, Any],
    keys: tuple[str, ...],
    label: str,
) -> datetime:
    for key in keys:
        if key in record and record[key] is not None:
            return parse_utc_timestamp(record[key], f"{label}.{key}")
    joined = ", ".join(keys)
    raise OpsError(f"{label} heartbeat record missing timestamp field ({joined})")


def evaluate_heartbeats(
    sent_records: Sequence[Mapping[str, Any]],
    queued_records: Sequence[Mapping[str, Any]],
    *,
    max_latency_seconds: float = 300.0,
    max_age_seconds: float = 900.0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare sent probes against queued arrivals, flagging negative latency."""
    max_lat = require_strict_float(
        max_latency_seconds, "max_latency_seconds", minimum=0.000001
    )
    max_age = require_strict_float(
        max_age_seconds, "max_age_seconds", minimum=0.000001
    )
    if not sent_records:
        raise OpsError("No sent heartbeat probes provided")

    now_dt = utc_now() if now is None else parse_utc_timestamp(now, "now")

    queued_by_probe: dict[str, list[datetime]] = defaultdict(list)
    for rec in queued_records:
        probe_id = _extract_probe_id(rec, "queued")
        queued_dt = _extract_timestamp(
            rec, ("queued_at", "received_at", "enqueued_at"), "queued"
        )
        queued_by_probe[probe_id].append(queued_dt)

    problems: list[dict[str, Any]] = []
    healthy_count = 0
    max_latency_observed: float | None = None
    latest_probe_id = ""
    latest_sent_dt: datetime | None = None

    for rec in sent_records:
        probe_id = _extract_probe_id(rec, "sent")
        sent_dt = _extract_timestamp(rec, ("sent", "sent_at"), "sent")
        if latest_sent_dt is None or sent_dt > latest_sent_dt:
            latest_sent_dt = sent_dt
            latest_probe_id = probe_id

        arrivals = queued_by_probe.get(probe_id)
        if not arrivals:
            problems.append(
                {
                    "probe_id": probe_id,
                    "reason": "missing",
                    "sent": utc_now_iso(sent_dt),
                }
            )
            continue

        latencies = [(q_dt, (q_dt - sent_dt).total_seconds()) for q_dt in arrivals]
        negative = [(q_dt, lat) for q_dt, lat in latencies if lat < 0.0]
        if negative:
            bad_dt, bad_lat = min(negative, key=lambda item: item[1])
            problems.append(
                {
                    "probe_id": probe_id,
                    "reason": "negative_latency",
                    "sent": utc_now_iso(sent_dt),
                    "queued_at": utc_now_iso(bad_dt),
                    "latency_seconds": round(bad_lat, 6),
                }
            )
            continue

        earliest_dt, latency = min(latencies, key=lambda item: item[1])
        if max_latency_observed is None or latency > max_latency_observed:
            max_latency_observed = latency

        if latency > max_lat:
            problems.append(
                {
                    "probe_id": probe_id,
                    "reason": "late_delivery",
                    "sent": utc_now_iso(sent_dt),
                    "queued_at": utc_now_iso(earliest_dt),
                    "latency_seconds": round(latency, 6),
                    "max_latency_seconds": max_lat,
                }
            )
            continue

        healthy_count += 1

    assert latest_sent_dt is not None
    latest_age_seconds = (now_dt - latest_sent_dt).total_seconds()
    if latest_age_seconds > max_age:
        problems.append(
            {
                "probe_id": latest_probe_id,
                "reason": "stale_heartbeat",
                "sent": utc_now_iso(latest_sent_dt),
                "age_seconds": round(latest_age_seconds, 6),
                "max_age_seconds": max_age,
            }
        )

    ok = len(problems) == 0
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "checked_count": len(sent_records),
        "healthy_count": healthy_count,
        "problems": problems,
        "max_latency_observed": (
            round(max_latency_observed, 6)
            if max_latency_observed is not None
            else None
        ),
        "latest_age_seconds": round(latest_age_seconds, 6),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for pipeline heartbeat evaluation and canary generation."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.heartbeat",
        description="Verify end-to-end defensive pipeline heartbeat latency and age.",
    )
    parser.add_argument("--sent", type=Path, help="JSON/JSONL of sent probes.")
    parser.add_argument("--queued", type=Path, help="JSON/JSONL of queued arrivals.")
    parser.add_argument(
        "--max-latency",
        type=float,
        default=300.0,
        help="Max allowed delivery latency in seconds (default: 300).",
    )
    parser.add_argument(
        "--max-age",
        type=float,
        default=900.0,
        help="Max allowed age of newest sent probe in seconds (default: 900).",
    )
    parser.add_argument("--now", help="Optional reference UTC ISO-8601 timestamp.")
    parser.add_argument(
        "--emit-canary",
        help="Emit a synthetic heartbeat canary JSON event for the given probe_id.",
    )
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when problems are found.",
    )
    args = parser.parse_args(argv)

    try:
        if args.emit_canary is not None:
            sent_dt = parse_utc_timestamp(args.now, "now") if args.now else None
            event = create_heartbeat_event(args.emit_canary, sent_at=sent_dt)
            emit_cli_json(event)
            return EXIT_OK

        if args.sent is None or args.queued is None:
            raise OpsError("Both --sent and --queued are required for heartbeat checks")

        sent_records = load_records(args.sent)
        queued_records = load_records(args.queued)
        now_dt = parse_utc_timestamp(args.now, "now") if args.now else None
        result = evaluate_heartbeats(
            sent_records,
            queued_records,
            max_latency_seconds=args.max_latency,
            max_age_seconds=args.max_age,
            now=now_dt,
        )
        if not result["ok"] and args.alert_jsonl is not None:
            alert = build_alert(
                check="heartbeat",
                severity="high",
                title="Pipeline heartbeat check failed",
                summary=f"Detected {len(result['problems'])} heartbeat problem(s).",
                details={"problems": result["problems"]},
            )
            AlertSink(jsonl_path=args.alert_jsonl).emit(alert)
        emit_cli_json(result)
        return int(result["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
