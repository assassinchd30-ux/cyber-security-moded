"""Multi-source chronological UTC incident timeline builder (stdlib only)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    OpsError,
    emit_cli_json,
    load_records,
    parse_utc_timestamp,
    utc_now_iso,
    write_json_atomic,
)

_TIMESTAMP_KEYS: tuple[str, ...] = (
    "timestamp",
    "timestamp_utc",
    "time",
    "enqueued_at",
    "created_at",
    "ts",
)


def _extract_event_time(event: Mapping[str, Any], idx: int) -> tuple[str, Any]:
    for key in _TIMESTAMP_KEYS:
        if key in event and event[key] is not None:
            dt = parse_utc_timestamp(event[key], f"events[{idx}].{key}")
            return utc_now_iso(dt), dt
    joined = ", ".join(_TIMESTAMP_KEYS)
    raise OpsError(f"events[{idx}] missing timestamp field ({joined})")


def _normalize_event(event: Mapping[str, Any], idx: int) -> tuple[dict[str, Any], Any]:
    if not isinstance(event, Mapping):
        raise OpsError(f"Expected mapping at events[{idx}]")
    ts_iso, dt = _extract_event_time(event, idx)
    source = str(event.get("source", event.get("queue", "unknown"))).strip()
    event_type = str(
        event.get("event_type", event.get("category", event.get("action", "event")))
    ).strip()
    host = str(event.get("host", event.get("hostname", ""))).strip()
    actor = str(event.get("actor", event.get("user", event.get("src_ip", "")))).strip()
    target = str(
        event.get("target", event.get("target_id", event.get("dst_ip", "")))
    ).strip()
    severity = str(event.get("severity", "info")).strip().lower()
    summary = str(
        event.get(
            "summary",
            event.get("message", event.get("reason", event_type)),
        )
    ).strip()
    return (
        {
            "timestamp_utc": ts_iso,
            "source": source or "unknown",
            "event_type": event_type or "event",
            "host": host,
            "actor": actor,
            "target": target,
            "severity": severity or "info",
            "summary": summary,
        },
        dt,
    )


def _matches_entity(entry: Mapping[str, Any], needle: str) -> bool:
    for field in ("host", "actor", "target", "summary", "source"):
        if needle in str(entry.get(field, "")).casefold():
            return True
    return False


def build_timeline(
    events: Sequence[Mapping[str, Any]],
    *,
    start_time: Any = None,
    end_time: Any = None,
    entity: str | None = None,
) -> dict[str, Any]:
    """Normalize, filter, and chronologically sort multi-source UTC events."""
    start_dt = (
        parse_utc_timestamp(start_time, "start_time")
        if start_time is not None
        else None
    )
    end_dt = (
        parse_utc_timestamp(end_time, "end_time") if end_time is not None else None
    )
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise OpsError("start_time must be <= end_time")

    entity_needle = (
        entity.strip().casefold()
        if isinstance(entity, str) and entity.strip()
        else None
    )

    entries: list[dict[str, Any]] = []
    sources: set[str] = set()
    for idx, event in enumerate(events):
        normalized, dt = _normalize_event(event, idx)
        if start_dt is not None and dt < start_dt:
            continue
        if end_dt is not None and dt > end_dt:
            continue
        if entity_needle is not None and not _matches_entity(normalized, entity_needle):
            continue
        entries.append(normalized)
        sources.add(normalized["source"])

    entries.sort(
        key=lambda row: (
            row["timestamp_utc"],
            row["source"],
            row["event_type"],
            row["summary"],
        )
    )
    ok = len(entries) > 0
    return {
        "ok": ok,
        "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
        "count": len(entries),
        "sources": sorted(sources),
        "entries": entries,
    }


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render a timeline report mapping as a compact Markdown table."""
    lines = [
        "# Incident Timeline (UTC)",
        "",
        "| Timestamp (UTC) | Source | Event | Host | Actor | Target | Sev | Summary |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in report.get("entries", ()):
        cells = [
            str(row.get(col, "")).replace("|", "\\|").replace("\n", " ")
            for col in (
                "timestamp_utc",
                "source",
                "event_type",
                "host",
                "actor",
                "target",
                "severity",
                "summary",
            )
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if not report.get("entries"):
        lines.append("| _none_ | | | | | | | No matching events |")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for merging events into a chronological UTC timeline."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.timeline",
        description="Build a chronological UTC timeline from JSON/JSONL event files.",
    )
    parser.add_argument(
        "--inputs",
        nargs="+",
        required=True,
        type=Path,
        help="One or more JSON/JSONL event files.",
    )
    parser.add_argument("--start", default=None, help="Optional UTC start bound.")
    parser.add_argument("--end", default=None, help="Optional UTC end bound.")
    parser.add_argument("--entity", default=None, help="Optional entity substring.")
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path.",
    )
    args = parser.parse_args(argv)

    try:
        combined: list[dict[str, Any]] = []
        for path in args.inputs:
            combined.extend(load_records(path))
        report = build_timeline(
            combined,
            start_time=args.start,
            end_time=args.end,
            entity=args.entity,
        )
        if args.format == "markdown":
            rendered = render_markdown(report)
            if args.output is not None:
                try:
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(rendered, encoding="utf-8")
                except OSError as exc:
                    raise OpsError(f"Failed to write {args.output}: {exc}") from exc
            else:
                sys.stdout.write(rendered)
        elif args.output is not None:
            try:
                write_json_atomic(args.output, report)
            except OSError as exc:
                raise OpsError(f"Failed to write {args.output}: {exc}") from exc
        else:
            emit_cli_json(report)
        return int(report["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
