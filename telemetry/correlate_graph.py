"""DuckDB time-windowed entity subgraph correlator for minimal OCSF events."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import duckdb


def extract_entities(event: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Extract deduplicated (entity_type, entity_value) pairs from an OCSF event."""
    candidates: list[tuple[str, Any]] = []

    raw_entities = event.get("entities")
    if isinstance(raw_entities, Sequence) and not isinstance(raw_entities, (str, bytes)):
        for entry in raw_entities:
            if isinstance(entry, Mapping):
                candidates.append((str(entry.get("type", "")), entry.get("value")))

    device = event.get("device") if isinstance(event.get("device"), Mapping) else {}
    actor = event.get("actor") if isinstance(event.get("actor"), Mapping) else {}
    user = actor.get("user") if isinstance(actor.get("user"), Mapping) else {}
    process = event.get("process") if isinstance(event.get("process"), Mapping) else {}
    src = (
        event.get("src_endpoint")
        if isinstance(event.get("src_endpoint"), Mapping)
        else {}
    )
    dst = (
        event.get("dst_endpoint")
        if isinstance(event.get("dst_endpoint"), Mapping)
        else {}
    )
    file_info = event.get("file") if isinstance(event.get("file"), Mapping) else {}
    finding = (
        event.get("finding_info")
        if isinstance(event.get("finding_info"), Mapping)
        else {}
    )

    candidates.extend(
        [
            ("host", device.get("hostname")),
            ("user", user.get("name")),
            ("process", process.get("name")),
            ("ip", src.get("ip")),
            ("ip", dst.get("ip")),
            ("domain", dst.get("domain")),
            ("file", file_info.get("path")),
            ("signature", finding.get("uid")),
        ]
    )

    seen: set[tuple[str, str]] = set()
    result: list[tuple[str, str]] = []
    for entity_type, raw_value in candidates:
        etype = entity_type.strip()
        if not etype or raw_value is None:
            continue
        value = str(raw_value).strip()
        if not value:
            continue
        pair = (etype, value)
        if pair not in seen:
            seen.add(pair)
            result.append(pair)
    return result


def _event_id_for(event: Mapping[str, Any], index: int) -> str:
    explicit = event.get("event_id")
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip()
    meta = event.get("metadata") if isinstance(event.get("metadata"), Mapping) else {}
    uid = meta.get("uid") or meta.get("flow_id")
    if uid is not None and str(uid).strip():
        source = str(event.get("raw_source", "event"))
        return f"{source}:{uid}:{index}"
    source = str(event.get("raw_source", "event"))
    return f"{source}:{index}"


def build_entity_subgraph(
    events: Sequence[Mapping[str, Any]],
    window_seconds: int = 300,
    seed_entity: str | None = None,
    max_hops: int = 2,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
) -> dict[str, Any]:
    """Build a deterministic time-windowed entity subgraph JSON using DuckDB."""
    if window_seconds < 0:
        raise ValueError(f"window_seconds must be >= 0, got {window_seconds}")
    if max_hops < 0:
        raise ValueError(f"max_hops must be >= 0, got {max_hops}")

    window_ms = int(window_seconds) * 1000
    con = duckdb.connect(":memory:")
    try:
        con.execute(
            """
            CREATE TABLE events (
                event_id VARCHAR PRIMARY KEY,
                time_ms BIGINT NOT NULL,
                time_iso VARCHAR NOT NULL,
                raw_source VARCHAR NOT NULL,
                class_uid INTEGER NOT NULL,
                class_name VARCHAR NOT NULL,
                severity_id INTEGER NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE event_entities (
                event_id VARCHAR NOT NULL,
                entity_id VARCHAR NOT NULL,
                entity_type VARCHAR NOT NULL,
                entity_value VARCHAR NOT NULL
            )
            """
        )

        event_rows: list[tuple[Any, ...]] = []
        entity_rows: list[tuple[Any, ...]] = []
        for idx, event in enumerate(events):
            event_id = _event_id_for(event, idx)
            time_ms = int(event["time_ms"])
            event_rows.append(
                (
                    event_id,
                    time_ms,
                    str(event.get("time", "")),
                    str(event.get("raw_source", "unknown")),
                    int(event.get("class_uid", 0)),
                    str(event.get("class_name", "")),
                    int(event.get("severity_id", 0)),
                )
            )
            for entity_type, entity_value in extract_entities(event):
                entity_id = f"{entity_type}:{entity_value}"
                entity_rows.append((event_id, entity_id, entity_type, entity_value))

        if event_rows:
            con.executemany(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                event_rows,
            )
        if entity_rows:
            con.executemany(
                "INSERT INTO event_entities VALUES (?, ?, ?, ?)",
                entity_rows,
            )

        # Apply optional time bounds into filtered_events.
        where_clauses: list[str] = []
        params: list[Any] = []
        if start_time_ms is not None:
            where_clauses.append("time_ms >= ?")
            params.append(int(start_time_ms))
        if end_time_ms is not None:
            where_clauses.append("time_ms <= ?")
            params.append(int(end_time_ms))

        filter_sql = (
            f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        )
        con.execute(
            f"CREATE TEMP TABLE filtered_events AS SELECT * FROM events {filter_sql}",
            params,
        )

        con.execute("CREATE TEMP TABLE active_events (event_id VARCHAR PRIMARY KEY)")
        if seed_entity is not None:
            seed_clean = seed_entity.strip()
            con.execute(
                """
                INSERT INTO active_events
                SELECT DISTINCT fe.event_id
                FROM filtered_events fe
                JOIN event_entities ee ON ee.event_id = fe.event_id
                WHERE ee.entity_id = ? OR ee.entity_value = ?
                """,
                [seed_clean, seed_clean],
            )
            for _ in range(max_hops):
                prev_count = con.execute(
                    "SELECT COUNT(*) FROM active_events"
                ).fetchone()[0]
                if prev_count == 0:
                    break
                con.execute(
                    """
                    INSERT OR IGNORE INTO active_events
                    SELECT DISTINCT next_fe.event_id
                    FROM active_events ae
                    JOIN filtered_events prev_fe ON prev_fe.event_id = ae.event_id
                    JOIN event_entities prev_ee
                      ON prev_ee.event_id = prev_fe.event_id
                    JOIN event_entities next_ee
                      ON next_ee.entity_id = prev_ee.entity_id
                    JOIN filtered_events next_fe
                      ON next_fe.event_id = next_ee.event_id
                    WHERE ABS(next_fe.time_ms - prev_fe.time_ms) <= ?
                    """,
                    [window_ms],
                )
                new_count = con.execute(
                    "SELECT COUNT(*) FROM active_events"
                ).fetchone()[0]
                if new_count == prev_count:
                    break
        else:
            con.execute(
                "INSERT INTO active_events SELECT event_id FROM filtered_events"
            )

        node_rows = con.execute(
            """
            SELECT
                ee.entity_id,
                ee.entity_type,
                ee.entity_value,
                COUNT(DISTINCT fe.event_id) AS event_count,
                MIN(fe.time_ms) AS first_seen_ms,
                MAX(fe.time_ms) AS last_seen_ms,
                MAX(fe.severity_id) AS max_severity,
                LIST(DISTINCT fe.raw_source ORDER BY fe.raw_source) AS sources
            FROM active_events ae
            JOIN filtered_events fe ON fe.event_id = ae.event_id
            JOIN event_entities ee ON ee.event_id = fe.event_id
            GROUP BY ee.entity_id, ee.entity_type, ee.entity_value
            ORDER BY ee.entity_id
            """
        ).fetchall()

        nodes = [
            {
                "id": row[0],
                "type": row[1],
                "value": row[2],
                "event_count": int(row[3]),
                "first_seen_ms": int(row[4]),
                "last_seen_ms": int(row[5]),
                "max_severity": int(row[6]),
                "sources": list(row[7]),
            }
            for row in node_rows
        ]

        edge_rows = con.execute(
            """
            SELECT
                a.entity_id AS src,
                b.entity_id AS dst,
                COUNT(DISTINCT fe.event_id) AS weight,
                LIST(DISTINCT fe.event_id ORDER BY fe.event_id) AS event_ids,
                MIN(fe.time_ms) AS first_seen_ms,
                MAX(fe.time_ms) AS last_seen_ms
            FROM active_events ae
            JOIN filtered_events fe ON fe.event_id = ae.event_id
            JOIN event_entities a ON a.event_id = fe.event_id
            JOIN event_entities b ON b.event_id = fe.event_id
            WHERE a.entity_id < b.entity_id
            GROUP BY a.entity_id, b.entity_id
            ORDER BY a.entity_id, b.entity_id
            """
        ).fetchall()

        edges = [
            {
                "src": row[0],
                "dst": row[1],
                "relation": "co_occurs",
                "weight": int(row[2]),
                "event_ids": list(row[3]),
                "first_seen_ms": int(row[4]),
                "last_seen_ms": int(row[5]),
            }
            for row in edge_rows
        ]

        link_rows = con.execute(
            """
            SELECT DISTINCT
                e1.event_id AS event_a,
                e2.event_id AS event_b,
                ee1.entity_id AS shared_entity,
                ABS(e2.time_ms - e1.time_ms) AS delta_ms
            FROM active_events a1
            JOIN filtered_events e1 ON e1.event_id = a1.event_id
            JOIN active_events a2 ON a1.event_id < a2.event_id
            JOIN filtered_events e2 ON e2.event_id = a2.event_id
            JOIN event_entities ee1 ON ee1.event_id = e1.event_id
            JOIN event_entities ee2
              ON ee2.event_id = e2.event_id
             AND ee2.entity_id = ee1.entity_id
            WHERE ABS(e2.time_ms - e1.time_ms) <= ?
            ORDER BY event_a, event_b, shared_entity
            """,
            [window_ms],
        ).fetchall()

        temporal_links = [
            {
                "event_a": row[0],
                "event_b": row[1],
                "shared_entity": row[2],
                "delta_ms": int(row[3]),
            }
            for row in link_rows
        ]

        active_event_rows = con.execute(
            """
            SELECT
                fe.event_id,
                fe.time_ms,
                fe.time_iso,
                fe.raw_source,
                fe.class_uid,
                fe.class_name,
                fe.severity_id
            FROM active_events ae
            JOIN filtered_events fe ON fe.event_id = ae.event_id
            ORDER BY fe.time_ms, fe.event_id
            """
        ).fetchall()

        active_events = [
            {
                "event_id": row[0],
                "time_ms": int(row[1]),
                "time": row[2],
                "raw_source": row[3],
                "class_uid": int(row[4]),
                "class_name": row[5],
                "severity_id": int(row[6]),
            }
            for row in active_event_rows
        ]

        return {
            "schema": "ocsf_entity_subgraph_v1",
            "window_seconds": int(window_seconds),
            "seed_entity": seed_entity,
            "max_hops": int(max_hops),
            "summary": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "event_count": len(active_events),
                "temporal_link_count": len(temporal_links),
            },
            "nodes": nodes,
            "edges": edges,
            "temporal_links": temporal_links,
            "events": active_events,
        }
    finally:
        con.close()


def _load_events(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        out: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise TypeError(f"Expected JSON object on line {line_no} of {path}")
            out.append(item)
        return out
    payload = json.loads(text)
    if isinstance(payload, list) and all(isinstance(x, dict) for x in payload):
        return payload
    raise ValueError(f"Expected JSON array of objects in {path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build a DuckDB time-windowed entity subgraph from OCSF events."
    )
    parser.add_argument("--input", type=Path, required=True, help="OCSF JSON/JSONL")
    parser.add_argument("--output", type=Path, required=True, help="Subgraph JSON path")
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=300,
        help="Time correlation window in seconds (default: 300)",
    )
    parser.add_argument(
        "--seed",
        default=None,
        help="Optional seed entity ID (type:value) or raw value",
    )
    parser.add_argument(
        "--max-hops",
        type=int,
        default=2,
        help="Maximum hop expansion from seed entity (default: 2)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = _load_events(args.input)
    subgraph = build_entity_subgraph(
        events,
        window_seconds=args.window_seconds,
        seed_entity=args.seed,
        max_hops=args.max_hops,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(subgraph, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    sys.stdout.write(json.dumps(subgraph["summary"], sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
