"""Minimal OCSF v1.1.0 normalizer for Sysmon, Zeek, and Suricata JSON logs."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

OCSF_VERSION = "1.1.0"

_SYSMON_HINT_KEYS = frozenset(
    {
        "Image",
        "UtcTime",
        "Computer",
        "CommandLine",
        "SourceIp",
        "DestinationIp",
        "TargetFilename",
        "QueryName",
    }
)
_SURICATA_EVENT_TYPES = frozenset(
    {"alert", "dns", "http", "flow", "tls", "fileinfo", "anomaly"}
)
_SURICATA_SEVERITY_MAP = {1: 4, 2: 3, 3: 2}


def _epoch_to_utc_datetime(epoch: float) -> datetime:
    if not math.isfinite(epoch):
        raise ValueError("Timestamp out of supported range")
    try:
        return datetime.fromtimestamp(epoch, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("Timestamp out of supported range") from exc


def parse_timestamp(value: Any) -> tuple[str, int]:
    """Parse ISO-8601, Sysmon UTC, or Unix epoch timestamps into (ISO UTC, ms)."""
    if value is None or value == "":
        raise ValueError("Timestamp value is missing")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = _epoch_to_utc_datetime(float(value))
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Timestamp string is blank")
        try:
            epoch = float(raw)
        except ValueError:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            try:
                dt = datetime.fromisoformat(iso)
            except ValueError:
                dt = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S.%f")
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            else:
                dt = dt.astimezone(UTC)
        else:
            dt = _epoch_to_utc_datetime(epoch)
    else:
        raise TypeError(f"Unsupported timestamp value: {value!r}")

    epoch_ms = round(dt.timestamp() * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms


def detect_source(record: Mapping[str, Any]) -> str:
    """Detect whether a log record originates from sysmon, zeek, or suricata."""
    channel = str(record.get("Channel", ""))
    if "sysmon" in channel.lower():
        return "sysmon"
    if ("EventID" in record or "event_id" in record) and any(
        key in record for key in _SYSMON_HINT_KEYS
    ):
        return "sysmon"

    event_type = record.get("event_type")
    if isinstance(event_type, str) and event_type.lower() in _SURICATA_EVENT_TYPES:
        return "suricata"
    alert = record.get("alert")
    if (
        isinstance(alert, Mapping)
        and "signature_id" in alert
        and ("src_ip" in record or "dest_ip" in record)
    ):
        return "suricata"

    if "id.orig_h" in record or "id.resp_h" in record:
        return "zeek"
    if isinstance(record.get("ts"), (int, float)) and "uid" in record:
        return "zeek"

    raise ValueError(f"Unable to detect telemetry source from keys: {sorted(record)}")


def _dedupe_entities(items: Iterable[tuple[str, Any]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    entities: list[dict[str, str]] = []
    for entity_type, raw_value in items:
        if raw_value is None:
            continue
        value = str(raw_value).strip()
        if not value:
            continue
        key = (entity_type, value)
        if key not in seen:
            seen.add(key)
            entities.append({"type": entity_type, "value": value})
    return entities


def _extract_sha256(hashes_value: Any) -> str | None:
    if not isinstance(hashes_value, str):
        return None
    for part in hashes_value.split(","):
        if "=" in part:
            algo, digest = part.split("=", 1)
            if algo.strip().upper() == "SHA256" and digest.strip():
                return digest.strip().lower()
    return None


def _base_event(
    *,
    class_uid: int,
    class_name: str,
    category_uid: int,
    activity_id: int,
    severity_id: int,
    time_iso: str,
    time_ms: int,
    raw_source: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    return {
        "ocsf_version": OCSF_VERSION,
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "activity_id": activity_id,
        "severity_id": severity_id,
        "time": time_iso,
        "time_ms": time_ms,
        "raw_source": raw_source,
        "metadata": metadata,
        "device": {},
        "actor": {},
        "process": {},
        "src_endpoint": {},
        "dst_endpoint": {},
        "network": {},
        "file": {},
        "finding_info": {},
        "entities": [],
    }


def normalize_sysmon(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a Sysmon JSON record into minimal OCSF v1.1.0."""
    event_id_raw = record.get("EventID", record.get("event_id"))
    event_id = int(event_id_raw) if event_id_raw is not None else 0
    ts_value = record.get("UtcTime") or record.get("timestamp") or record.get("time")
    time_iso, time_ms = parse_timestamp(ts_value)

    if event_id == 1:
        class_uid, class_name, category_uid, activity_id = (
            1007,
            "Process Activity",
            1,
            1,
        )
    elif event_id == 3:
        class_uid, class_name, category_uid, activity_id = (
            4001,
            "Network Activity",
            4,
            1,
        )
    elif event_id == 11:
        class_uid, class_name, category_uid, activity_id = (
            1001,
            "File System Activity",
            1,
            1,
        )
    elif event_id == 22:
        class_uid, class_name, category_uid, activity_id = (
            4003,
            "DNS Activity",
            4,
            1,
        )
    else:
        raise ValueError(f"Unsupported Sysmon EventID: {event_id_raw!r}")

    event = _base_event(
        class_uid=class_uid,
        class_name=class_name,
        category_uid=category_uid,
        activity_id=activity_id,
        severity_id=1,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="sysmon",
        metadata={"product": "Sysmon", "event_code": str(event_id)},
    )

    hostname = record.get("Computer")
    if hostname:
        event["device"] = {"hostname": str(hostname)}

    user = record.get("User")
    if user:
        event["actor"] = {"user": {"name": str(user)}}

    image = record.get("Image")
    sha256 = _extract_sha256(record.get("Hashes"))
    if image or record.get("ProcessId") is not None or record.get("CommandLine"):
        process: dict[str, Any] = {}
        if image:
            process["name"] = str(image)
        if record.get("ProcessId") is not None:
            process["pid"] = int(record["ProcessId"])
        if record.get("CommandLine") is not None:
            process["cmd_line"] = str(record["CommandLine"])
        if record.get("ParentImage"):
            process["parent_process"] = {"name": str(record["ParentImage"])}
            if record.get("ParentProcessId") is not None:
                process["parent_process"]["pid"] = int(record["ParentProcessId"])
        if sha256:
            process["file"] = {"hashes": [{"algorithm": "SHA-256", "value": sha256}]}
        event["process"] = process

    src_ip = record.get("SourceIp")
    src_port = record.get("SourcePort")
    if src_ip or src_port is not None:
        event["src_endpoint"] = {
            **({"ip": str(src_ip)} if src_ip else {}),
            **({"port": int(src_port)} if src_port is not None else {}),
        }

    dst_ip = record.get("DestinationIp")
    dst_port = record.get("DestinationPort")
    query_name = record.get("QueryName")
    if dst_ip or dst_port is not None or query_name:
        dst: dict[str, Any] = {}
        if dst_ip:
            dst["ip"] = str(dst_ip)
        if dst_port is not None:
            dst["port"] = int(dst_port)
        if query_name:
            dst["domain"] = str(query_name)
        event["dst_endpoint"] = dst

    proto = record.get("Protocol")
    if proto:
        event["network"] = {"protocol": str(proto).lower()}

    target_file = record.get("TargetFilename")
    if target_file:
        event["file"] = {"path": str(target_file)}

    event["entities"] = _dedupe_entities(
        [
            ("host", hostname),
            ("user", user),
            ("process", image),
            ("process", record.get("ParentImage")),
            ("hash", sha256),
            ("ip", src_ip),
            ("ip", dst_ip),
            ("domain", query_name),
            ("file", target_file),
        ]
    )
    return event


def normalize_zeek(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a Zeek conn, dns, or http JSON log entry into minimal OCSF."""
    time_iso, time_ms = parse_timestamp(record.get("ts"))

    if "query" in record:
        class_uid, class_name, category_uid, activity_id, log_type = (
            4003,
            "DNS Activity",
            4,
            1,
            "dns",
        )
    elif "uri" in record or "method" in record:
        class_uid, class_name, category_uid, activity_id, log_type = (
            4002,
            "HTTP Activity",
            4,
            1,
            "http",
        )
    else:
        class_uid, class_name, category_uid, activity_id, log_type = (
            4001,
            "Network Activity",
            4,
            6,
            "conn",
        )

    metadata: dict[str, Any] = {"product": "Zeek", "log_type": log_type}
    if record.get("uid"):
        metadata["uid"] = str(record["uid"])

    event = _base_event(
        class_uid=class_uid,
        class_name=class_name,
        category_uid=category_uid,
        activity_id=activity_id,
        severity_id=1,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="zeek",
        metadata=metadata,
    )

    orig_h = record.get("id.orig_h")
    orig_p = record.get("id.orig_p")
    if orig_h or orig_p is not None:
        event["src_endpoint"] = {
            **({"ip": str(orig_h)} if orig_h else {}),
            **({"port": int(orig_p)} if orig_p is not None else {}),
        }

    resp_h = record.get("id.resp_h")
    resp_p = record.get("id.resp_p")
    domain = record.get("query") or record.get("host")
    if resp_h or resp_p is not None or domain:
        dst: dict[str, Any] = {}
        if resp_h:
            dst["ip"] = str(resp_h)
        if resp_p is not None:
            dst["port"] = int(resp_p)
        if domain:
            dst["domain"] = str(domain)
        event["dst_endpoint"] = dst

    network: dict[str, Any] = {}
    if record.get("proto"):
        network["protocol"] = str(record["proto"]).lower()
    if record.get("service"):
        network["app_protocol"] = str(record["service"]).lower()
    if record.get("orig_bytes") is not None:
        network["bytes_out"] = int(record["orig_bytes"])
    if record.get("resp_bytes") is not None:
        network["bytes_in"] = int(record["resp_bytes"])
    if record.get("method"):
        network["http_method"] = str(record["method"])
    if record.get("uri"):
        network["http_uri"] = str(record["uri"])
    event["network"] = network

    event["entities"] = _dedupe_entities(
        [
            ("ip", orig_h),
            ("ip", resp_h),
            ("domain", domain),
        ]
    )
    return event


def normalize_suricata(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a Suricata EVE JSON record into minimal OCSF v1.1.0."""
    event_type = str(record.get("event_type", "alert")).lower()
    time_iso, time_ms = parse_timestamp(record.get("timestamp"))

    alert = record.get("alert") if isinstance(record.get("alert"), Mapping) else {}
    severity_id = 1
    if event_type == "alert":
        class_uid, class_name, category_uid, activity_id = (
            2004,
            "Detection Finding",
            2,
            1,
        )
        raw_sev = alert.get("severity")
        if raw_sev is not None:
            severity_id = _SURICATA_SEVERITY_MAP.get(int(raw_sev), 1)
    elif event_type == "dns":
        class_uid, class_name, category_uid, activity_id = (
            4003,
            "DNS Activity",
            4,
            1,
        )
    elif event_type == "http":
        class_uid, class_name, category_uid, activity_id = (
            4002,
            "HTTP Activity",
            4,
            1,
        )
    elif event_type in {"flow", "tls"}:
        class_uid, class_name, category_uid, activity_id = (
            4001,
            "Network Activity",
            4,
            6,
        )
    else:
        raise ValueError(f"Unsupported Suricata event_type: {event_type!r}")

    metadata: dict[str, Any] = {"product": "Suricata", "event_type": event_type}
    if record.get("flow_id") is not None:
        metadata["flow_id"] = str(record["flow_id"])

    event = _base_event(
        class_uid=class_uid,
        class_name=class_name,
        category_uid=category_uid,
        activity_id=activity_id,
        severity_id=severity_id,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="suricata",
        metadata=metadata,
    )

    if record.get("host"):
        event["device"] = {"hostname": str(record["host"])}

    src_ip = record.get("src_ip")
    src_port = record.get("src_port")
    if src_ip or src_port is not None:
        event["src_endpoint"] = {
            **({"ip": str(src_ip)} if src_ip else {}),
            **({"port": int(src_port)} if src_port is not None else {}),
        }

    dns_section = record.get("dns") if isinstance(record.get("dns"), Mapping) else {}
    http_section = record.get("http") if isinstance(record.get("http"), Mapping) else {}
    domain = dns_section.get("rrname") or http_section.get("hostname")

    dest_ip = record.get("dest_ip")
    dest_port = record.get("dest_port")
    if dest_ip or dest_port is not None or domain:
        dst: dict[str, Any] = {}
        if dest_ip:
            dst["ip"] = str(dest_ip)
        if dest_port is not None:
            dst["port"] = int(dest_port)
        if domain:
            dst["domain"] = str(domain)
        event["dst_endpoint"] = dst

    if record.get("proto"):
        event["network"] = {"protocol": str(record["proto"]).lower()}

    sig_id = alert.get("signature_id")
    if event_type == "alert" and alert:
        finding: dict[str, Any] = {}
        if sig_id is not None:
            finding["uid"] = str(sig_id)
        if alert.get("signature"):
            finding["title"] = str(alert["signature"])
        if alert.get("category"):
            finding["category"] = str(alert["category"])
        event["finding_info"] = finding

    event["entities"] = _dedupe_entities(
        [
            ("host", record.get("host")),
            ("ip", src_ip),
            ("ip", dest_ip),
            ("domain", domain),
            ("signature", sig_id),
        ]
    )
    return event


def normalize_record(
    record: Mapping[str, Any],
    source: str | None = None,
) -> dict[str, Any]:
    """Normalize a single Sysmon, Zeek, or Suricata JSON object into OCSF."""
    if not isinstance(record, Mapping):
        raise TypeError(f"Expected mapping telemetry record, got {type(record).__name__}")
    resolved = source.lower() if source else detect_source(record)
    if resolved == "sysmon":
        return normalize_sysmon(record)
    if resolved == "zeek":
        return normalize_zeek(record)
    if resolved == "suricata":
        return normalize_suricata(record)
    raise ValueError(f"Unsupported telemetry source: {resolved!r}")


normalize_event = normalize_record


def normalize_stream(
    records: Iterable[Mapping[str, Any]],
    source: str | None = None,
) -> list[dict[str, Any]]:
    """Normalize an iterable of telemetry records into a list of OCSF events."""
    return [normalize_record(record, source=source) for record in records]


def _load_records(path: Path) -> list[dict[str, Any]]:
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
    if isinstance(payload, dict):
        return [payload]
    if isinstance(payload, list) and all(isinstance(x, dict) for x in payload):
        return payload
    raise ValueError(f"Expected JSON object or array of objects in {path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normalize Sysmon, Zeek, or Suricata JSON logs into minimal OCSF."
    )
    parser.add_argument("--input", type=Path, required=True, help="JSON/JSONL input")
    parser.add_argument("--output", type=Path, required=True, help="OCSF JSONL output")
    parser.add_argument(
        "--source",
        choices=("sysmon", "zeek", "suricata"),
        default=None,
        help="Force telemetry source instead of auto-detecting",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = normalize_stream(_load_records(args.input), source=args.source)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
    sys.stdout.write(f"Normalized {len(events)} events to {args.output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
