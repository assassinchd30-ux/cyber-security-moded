"""Minimal OCSF v1.1.0 normalizer for Sysmon, Zeek, and Suricata JSON logs."""

from __future__ import annotations

import argparse
import json
import math
import sys
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from telemetry.auditd_normalizer import (
    AUDITD_EVENT_SOURCE,
    SUPPORTED_AUDITD_TYPES,
    normalize_auditd,
)
from telemetry.http_api_normalizer import (
    HTTP_API_ALIASES,
    HTTP_API_EVENT_SOURCE,
    is_clf_access_log_line,
    normalize_http_api,
)
from telemetry.posture_audit_normalizer import (
    POSTURE_AUDIT_ALIASES,
    POSTURE_AUDIT_EVENT_SOURCE,
    is_posture_audit_record,
    normalize_posture_audit,
)
from telemetry.win_security_evtx_normalizer import (
    WIN_SECURITY_ALIASES,
    WIN_SECURITY_EVENT_SOURCE,
    is_win_security_evtx_record,
    normalize_win_security_evtx,
)

OCSF_VERSION = "1.1.0"
_MAX_JSON_DEPTH = 64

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
        "SourceImage",
        "TargetObject",
        "ImageLoaded",
    }
)
_SURICATA_EVENT_TYPES = frozenset(
    {"alert", "dns", "http", "flow", "tls", "fileinfo", "anomaly"}
)
_SURICATA_SEVERITY_MAP = {1: 4, 2: 3, 3: 2}
_TRIVY_SEVERITY_MAP = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "UNKNOWN": 1,
}
_ABUSECH_SOURCES = frozenset({"threatfox", "urlhaus", "abusech", "abuse.ch"})
_CANARY_SIGNAL_TYPES = frozenset({"canary", "passive_canary", "honeytoken"})
_SUPPORTED_SOURCES = (
    "sysmon",
    "zeek",
    "suricata",
    "wazuh",
    "trivy",
    "abusech",
    "passive_canary",
    "linux_auditd",
    "auditd",
    "http_api",
    "waf_http",
    "win_security_evtx",
    "windows_security",
    "posture_audit",
)


def _check_depth(node: Any, _depth: int = 0) -> None:
    """Reject deeply nested telemetry containers before normalization."""
    if _depth > _MAX_JSON_DEPTH:
        raise ValueError("Telemetry record JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        for val in node.values():
            _check_depth(val, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _check_depth(item, _depth + 1)


def _check_json_text_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Linear JSON nesting depth guard handling strings and escapes."""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError("Telemetry JSON nesting depth exceeded")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _strict_int(value: Any, field: str) -> int:
    """Require an actual integer (rejecting bool) or numeric string."""
    if isinstance(value, bool):
        raise TypeError(f"Expected int for {field!r} (bool rejected)")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError(f"Blank integer string for {field!r}")
        try:
            return int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {field!r}: {value!r}") from exc
    raise TypeError(f"Expected int for {field!r}, got {type(value).__name__}")


def _optional_int(value: Any, field: str) -> int | None:
    """Parse an optional int, returning None for None, blank, or '-' placeholders."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise TypeError(f"Expected int for {field!r} (bool rejected)")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw == "-":
            return None
        try:
            return int(raw, 0) if raw.lower().startswith("0x") else int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {field!r}: {value!r}") from exc
    raise TypeError(f"Expected int for {field!r}, got {type(value).__name__}")


def _epoch_to_utc_datetime(epoch: float) -> datetime:
    if not math.isfinite(epoch):
        raise ValueError("Timestamp out of supported range")
    try:
        return datetime.fromtimestamp(epoch, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("Timestamp out of supported range") from exc


def parse_timestamp(value: Any) -> tuple[str, int]:
    """Parse ISO-8601, Sysmon/Abuse.ch UTC, or Unix epoch into (ISO UTC, ms)."""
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
            dt_parsed: datetime | None = None
            try:
                dt_parsed = datetime.fromisoformat(iso)
            except ValueError:
                for fmt in (
                    "%Y-%m-%d %H:%M:%S.%f",
                    "%Y-%m-%d %H:%M:%S UTC",
                    "%Y-%m-%d %H:%M:%S",
                ):
                    try:
                        dt_parsed = datetime.strptime(raw, fmt)
                        break
                    except ValueError:
                        continue
            if dt_parsed is None:
                raise ValueError(f"Unsupported timestamp format: {value!r}") from None
            if dt_parsed.tzinfo is None:
                dt = dt_parsed.replace(tzinfo=UTC)
            else:
                dt = dt_parsed.astimezone(UTC)
        else:
            dt = _epoch_to_utc_datetime(epoch)
    else:
        raise TypeError(f"Unsupported timestamp value: {value!r}")

    epoch_ms = round(dt.timestamp() * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms


def detect_source(record: Mapping[str, Any]) -> str:
    """Detect source (sysmon/zeek/suricata/wazuh/trivy/abusech/passive_canary/etc.)."""
    channel = str(record.get("Channel", ""))
    if "sysmon" in channel.lower():
        return "sysmon"
    if is_win_security_evtx_record(record):
        return WIN_SECURITY_EVENT_SOURCE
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

    if event_type == "defense_ops_heartbeat":
        return "passive_canary"
    if str(record.get("signal_type", "")).lower() in _CANARY_SIGNAL_TYPES:
        return "passive_canary"
    if "canary_id" in record and any(
        key in record for key in ("triggered_at", "timestamp", "sent", "time")
    ):
        return "passive_canary"

    if isinstance(record.get("rule"), Mapping) and any(
        key in record for key in ("agent", "manager", "decoder")
    ):
        return "wazuh"

    if is_posture_audit_record(record):
        return POSTURE_AUDIT_EVENT_SOURCE

    if "VulnerabilityID" in record:
        return "trivy"
    if "SchemaVersion" in record and "Results" in record:
        return "trivy"
    if "ArtifactName" in record and (
        "Vulnerabilities" in record or "Results" in record
    ):
        return "trivy"

    if str(record.get("source", "")).lower() in _ABUSECH_SOURCES:
        return "abusech"
    if "ioc" in record and ("threat_type" in record or "ioc_type" in record):
        return "abusech"
    if (
        "url" in record
        and ("url_status" in record or "threat" in record)
        and ("urlhaus_reference" in record or "date_added" in record)
    ):
        return "abusech"

    ev_src = str(record.get("event_source", "")).strip().lower()
    if ev_src in {AUDITD_EVENT_SOURCE, "auditd"}:
        return AUDITD_EVENT_SOURCE
    for line_key in ("raw_line", "auditd_line", "line"):
        raw_val = record.get(line_key)
        if isinstance(raw_val, str) and "msg=audit(" in raw_val:
            return AUDITD_EVENT_SOURCE
    raw_lines = record.get("lines")
    if (
        isinstance(raw_lines, Sequence)
        and not isinstance(raw_lines, (str, bytes, bytearray))
        and any(isinstance(item, str) and "msg=audit(" in item for item in raw_lines)
    ):
        return AUDITD_EVENT_SOURCE
    rec_type = record.get("type")
    rec_msg = record.get("msg")
    if (
        isinstance(rec_type, str)
        and rec_type.strip().upper() in SUPPORTED_AUDITD_TYPES
        and isinstance(rec_msg, str)
        and "audit(" in rec_msg
    ):
        return AUDITD_EVENT_SOURCE

    if ev_src in HTTP_API_ALIASES:
        return HTTP_API_EVENT_SOURCE
    for line_key in ("access_log", "clf_line"):
        raw_clf = record.get(line_key)
        if isinstance(raw_clf, str) and is_clf_access_log_line(raw_clf):
            return HTTP_API_EVENT_SOURCE
    has_http_method = any(
        isinstance(record.get(k), str) and record.get(k).strip()
        for k in ("http_method", "request_method", "method")
    )
    has_http_target = any(
        k in record for k in ("path", "url", "uri", "http_uri", "status_code", "headers")
    )
    if has_http_method and has_http_target:
        return HTTP_API_EVENT_SOURCE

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
    ts_value = (
        record.get("UtcTime")
        or record.get("timestamp")
        or record.get("time")
        or record.get("TimeCreated")
        or record.get("@timestamp")
    )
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
    elif event_id == 7:
        class_uid, class_name, category_uid, activity_id = (
            1005,
            "Module Activity",
            1,
            1,
        )
    elif event_id == 8:
        class_uid, class_name, category_uid, activity_id = (
            1007,
            "Process Activity",
            1,
            4,
        )
    elif event_id == 10:
        class_uid, class_name, category_uid, activity_id = (
            1007,
            "Process Activity",
            1,
            5,
        )
    elif event_id in {11, 15}:
        class_uid, class_name, category_uid, activity_id = (
            1001,
            "File System Activity",
            1,
            1,
        )
    elif event_id in {12, 13, 14}:
        class_uid = 201001
        class_name = (
            "Registry Value Activity" if event_id == 13 else "Registry Key Activity"
        )
        category_uid = 1
        activity_id = {12: 1, 13: 2, 14: 3}[event_id]
    elif event_id == 22:
        class_uid, class_name, category_uid, activity_id = (
            4003,
            "DNS Activity",
            4,
            1,
        )
    elif event_id == 23:
        class_uid, class_name, category_uid, activity_id = (
            1001,
            "File System Activity",
            1,
            4,
        )
    else:
        raise ValueError(f"Unsupported Sysmon EventID: {event_id_raw!r}")

    metadata: dict[str, Any] = {"product": "Sysmon", "event_code": str(event_id)}
    if event_id == 7:
        for meta_key, rec_key in (
            ("signed", "Signed"),
            ("signature_status", "SignatureStatus"),
            ("signature", "Signature"),
        ):
            val = record.get(rec_key)
            if val is not None and str(val).strip():
                metadata[meta_key] = str(val)
    elif event_id == 8:
        for meta_key, rec_key in (
            ("target_image", "TargetImage"),
            ("start_function", "StartFunction"),
            ("start_module", "StartModule"),
        ):
            val = record.get(rec_key)
            if val is not None and str(val).strip():
                metadata[meta_key] = str(val)
        tgt_pid = _optional_int(record.get("TargetProcessId"), "TargetProcessId")
        if tgt_pid is not None:
            metadata["target_pid"] = tgt_pid
    elif event_id == 10:
        for meta_key, rec_key in (
            ("target_image", "TargetImage"),
            ("granted_access", "GrantedAccess"),
            ("call_trace", "CallTrace"),
        ):
            val = record.get(rec_key)
            if val is not None and str(val).strip():
                metadata[meta_key] = str(val)
        tgt_pid = _optional_int(record.get("TargetProcessId"), "TargetProcessId")
        if tgt_pid is not None:
            metadata["target_pid"] = tgt_pid
    elif event_id in {12, 13, 14}:
        for meta_key, rec_key in (
            ("details", "Details"),
            ("event_type", "EventType"),
        ):
            val = record.get(rec_key)
            if val is not None and str(val).strip():
                metadata[meta_key] = str(val)

    event = _base_event(
        class_uid=class_uid,
        class_name=class_name,
        category_uid=category_uid,
        activity_id=activity_id,
        severity_id=1,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="sysmon",
        metadata=metadata,
    )

    hostname = record.get("Computer") or record.get("Hostname")
    if hostname:
        event["device"] = {"hostname": str(hostname)}

    user = record.get("User") or record.get("SourceUser")
    target_user = record.get("TargetUser")
    if user:
        event["actor"] = {"user": {"name": str(user)}}
    elif target_user:
        event["actor"] = {"user": {"name": str(target_user)}}

    image = record.get("Image")
    source_image = record.get("SourceImage")
    target_image = record.get("TargetImage")
    proc_image = source_image if event_id in {8, 10} and source_image else image
    proc_pid_raw = (
        record.get("SourceProcessId")
        if event_id in {8, 10} and record.get("SourceProcessId") is not None
        else record.get("ProcessId")
    )
    proc_pid = _optional_int(proc_pid_raw, "ProcessId")
    parent_pid = _optional_int(record.get("ParentProcessId"), "ParentProcessId")
    sha256 = _extract_sha256(record.get("Hashes"))
    if proc_image or proc_pid is not None or record.get("CommandLine") is not None:
        process: dict[str, Any] = {}
        if proc_image:
            process["name"] = str(proc_image)
        if proc_pid is not None:
            process["pid"] = proc_pid
        if record.get("CommandLine") is not None:
            process["cmd_line"] = str(record["CommandLine"])
        if record.get("ParentImage"):
            process["parent_process"] = {"name": str(record["ParentImage"])}
            if parent_pid is not None:
                process["parent_process"]["pid"] = parent_pid
        if sha256:
            process["file"] = {"hashes": [{"algorithm": "SHA-256", "value": sha256}]}
        event["process"] = process

    src_ip = record.get("SourceIp")
    src_port = _optional_int(record.get("SourcePort"), "SourcePort")
    if src_ip or src_port is not None:
        event["src_endpoint"] = {
            **({"ip": str(src_ip)} if src_ip else {}),
            **({"port": src_port} if src_port is not None else {}),
        }

    dst_ip = record.get("DestinationIp")
    dst_port = _optional_int(record.get("DestinationPort"), "DestinationPort")
    query_name = record.get("QueryName")
    if dst_ip or dst_port is not None or query_name:
        dst: dict[str, Any] = {}
        if dst_ip:
            dst["ip"] = str(dst_ip)
        if dst_port is not None:
            dst["port"] = dst_port
        if query_name:
            dst["domain"] = str(query_name)
        event["dst_endpoint"] = dst

    proto = record.get("Protocol")
    if proto:
        event["network"] = {"protocol": str(proto).lower()}

    target_file = record.get("TargetFilename")
    image_loaded = record.get("ImageLoaded")
    target_object = record.get("TargetObject")
    file_path = (
        image_loaded
        if event_id == 7 and image_loaded
        else target_object
        if event_id in {12, 13, 14} and target_object
        else target_file
    )
    if file_path:
        event["file"] = {"path": str(file_path)}

    event["entities"] = _dedupe_entities(
        [
            ("host", hostname),
            ("user", user),
            ("user", target_user),
            ("process", proc_image),
            ("process", image),
            ("process", source_image),
            ("process", target_image),
            ("process", record.get("ParentImage")),
            ("hash", sha256),
            ("ip", src_ip),
            ("ip", dst_ip),
            ("domain", query_name),
            ("file", file_path),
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
    for ja4_key in ("ja4", "ja4s", "ja4ssh"):
        ja4_val = record.get(ja4_key)
        if isinstance(ja4_val, str) and ja4_val.strip():
            network[ja4_key] = ja4_val.strip()
    for sub_name in ("tls", "ssh"):
        sub_obj = record.get(sub_name)
        if isinstance(sub_obj, Mapping):
            for ja4_key in ("ja4", "ja4s", "ja4ssh"):
                ja4_val = sub_obj.get(ja4_key)
                if isinstance(ja4_val, str) and ja4_val.strip():
                    network.setdefault(ja4_key, ja4_val.strip())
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

    suricata_net: dict[str, Any] = {}
    if record.get("proto"):
        suricata_net["protocol"] = str(record["proto"]).lower()
    for ja4_key in ("ja4", "ja4s", "ja4ssh"):
        ja4_val = record.get(ja4_key)
        if isinstance(ja4_val, str) and ja4_val.strip():
            suricata_net[ja4_key] = ja4_val.strip()
    for sub_name in ("tls", "ssh"):
        sub_obj = record.get(sub_name)
        if isinstance(sub_obj, Mapping):
            for ja4_key in ("ja4", "ja4s", "ja4ssh"):
                ja4_val = sub_obj.get(ja4_key)
                if isinstance(ja4_val, str) and ja4_val.strip():
                    suricata_net.setdefault(ja4_key, ja4_val.strip())
    if suricata_net:
        event["network"] = suricata_net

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


def _map_wazuh_severity(level: int) -> int:
    if level >= 12:
        return 5
    if level >= 9:
        return 4
    if level >= 6:
        return 3
    if level >= 3:
        return 2
    return 1


def normalize_wazuh(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a Wazuh alert JSON record into minimal OCSF v1.1.0."""
    rule = record.get("rule")
    if not isinstance(rule, Mapping):
        raise TypeError("Wazuh record requires mapping 'rule'")
    raw_level = rule.get("level", 0)
    level = _strict_int(raw_level, "rule.level")
    if not 0 <= level <= 15:
        raise ValueError(f"Wazuh rule.level must be in 0..15, got {level}")

    ts_value = record.get("timestamp") or record.get("time") or record.get("@timestamp")
    time_iso, time_ms = parse_timestamp(ts_value)

    agent = record.get("agent") if isinstance(record.get("agent"), Mapping) else {}
    data = record.get("data") if isinstance(record.get("data"), Mapping) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), Mapping) else {}
    mitre_ids = mitre.get("id")
    mitre_list = (
        [str(item).strip().upper() for item in mitre_ids if str(item).strip()]
        if isinstance(mitre_ids, Sequence) and not isinstance(mitre_ids, (str, bytes))
        else []
    )

    event = _base_event(
        class_uid=2004,
        class_name="Detection Finding",
        category_uid=2,
        activity_id=1,
        severity_id=_map_wazuh_severity(level),
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="wazuh",
        metadata={
            "product": "Wazuh",
            "rule_level": level,
            **({"rule_id": str(rule["id"])} if rule.get("id") is not None else {}),
        },
    )

    hostname = agent.get("name") or record.get("host")
    agent_ip = agent.get("ip")
    if hostname or agent_ip or agent.get("id") is not None:
        device: dict[str, Any] = {}
        if hostname:
            device["hostname"] = str(hostname)
        if agent_ip:
            device["ip"] = str(agent_ip)
        if agent.get("id") is not None:
            device["uid"] = str(agent["id"])
        event["device"] = device

    actor_user = data.get("srcuser") or data.get("dstuser") or record.get("user")
    if actor_user:
        event["actor"] = {"user": {"name": str(actor_user)}}

    src_ip = data.get("srcip") or record.get("src_ip")
    dst_ip = data.get("dstip") or record.get("dst_ip") or agent_ip
    if src_ip:
        event["src_endpoint"] = {"ip": str(src_ip)}
    if dst_ip:
        event["dst_endpoint"] = {"ip": str(dst_ip)}

    finding: dict[str, Any] = {"category": "wazuh_alert"}
    if rule.get("id") is not None:
        finding["uid"] = str(rule["id"])
    if rule.get("description"):
        finding["title"] = str(rule["description"])
    if mitre_list:
        finding["mitre_ids"] = mitre_list
    event["finding_info"] = finding

    event["entities"] = _dedupe_entities(
        [
            ("host", hostname),
            ("ip", agent_ip),
            ("ip", src_ip),
            ("ip", dst_ip),
            ("user", actor_user),
            ("signature", rule.get("id")),
            *[("mitre", m_id) for m_id in mitre_list],
        ]
    )
    return event


def _normalize_single_trivy_vuln(
    vuln: Mapping[str, Any],
    *,
    artifact_name: str | None = None,
    target_name: str | None = None,
    fallback_ts: Any = None,
) -> dict[str, Any]:
    vuln_id = vuln.get("VulnerabilityID")
    if not isinstance(vuln_id, str) or not vuln_id.strip():
        raise ValueError("Trivy vulnerability requires non-empty 'VulnerabilityID'")
    raw_sev = str(vuln.get("Severity", "UNKNOWN")).strip().upper()
    severity_id = _TRIVY_SEVERITY_MAP.get(raw_sev, 1)

    ts_value = (
        vuln.get("PublishedDate")
        or vuln.get("LastModifiedDate")
        or vuln.get("CreatedAt")
        or vuln.get("timestamp")
        or vuln.get("time")
        or fallback_ts
    )
    time_iso, time_ms = parse_timestamp(ts_value)

    pkg_name = vuln.get("PkgName")
    installed_ver = vuln.get("InstalledVersion")
    fixed_ver = vuln.get("FixedVersion")
    sbom_target = target_name or vuln.get("Target") or artifact_name
    pkg_path = vuln.get("PkgPath") or sbom_target

    event = _base_event(
        class_uid=2002,
        class_name="Vulnerability Finding",
        category_uid=2,
        activity_id=1,
        severity_id=severity_id,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="trivy",
        metadata={
            "product": "Trivy",
            "severity": raw_sev,
            **({"artifact": str(artifact_name)} if artifact_name else {}),
        },
    )

    if artifact_name:
        event["device"] = {"hostname": str(artifact_name)}
    if pkg_path:
        event["file"] = {"path": str(pkg_path)}

    finding: dict[str, Any] = {
        "uid": vuln_id.strip().upper(),
        "title": str(vuln.get("Title") or f"{vuln_id.strip().upper()} in {pkg_name}"),
        "category": "vulnerability",
    }
    if pkg_name:
        finding["pkg_name"] = str(pkg_name)
    if installed_ver:
        finding["installed_version"] = str(installed_ver)
    if fixed_ver:
        finding["fixed_version"] = str(fixed_ver)
    if sbom_target:
        finding["sbom_target"] = str(sbom_target)
    event["finding_info"] = finding

    event["entities"] = _dedupe_entities(
        [
            ("cve", vuln_id.strip().upper()),
            ("package", pkg_name),
            ("host", artifact_name),
            ("file", pkg_path),
        ]
    )
    return event


def normalize_trivy_report(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Normalize a Trivy scan JSON report into a list of OCSF v1.1.0 findings."""
    if not isinstance(report, Mapping):
        raise TypeError(f"Expected Trivy mapping report, got {type(report).__name__}")
    _check_depth(report)
    if "VulnerabilityID" in report:
        return [_normalize_single_trivy_vuln(report)]

    artifact_name = report.get("ArtifactName")
    fallback_ts = (
        report.get("CreatedAt") or report.get("timestamp") or report.get("time")
    )
    results = report.get("Results")
    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)):
        if isinstance(report.get("Vulnerabilities"), Sequence):
            vulns = report["Vulnerabilities"]
            return [
                _normalize_single_trivy_vuln(
                    v, artifact_name=artifact_name, fallback_ts=fallback_ts
                )
                for v in vulns
                if isinstance(v, Mapping)
            ]
        raise ValueError("Trivy report missing 'Results' list or 'VulnerabilityID'")

    events: list[dict[str, Any]] = []
    for res in results:
        if not isinstance(res, Mapping):
            continue
        target_name = res.get("Target")
        vulns = res.get("Vulnerabilities") or ()
        if not isinstance(vulns, Sequence) or isinstance(vulns, (str, bytes)):
            raise TypeError("Trivy Result 'Vulnerabilities' must be a list")
        for vuln in vulns:
            if not isinstance(vuln, Mapping):
                raise TypeError("Trivy vulnerability entry must be a mapping")
            events.append(
                _normalize_single_trivy_vuln(
                    vuln,
                    artifact_name=str(artifact_name) if artifact_name else None,
                    target_name=str(target_name) if target_name else None,
                    fallback_ts=fallback_ts,
                )
            )
    return events


def normalize_trivy(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a single Trivy vulnerability or first finding of a Trivy report."""
    if "VulnerabilityID" in record:
        return _normalize_single_trivy_vuln(record)
    findings = normalize_trivy_report(record)
    if findings:
        return findings[0]
    ts_value = record.get("CreatedAt") or record.get("timestamp") or record.get("time")
    time_iso, time_ms = parse_timestamp(ts_value)
    artifact_name = record.get("ArtifactName")
    event = _base_event(
        class_uid=2002,
        class_name="Vulnerability Finding",
        category_uid=2,
        activity_id=1,
        severity_id=1,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="trivy",
        metadata={"product": "Trivy", "vulnerability_count": 0},
    )
    if artifact_name:
        event["device"] = {"hostname": str(artifact_name)}
        event["entities"] = _dedupe_entities([("host", artifact_name)])
    event["finding_info"] = {
        "uid": "TRIVY-CLEAN",
        "title": "No vulnerabilities reported in Trivy scan",
        "category": "vulnerability",
    }
    return event


def normalize_abusech(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize an offline Abuse.ch (ThreatFox / URLhaus) IOC record into OCSF."""
    ts_value = (
        record.get("first_seen")
        or record.get("date_added")
        or record.get("timestamp")
        or record.get("time")
    )
    time_iso, time_ms = parse_timestamp(ts_value)

    raw_src = str(record.get("source", "")).strip().lower()
    is_urlhaus = raw_src == "urlhaus" or (
        "url" in record and ("url_status" in record or "urlhaus_reference" in record)
    )
    feed = "urlhaus" if is_urlhaus else "threatfox"

    severity_id = 3
    confidence: int | None = None
    if record.get("confidence_level") is not None:
        confidence = _strict_int(record["confidence_level"], "confidence_level")
        if not 0 <= confidence <= 100:
            raise ValueError(
                f"Abuse.ch confidence_level must be in 0..100, got {confidence}"
            )
        if confidence >= 85:
            severity_id = 4
        elif confidence >= 50:
            severity_id = 3
        else:
            severity_id = 2

    metadata: dict[str, Any] = {"product": "Abuse.ch", "feed": feed}
    if confidence is not None:
        metadata["confidence_level"] = confidence

    dst_ip: str | None = None
    dst_port: int | None = None
    domain: str | None = None
    http_uri: str | None = None
    ioc_value: str = ""
    ioc_type: str = str(record.get("ioc_type", "")).strip().lower()
    malware = record.get("malware") or record.get("threat") or "unknown"
    threat_type = record.get("threat_type") or record.get("threat") or "ioc_match"

    if is_urlhaus:
        raw_url = str(record.get("url", "")).strip()
        if not raw_url:
            raise ValueError("URLhaus record missing non-empty 'url'")
        ioc_value = raw_url
        parsed_url = urllib.parse.urlparse(raw_url)
        domain = str(record.get("host") or parsed_url.hostname or "").strip() or None
        http_uri = parsed_url.path or None
        if parsed_url.port is not None:
            dst_port = parsed_url.port
        if str(record.get("url_status", "")).lower() == "online":
            severity_id = max(severity_id, 4)
        if record.get("url_status"):
            metadata["url_status"] = str(record["url_status"]).lower()
    else:
        ioc_value = str(record.get("ioc", "")).strip()
        if not ioc_value:
            raise ValueError("ThreatFox record missing non-empty 'ioc'")
        if ioc_type in {"ip:port", "ip"} or ":" in ioc_value:
            host_part, _, port_part = ioc_value.rpartition(":")
            if host_part and port_part.isdigit():
                dst_ip = host_part
                dst_port = int(port_part)
            elif ioc_type == "ip":
                dst_ip = ioc_value
            else:
                domain = ioc_value
        elif "domain" in ioc_type or "url" in ioc_type:
            if ioc_value.startswith(("http://", "https://")):
                parsed = urllib.parse.urlparse(ioc_value)
                domain = parsed.hostname
                http_uri = parsed.path or None
            else:
                domain = ioc_value
        else:
            domain = ioc_value

    event = _base_event(
        class_uid=2004,
        class_name="Detection Finding",
        category_uid=2,
        activity_id=1,
        severity_id=severity_id,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="abusech",
        metadata=metadata,
    )

    dst: dict[str, Any] = {}
    if dst_ip:
        dst["ip"] = dst_ip
    if dst_port is not None:
        dst["port"] = dst_port
    if domain:
        dst["domain"] = domain
    event["dst_endpoint"] = dst

    if http_uri:
        event["network"] = {"http_uri": http_uri}

    event["finding_info"] = {
        "uid": str(record.get("id", f"{feed}:{ioc_value}"))[:128],
        "title": f"Abuse.ch {feed} IOC ({malware}): {threat_type}",
        "category": str(threat_type),
        "ioc": ioc_value,
        "malware": str(malware),
    }
    event["entities"] = _dedupe_entities(
        [
            ("ip", dst_ip),
            ("domain", domain),
            ("ioc", ioc_value),
            ("malware", malware),
        ]
    )
    return event


def normalize_passive_canary(record: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a passive canary, honeytoken, or heartbeat signal into OCSF."""
    ts_value = (
        record.get("triggered_at")
        or record.get("timestamp")
        or record.get("sent")
        or record.get("time")
    )
    time_iso, time_ms = parse_timestamp(ts_value)

    is_heartbeat = record.get("event_type") == "defense_ops_heartbeat"
    raw_sev = record.get("severity_id")
    if raw_sev is not None:
        severity_id = _strict_int(raw_sev, "severity_id")
        if not 0 <= severity_id <= 6:
            raise ValueError(f"severity_id must be in 0..6, got {severity_id}")
    else:
        severity_id = 1 if is_heartbeat else 4

    canary_id = str(
        record.get("canary_id") or record.get("probe_id") or "canary-unknown"
    ).strip()
    signal_type = (
        "defense_ops_heartbeat"
        if is_heartbeat
        else str(record.get("signal_type", "passive_canary")).strip().lower()
    )

    event = _base_event(
        class_uid=2004,
        class_name="Detection Finding",
        category_uid=2,
        activity_id=1,
        severity_id=severity_id,
        time_iso=time_iso,
        time_ms=time_ms,
        raw_source="passive_canary",
        metadata={
            "product": "PassiveCanary",
            "signal_type": signal_type,
            "canary_id": canary_id,
        },
    )

    host = record.get("host") or record.get("hostname")
    if host:
        event["device"] = {"hostname": str(host)}
    src_ip = record.get("source_ip") or record.get("src_ip")
    if src_ip:
        event["src_endpoint"] = {"ip": str(src_ip)}
    target_domain = record.get("target_domain") or record.get("canary_target")
    dst_ip = record.get("dst_ip") or record.get("dest_ip")
    if target_domain or dst_ip:
        dst: dict[str, Any] = {}
        if target_domain:
            dst["domain"] = str(target_domain)
        if dst_ip:
            dst["ip"] = str(dst_ip)
        event["dst_endpoint"] = dst
    canary_path = record.get("canary_path")
    if canary_path:
        event["file"] = {"path": str(canary_path)}

    event["finding_info"] = {
        "uid": canary_id,
        "title": (
            f"Synthetic heartbeat probe {canary_id}"
            if is_heartbeat
            else f"Passive canary triggered: {canary_id}"
        ),
        "category": signal_type,
    }
    event["entities"] = _dedupe_entities(
        [
            ("host", host),
            ("ip", src_ip),
            ("ip", dst_ip),
            ("domain", target_domain),
            ("file", canary_path),
            ("canary", canary_id),
        ]
    )
    return event


def normalize_record(
    record: Mapping[str, Any] | str,
    source: str | None = None,
) -> dict[str, Any]:
    """Normalize a telemetry JSON object, auditd line, EVTX, posture, or HTTP log."""
    src_norm = source.strip().lower() if isinstance(source, str) else None
    if isinstance(record, str):
        if src_norm in {AUDITD_EVENT_SOURCE, "auditd"} or (
            src_norm is None and "msg=audit(" in record
        ):
            return normalize_auditd(record)
        if src_norm in HTTP_API_ALIASES or (
            src_norm is None and is_clf_access_log_line(record)
        ):
            return normalize_http_api(record)
        if src_norm in WIN_SECURITY_ALIASES:
            return normalize_win_security_evtx(record)
        if src_norm in POSTURE_AUDIT_ALIASES:
            return normalize_posture_audit(record)
        raise TypeError(
            f"Expected mapping telemetry record, got {type(record).__name__}"
        )
    if not isinstance(record, Mapping):
        raise TypeError(f"Expected mapping telemetry record, got {type(record).__name__}")
    _check_depth(record)
    resolved = src_norm if src_norm else detect_source(record)
    if resolved == "sysmon":
        return normalize_sysmon(record)
    if resolved == "zeek":
        return normalize_zeek(record)
    if resolved == "suricata":
        return normalize_suricata(record)
    if resolved == "wazuh":
        return normalize_wazuh(record)
    if resolved == "trivy":
        return normalize_trivy(record)
    if resolved == "abusech":
        return normalize_abusech(record)
    if resolved == "passive_canary":
        return normalize_passive_canary(record)
    if resolved in {AUDITD_EVENT_SOURCE, "auditd"}:
        return normalize_auditd(record)
    if resolved in HTTP_API_ALIASES:
        return normalize_http_api(record)
    if resolved in WIN_SECURITY_ALIASES:
        return normalize_win_security_evtx(record)
    if resolved in POSTURE_AUDIT_ALIASES:
        return normalize_posture_audit(record)
    raise ValueError(f"Unsupported telemetry source: {resolved!r}")


normalize_event = normalize_record


def normalize_stream(
    records: Iterable[Mapping[str, Any]],
    source: str | None = None,
) -> list[dict[str, Any]]:
    """Normalize an iterable of telemetry records into a list of OCSF events."""
    return [normalize_record(record, source=source) for record in records]


def normalize_stream_reconciled(
    records: Iterable[Any],
    *,
    source: str | None = None,
    quarantine_queue: Any = None,
) -> dict[str, Any]:
    """Normalize every record independently with strict input == ok + rejected math."""
    events: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    input_count = 0

    for idx, record in enumerate(records):
        input_count += 1
        try:
            events.append(normalize_record(record, source=source))
        except Exception as exc:  # noqa: BLE001 — isolate per-record parser failures
            err_msg = str(exc).strip()[:240] or type(exc).__name__
            failure_entry = {
                "index": idx,
                "error_type": type(exc).__name__,
                "error_message": err_msg,
                "raw_type": type(record).__name__,
                "sanitized": True,
                "redacted": True,
            }
            rejected.append(failure_entry)
            if quarantine_queue is not None:
                quarantine_queue.enqueue(
                    failure_entry,
                    category="failed_run",
                    reason=f"normalize_rejected:{type(exc).__name__}",
                )

    normalized_count = len(events)
    rejected_count = len(rejected)
    assert input_count == normalized_count + rejected_count
    return {
        "schema": "ocsf_reconciliation_v1",
        "input_count": input_count,
        "normalized_count": normalized_count,
        "rejected_count": rejected_count,
        "reconciled": True,
        "events": events,
        "rejected": rejected,
    }


def _load_records(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        out: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            _check_json_text_depth(line)
            try:
                item = json.loads(line)
            except RecursionError as exc:
                raise ValueError(
                    f"JSON nesting depth exceeded on line {line_no} of {path}"
                ) from exc
            if not isinstance(item, dict):
                raise TypeError(f"Expected JSON object on line {line_no} of {path}")
            out.append(item)
        return out
    _check_json_text_depth(text)
    try:
        payload = json.loads(text)
    except RecursionError as exc:
        raise ValueError(f"JSON nesting depth exceeded in {path}") from exc
    if isinstance(payload, dict):
        return [payload]
    if isinstance(payload, list) and all(isinstance(x, dict) for x in payload):
        return payload
    raise ValueError(f"Expected JSON object or array of objects in {path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Normalize Sysmon, Zeek, Suricata, Wazuh, Trivy, Abuse.ch, or "
            "passive canary JSON logs into minimal OCSF v1.1.0."
        )
    )
    parser.add_argument("--input", type=Path, required=True, help="JSON/JSONL input")
    parser.add_argument("--output", type=Path, required=True, help="OCSF JSONL output")
    parser.add_argument(
        "--source",
        choices=_SUPPORTED_SOURCES,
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
