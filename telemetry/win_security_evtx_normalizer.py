"""Windows Security EVTX JSON/dict normalizer emitting canonical OCSF v1.1.0 events.

PROTOTYPE / LAB — pure Python stdlib.
Supports flat dicts, nested EVTX dicts (`Event.System` + `Event.EventData`,
`System` + `EventData`, or `winlog`), and JSON strings representing Windows
Security Event IDs: 4624, 4625, 4662, 4672, 4688, 4768, 4769, 4776, and 5136.
Carefully avoids misclassifying Sysmon records (Event IDs 1-29).
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

OCSF_VERSION = "1.1.0"
WIN_SECURITY_EVENT_SOURCE = "win_security_evtx"
WIN_SECURITY_ALIASES: frozenset[str] = frozenset(
    {"win_security_evtx", "windows_security"}
)
SUPPORTED_WIN_SECURITY_EVENT_IDS: frozenset[int] = frozenset(
    {4624, 4625, 4662, 4672, 4688, 4768, 4769, 4776, 5136}
)
DCSYNC_REPLICATION_GUIDS: frozenset[str] = frozenset(
    {
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        "89e95b76-444d-4c62-991a-0facbeda640c",
    }
)

MAX_JSON_DEPTH = 32
MAX_FIELD_LEN = 4096
MAX_EVTX_LINE_LEN = 65536

_GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_ZERO_STATUS_VALUES: frozenset[str] = frozenset({"0", "0x0", "0x00", "0x00000000"})


def _check_depth(node: Any, _depth: int = 0) -> None:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Windows Security EVTX JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        for val in node.values():
            _check_depth(val, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _check_depth(item, _depth + 1)


def _strict_int(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise TypeError(f"Expected int for {field!r} (bool rejected)")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 64:
            raise ValueError(f"Invalid integer string for {field!r}: {value!r}")
        try:
            return int(raw, 0) if raw.lower().startswith("0x") else int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {field!r}: {value!r}") from exc
    raise TypeError(f"Expected int for {field!r}, got {type(value).__name__}")


def _optional_int(value: Any, field: str) -> int | None:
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
        if len(raw) > 64:
            raise ValueError(f"Integer string too long for {field!r}")
        try:
            return int(raw, 0) if raw.lower().startswith("0x") else int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {field!r}: {value!r}") from exc
    raise TypeError(f"Expected int for {field!r}, got {type(value).__name__}")


def _optional_int_lenient(value: Any) -> int | None:
    try:
        return _optional_int(value, "optional")
    except (TypeError, ValueError):
        return None


def _parse_evtx_timestamp(value: Any) -> tuple[str, int]:
    if isinstance(value, Mapping):
        value = (
            value.get("SystemTime")
            or value.get("#text")
            or value.get("@SystemTime")
            or value.get("timestamp")
        )
    if value is None or value == "":
        raise ValueError("Windows Security EVTX timestamp is missing")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value)
        if not math.isfinite(epoch) or epoch < 0.0:
            raise ValueError(f"Invalid EVTX epoch timestamp: {value!r}")
        try:
            dt = datetime.fromtimestamp(epoch, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"Out-of-range EVTX timestamp: {value!r}") from exc
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 128:
            raise ValueError(f"Invalid EVTX timestamp string: {value!r}")
        try:
            epoch = float(raw)
        except ValueError:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            # Truncate Windows 100ns fractional precision (7 digits) to 6 digits.
            iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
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
                raise ValueError(f"Unsupported EVTX timestamp: {value!r}") from None
            dt = (
                dt_parsed.replace(tzinfo=UTC)
                if dt_parsed.tzinfo is None
                else dt_parsed.astimezone(UTC)
            )
        else:
            if not math.isfinite(epoch) or epoch < 0.0:
                raise ValueError(f"Invalid EVTX epoch timestamp: {value!r}")
            try:
                dt = datetime.fromtimestamp(epoch, tz=UTC)
            except (OverflowError, OSError, ValueError) as exc:
                raise ValueError(f"Out-of-range EVTX timestamp: {value!r}") from exc
    else:
        raise TypeError(f"Unsupported EVTX timestamp type: {type(value).__name__}")

    epoch_ms = round(dt.timestamp() * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms


def _clean_str(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, Mapping):
        if "#text" in value:
            value = value["#text"]
        else:
            return None
    if isinstance(value, (list, tuple)):
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text[:max_len]


def _raw_str(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, Mapping) and "#text" in value:
        value = value["#text"]
    if isinstance(value, (Mapping, list, tuple)):
        return None
    text = str(value)
    if not text.strip() or text.strip() == "-":
        return None
    return text[:max_len]


def _unwrap_event_sections(
    record: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Return (system_fields, event_data_fields, channel) without mutating input."""
    root = record.get("Event")
    container: Mapping[str, Any] = root if isinstance(root, Mapping) else record

    system: dict[str, Any] = {}
    raw_sys = container.get("System")
    if isinstance(raw_sys, Mapping):
        system.update(raw_sys)

    winlog = record.get("winlog")
    if isinstance(winlog, Mapping):
        for wk in ("event_id", "channel", "computer_name", "provider_name"):
            if wk in winlog and wk not in system:
                system[wk] = winlog[wk]

    data: dict[str, Any] = {}
    raw_ed = container.get("EventData")
    if isinstance(raw_ed, Mapping):
        data_items = raw_ed.get("Data")
        if isinstance(data_items, Sequence) and not isinstance(
            data_items, (str, bytes, bytearray)
        ):
            for entry in data_items:
                if isinstance(entry, Mapping):
                    name = entry.get("@Name") or entry.get("Name")
                    if isinstance(name, str) and name.strip():
                        data[name.strip()] = entry.get("#text", entry.get("Value"))
        else:
            for k, v in raw_ed.items():
                data[str(k)] = v
    elif isinstance(raw_ed, Sequence) and not isinstance(
        raw_ed, (str, bytes, bytearray)
    ):
        for entry in raw_ed:
            if isinstance(entry, Mapping):
                name = entry.get("@Name") or entry.get("Name")
                if isinstance(name, str) and name.strip():
                    data[name.strip()] = entry.get("#text", entry.get("Value"))

    if isinstance(winlog, Mapping) and isinstance(winlog.get("event_data"), Mapping):
        for k, v in winlog["event_data"].items():
            data.setdefault(str(k), v)

    # Merge flat top-level keys into data if not nested-only structural keys.
    for k, v in container.items():
        if k not in {"System", "EventData", "UserData", "winlog"}:
            data.setdefault(str(k), v)
    if container is not record:
        for k, v in record.items():
            if k not in {"Event", "winlog"}:
                data.setdefault(str(k), v)

    channel = (
        _clean_str(
            system.get("Channel")
            or system.get("channel")
            or data.get("Channel")
            or data.get("channel")
        )
        or "Security"
    )
    return system, data, channel


def _extract_event_id_raw(
    system: Mapping[str, Any],
    data: Mapping[str, Any],
) -> Any:
    for key in ("EventID", "event_id"):
        if key in system and system[key] is not None:
            val = system[key]
            if isinstance(val, Mapping) and "#text" in val:
                return val["#text"]
            return val
    for key in ("EventID", "event_id"):
        if key in data and data[key] is not None:
            val = data[key]
            if isinstance(val, Mapping) and "#text" in val:
                return val["#text"]
            return val
    return None


def _is_sysmon_channel(channel: str) -> bool:
    return "sysmon" in channel.lower()


def _is_security_channel(channel: str) -> bool:
    low = channel.strip().lower()
    return low == "security" or "security-auditing" in low or low.endswith("/security")


def is_win_security_evtx_record(record: Mapping[str, Any]) -> bool:
    """Detect Windows Security EVTX records without misclassifying Sysmon."""
    if not isinstance(record, Mapping):
        return False
    system, data, _channel = _unwrap_event_sections(record)
    explicit_channel = _clean_str(
        system.get("Channel")
        or system.get("channel")
        or record.get("Channel")
        or record.get("channel")
    )
    if explicit_channel and _is_sysmon_channel(explicit_channel):
        return False

    ev_src = str(record.get("event_source", "")).strip().lower()
    if ev_src in WIN_SECURITY_ALIASES:
        return True

    if explicit_channel and _is_security_channel(explicit_channel):
        return True

    raw_eid = _extract_event_id_raw(system, data)
    if raw_eid is None or isinstance(raw_eid, bool):
        return False
    try:
        eid = _strict_int(raw_eid, "EventID")
    except (TypeError, ValueError):
        return False
    return eid in SUPPORTED_WIN_SECURITY_EVENT_IDS


def _dedupe_entities(items: Iterable[tuple[str, Any]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for entity_type, raw_value in items:
        if raw_value is None:
            continue
        val = str(raw_value).strip()
        if not val or val == "-":
            continue
        key = (entity_type, val)
        if key not in seen:
            seen.add(key)
            out.append({"type": entity_type, "value": val})
    return out


def _format_user(user: str | None, domain: str | None) -> str | None:
    if not user:
        return None
    if domain and "\\" not in user and "@" not in user:
        return f"{domain}\\{user}"
    return user


def _is_nonzero_status(status_code: str | None) -> bool:
    if not status_code:
        return False
    return status_code.strip().lower() not in _ZERO_STATUS_VALUES


def _extract_dcsync_guids(properties: str | None) -> list[str]:
    if not properties:
        return []
    found: list[str] = []
    for match in _GUID_RE.finditer(properties):
        guid = match.group(0).lower()
        if guid in DCSYNC_REPLICATION_GUIDS and guid not in found:
            found.append(guid)
    return found


def _set_if(target: dict[str, Any], key: str, value: Any) -> None:
    if value is not None and value != "" and value != []:
        target[key] = value


def _normalize_mapping(record: Mapping[str, Any]) -> dict[str, Any]:
    _check_depth(record)
    system, data, channel = _unwrap_event_sections(record)
    if _is_sysmon_channel(channel):
        raise ValueError(
            f"Refusing Sysmon channel {channel!r} in win_security_evtx normalizer"
        )

    raw_eid = _extract_event_id_raw(system, data)
    if raw_eid is None:
        raise ValueError("Windows Security EVTX record missing EventID")
    event_id = _strict_int(raw_eid, "EventID")
    if event_id not in SUPPORTED_WIN_SECURITY_EVENT_IDS:
        raise ValueError(f"Unsupported Windows Security EventID: {event_id}")

    ts_raw = (
        system.get("TimeCreated")
        or system.get("SystemTime")
        or data.get("TimeCreated")
        or data.get("UtcTime")
        or record.get("timestamp")
        or record.get("time")
        or record.get("@timestamp")
    )
    time_iso, time_ms = _parse_evtx_timestamp(ts_raw)

    computer = _clean_str(
        system.get("Computer")
        or system.get("computer_name")
        or data.get("Computer")
        or data.get("Hostname")
        or record.get("host")
    )
    metadata: dict[str, Any] = {
        "product": "Windows Security",
        "event_source": WIN_SECURITY_EVENT_SOURCE,
        "event_code": f"win_security:{event_id}",
        "event_id": event_id,
        "channel": channel,
    }
    if record.get("sensor_id"):
        _set_if(metadata, "sensor_id", _clean_str(record["sensor_id"], max_len=128))

    device: dict[str, Any] = {"hostname": computer} if computer else {}
    actor: dict[str, Any] = {}
    process: dict[str, Any] = {}
    src_endpoint: dict[str, Any] = {}
    entities_raw: list[tuple[str, Any]] = [("host", computer)]

    class_uid = 3002
    class_name = "Authentication"
    category_uid = 3
    activity_id = 1
    severity_id = 1

    if event_id in {4624, 4625}:
        class_uid, class_name, category_uid, activity_id = (
            3002,
            "Authentication",
            3,
            1,
        )
        severity_id = 1 if event_id == 4624 else 2
        target_user = _clean_str(data.get("TargetUserName"))
        target_domain = _clean_str(data.get("TargetDomainName"))
        target_sid = _clean_str(data.get("TargetUserSid"))
        subject_user = _clean_str(data.get("SubjectUserName"))
        subject_domain = _clean_str(data.get("SubjectDomainName"))
        logon_type = _clean_str(data.get("LogonType"))
        auth_pkg = _clean_str(data.get("AuthenticationPackageName"))
        logon_proc = _clean_str(data.get("LogonProcessName"))
        workstation = _clean_str(data.get("WorkstationName"))
        ip_addr = _clean_str(data.get("IpAddress"))
        ip_port = _optional_int(data.get("IpPort"), "IpPort")
        proc_name = _clean_str(data.get("ProcessName"))
        elevated_token = _clean_str(data.get("ElevatedToken"))

        metadata["status"] = "success" if event_id == 4624 else "failure"
        _set_if(metadata, "target_user", target_user)
        _set_if(metadata, "target_domain", target_domain)
        _set_if(metadata, "target_user_sid", target_sid)
        _set_if(metadata, "subject_user", subject_user)
        _set_if(metadata, "subject_domain", subject_domain)
        _set_if(metadata, "logon_type", logon_type)
        _set_if(metadata, "auth_package", auth_pkg)
        _set_if(metadata, "logon_process", logon_proc)
        _set_if(metadata, "workstation", workstation)
        _set_if(metadata, "elevated_token", elevated_token)

        if event_id == 4625:
            _set_if(metadata, "status_code", _clean_str(data.get("Status")))
            _set_if(metadata, "sub_status", _clean_str(data.get("SubStatus")))
            _set_if(metadata, "failure_reason", _clean_str(data.get("FailureReason")))

        formatted_target = _format_user(target_user, target_domain)
        formatted_subject = _format_user(subject_user, subject_domain)
        if formatted_target:
            actor = {"user": {"name": formatted_target}}
            if target_sid:
                actor["user"]["uid"] = target_sid
        elif formatted_subject:
            actor = {"user": {"name": formatted_subject}}
        _set_if(src_endpoint, "ip", ip_addr)
        if ip_port is not None:
            src_endpoint["port"] = ip_port
        _set_if(src_endpoint, "hostname", workstation)
        if proc_name:
            process = {"name": proc_name}
        entities_raw.extend(
            [
                ("user", formatted_target),
                ("user", formatted_subject),
                ("ip", ip_addr),
                ("host", workstation),
                ("process", proc_name),
            ]
        )

    elif event_id == 4662:
        class_uid, class_name, category_uid, activity_id = (
            3006,
            "Entity Management",
            3,
            2,
        )
        subject_user = _clean_str(data.get("SubjectUserName"))
        subject_domain = _clean_str(data.get("SubjectDomainName"))
        subject_sid = _clean_str(data.get("SubjectUserSid"))
        obj_server = _clean_str(data.get("ObjectServer"))
        obj_type = _clean_str(data.get("ObjectType"))
        obj_name = _clean_str(data.get("ObjectName"))
        op_type = _clean_str(data.get("OperationType"))
        access_mask = _clean_str(data.get("AccessMask"))
        properties = _raw_str(data.get("Properties"))
        repl_guids = _extract_dcsync_guids(properties)

        _set_if(metadata, "subject_user", subject_user)
        _set_if(metadata, "subject_domain", subject_domain)
        _set_if(metadata, "subject_user_sid", subject_sid)
        _set_if(metadata, "object_server", obj_server)
        _set_if(metadata, "object_type", obj_type)
        _set_if(metadata, "object_name", obj_name)
        _set_if(metadata, "operation_type", op_type)
        _set_if(metadata, "access_mask", access_mask)
        _set_if(metadata, "properties", properties)
        metadata["replication_guids"] = repl_guids
        metadata["is_dcsync_guid"] = bool(repl_guids)

        formatted_subject = _format_user(subject_user, subject_domain)
        if formatted_subject:
            actor = {"user": {"name": formatted_subject}}
            if subject_sid:
                actor["user"]["uid"] = subject_sid
        entities_raw.extend(
            [
                ("user", formatted_subject),
                ("ad_object", obj_name),
                *[("guid", g) for g in repl_guids],
            ]
        )

    elif event_id == 4672:
        class_uid, class_name, category_uid, activity_id = (
            3005,
            "User Access Management",
            3,
            1,
        )
        severity_id = 2
        subject_user = _clean_str(data.get("SubjectUserName"))
        subject_domain = _clean_str(data.get("SubjectDomainName"))
        subject_sid = _clean_str(data.get("SubjectUserSid"))
        subject_logon_id = _clean_str(data.get("SubjectLogonId"))
        priv_raw = _raw_str(data.get("PrivilegeList"))
        privileges = priv_raw.split() if priv_raw else []

        _set_if(metadata, "subject_user", subject_user)
        _set_if(metadata, "subject_domain", subject_domain)
        _set_if(metadata, "subject_user_sid", subject_sid)
        _set_if(metadata, "subject_logon_id", subject_logon_id)
        _set_if(metadata, "privilege_list", priv_raw)
        if privileges:
            metadata["privileges"] = privileges

        formatted_subject = _format_user(subject_user, subject_domain)
        if formatted_subject:
            actor = {"user": {"name": formatted_subject}}
            if subject_sid:
                actor["user"]["uid"] = subject_sid
        entities_raw.append(("user", formatted_subject))

    elif event_id == 4688:
        class_uid, class_name, category_uid, activity_id = (
            1007,
            "Process Activity",
            1,
            1,
        )
        new_proc_name = _clean_str(data.get("NewProcessName"))
        new_pid = _optional_int(data.get("NewProcessId"), "NewProcessId")
        cmd_line = _raw_str(data.get("CommandLine"))
        parent_proc_name = _clean_str(data.get("ParentProcessName"))
        parent_pid = _optional_int(data.get("ProcessId"), "ProcessId")
        subject_user = _clean_str(data.get("SubjectUserName"))
        subject_domain = _clean_str(data.get("SubjectDomainName"))
        token_elev = _clean_str(data.get("TokenElevationType"))
        mandatory_label = _clean_str(data.get("MandatoryLabel"))

        _set_if(metadata, "subject_user", subject_user)
        _set_if(metadata, "subject_domain", subject_domain)
        _set_if(metadata, "token_elevation_type", token_elev)
        _set_if(metadata, "mandatory_label", mandatory_label)

        _set_if(process, "name", new_proc_name)
        if new_pid is not None:
            process["pid"] = new_pid
        _set_if(process, "cmd_line", cmd_line)
        if parent_proc_name or parent_pid is not None:
            parent_obj: dict[str, Any] = {}
            _set_if(parent_obj, "name", parent_proc_name)
            if parent_pid is not None:
                parent_obj["pid"] = parent_pid
            process["parent_process"] = parent_obj

        formatted_subject = _format_user(subject_user, subject_domain)
        if formatted_subject:
            actor = {"user": {"name": formatted_subject}}
        entities_raw.extend(
            [
                ("user", formatted_subject),
                ("process", new_proc_name),
                ("process", parent_proc_name),
            ]
        )

    elif event_id == 4768:
        class_uid, class_name, category_uid, activity_id = (
            3002,
            "Authentication",
            3,
            1,
        )
        target_user = _clean_str(data.get("TargetUserName"))
        target_domain = _clean_str(data.get("TargetDomainName"))
        target_sid = _clean_str(data.get("TargetSid"))
        service_name = _clean_str(data.get("ServiceName"))
        ticket_opts = _clean_str(data.get("TicketOptions"))
        status_code = _clean_str(data.get("Status"))
        ticket_enc = _clean_str(data.get("TicketEncryptionType"))
        pre_auth = _clean_str(data.get("PreAuthType"))
        pre_auth_int = _optional_int_lenient(pre_auth)
        ip_addr = _clean_str(data.get("IpAddress"))
        ip_port = _optional_int(data.get("IpPort"), "IpPort")

        _set_if(metadata, "target_user", target_user)
        _set_if(metadata, "target_domain", target_domain)
        _set_if(metadata, "target_sid", target_sid)
        _set_if(metadata, "service_name", service_name)
        _set_if(metadata, "ticket_options", ticket_opts)
        _set_if(metadata, "status_code", status_code)
        _set_if(metadata, "ticket_encryption_type", ticket_enc)
        _set_if(metadata, "pre_auth_type", pre_auth)
        if pre_auth_int is not None:
            metadata["pre_auth_type_int"] = pre_auth_int

        formatted_target = _format_user(target_user, target_domain)
        if formatted_target:
            actor = {"user": {"name": formatted_target}}
            if target_sid:
                actor["user"]["uid"] = target_sid
        _set_if(src_endpoint, "ip", ip_addr)
        if ip_port is not None:
            src_endpoint["port"] = ip_port
        entities_raw.extend(
            [
                ("user", formatted_target),
                ("service", service_name),
                ("ip", ip_addr),
            ]
        )

    elif event_id == 4769:
        class_uid, class_name, category_uid, activity_id = (
            3002,
            "Authentication",
            3,
            1,
        )
        target_user = _clean_str(data.get("TargetUserName"))
        target_domain = _clean_str(data.get("TargetDomainName"))
        service_name = _clean_str(data.get("ServiceName"))
        service_sid = _clean_str(data.get("ServiceSid"))
        ticket_opts = _clean_str(data.get("TicketOptions"))
        ticket_enc = _clean_str(data.get("TicketEncryptionType"))
        status_code = _clean_str(data.get("Status"))
        ip_addr = _clean_str(data.get("IpAddress"))
        ip_port = _optional_int(data.get("IpPort"), "IpPort")

        _set_if(metadata, "target_user", target_user)
        _set_if(metadata, "target_domain", target_domain)
        _set_if(metadata, "service_name", service_name)
        _set_if(metadata, "service_sid", service_sid)
        _set_if(metadata, "ticket_options", ticket_opts)
        _set_if(metadata, "ticket_encryption_type", ticket_enc)
        _set_if(metadata, "status_code", status_code)

        formatted_target = _format_user(target_user, target_domain)
        if formatted_target:
            actor = {"user": {"name": formatted_target}}
        _set_if(src_endpoint, "ip", ip_addr)
        if ip_port is not None:
            src_endpoint["port"] = ip_port
        entities_raw.extend(
            [
                ("user", formatted_target),
                ("service", service_name),
                ("ip", ip_addr),
            ]
        )

    elif event_id == 4776:
        class_uid, class_name, category_uid, activity_id = (
            3002,
            "Authentication",
            3,
            1,
        )
        auth_pkg = _clean_str(data.get("PackageName"))
        target_user = _clean_str(data.get("TargetUserName"))
        workstation = _clean_str(data.get("Workstation"))
        status_code = _clean_str(data.get("Status"))
        if _is_nonzero_status(status_code):
            severity_id = 2

        _set_if(metadata, "auth_package", auth_pkg)
        _set_if(metadata, "target_user", target_user)
        _set_if(metadata, "workstation", workstation)
        _set_if(metadata, "status_code", status_code)

        if target_user:
            actor = {"user": {"name": target_user}}
        _set_if(src_endpoint, "hostname", workstation)
        entities_raw.extend(
            [
                ("user", target_user),
                ("host", workstation),
            ]
        )

    elif event_id == 5136:
        class_uid, class_name, category_uid, activity_id = (
            3006,
            "Entity Management",
            3,
            3,
        )
        subject_user = _clean_str(data.get("SubjectUserName"))
        subject_domain = _clean_str(data.get("SubjectDomainName"))
        subject_sid = _clean_str(data.get("SubjectUserSid"))
        ds_name = _clean_str(data.get("DSName"))
        ds_type = _clean_str(data.get("DSType"))
        obj_dn = _clean_str(data.get("ObjectDN"))
        obj_guid = _clean_str(data.get("ObjectGUID"))
        obj_class = _clean_str(data.get("ObjectClass"))
        attr_name = _clean_str(data.get("AttributeLDAPDisplayName"))
        attr_val = _raw_str(data.get("AttributeValue"))
        op_type = _clean_str(data.get("OperationType"))

        _set_if(metadata, "subject_user", subject_user)
        _set_if(metadata, "subject_domain", subject_domain)
        _set_if(metadata, "subject_user_sid", subject_sid)
        _set_if(metadata, "ds_name", ds_name)
        _set_if(metadata, "ds_type", ds_type)
        _set_if(metadata, "object_dn", obj_dn)
        _set_if(metadata, "object_guid", obj_guid)
        _set_if(metadata, "object_class", obj_class)
        _set_if(metadata, "attribute_ldap_display_name", attr_name)
        _set_if(metadata, "attribute_value", attr_val)
        _set_if(metadata, "operation_type", op_type)

        formatted_subject = _format_user(subject_user, subject_domain)
        if formatted_subject:
            actor = {"user": {"name": formatted_subject}}
            if subject_sid:
                actor["user"]["uid"] = subject_sid
        entities_raw.extend(
            [
                ("user", formatted_subject),
                ("ad_object", obj_dn),
                ("guid", obj_guid),
            ]
        )

    return {
        "ocsf_version": OCSF_VERSION,
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "activity_id": activity_id,
        "severity_id": severity_id,
        "time": time_iso,
        "time_ms": time_ms,
        "raw_source": WIN_SECURITY_EVENT_SOURCE,
        "event_source": WIN_SECURITY_EVENT_SOURCE,
        "metadata": metadata,
        "device": device,
        "actor": actor,
        "process": process,
        "src_endpoint": src_endpoint,
        "dst_endpoint": {},
        "network": {},
        "file": {},
        "finding_info": {},
        "entities": _dedupe_entities(entities_raw),
    }


def normalize_win_security_evtx(record: Mapping[str, Any] | str) -> dict[str, Any]:
    """Normalize a Windows Security EVTX JSON string or dict into OCSF v1.1.0."""
    if isinstance(record, str):
        stripped = record.strip()
        if not stripped:
            raise ValueError("Empty Windows Security EVTX string record")
        if len(stripped) > MAX_EVTX_LINE_LEN:
            raise ValueError(
                f"Windows Security EVTX string exceeds max length {MAX_EVTX_LINE_LEN}"
            )
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid Windows Security EVTX JSON: {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise TypeError("Windows Security EVTX JSON must decode to an object")
        return _normalize_mapping(parsed)

    if isinstance(record, Mapping):
        return _normalize_mapping(record)

    raise TypeError(
        f"Expected mapping or str for win_security_evtx record, got {type(record).__name__}"
    )


def parse_win_security_evtx_safe(record: Any) -> dict[str, Any]:
    """Parse one Windows Security EVTX record safely without raising."""
    try:
        event = normalize_win_security_evtx(record)
        return {"ok": True, "dropped": False, "event": event}
    except Exception as exc:  # noqa: BLE001 — fail closed per record
        return {
            "ok": False,
            "dropped": True,
            "error_type": type(exc).__name__,
            "error": str(exc).strip()[:240] or type(exc).__name__,
        }


def normalize_win_security_evtx_stream(records: Iterable[Any]) -> dict[str, Any]:
    """Normalize a stream of EVTX records with exact reconciliation accounting."""
    events: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    input_count = 0
    for idx, rec in enumerate(records):
        input_count += 1
        res = parse_win_security_evtx_safe(rec)
        if res["ok"]:
            events.append(res["event"])
        else:
            dropped.append(
                {
                    "index": idx,
                    "error_type": res["error_type"],
                    "error": res["error"],
                }
            )
    assert input_count == len(events) + len(dropped)
    return {
        "schema": "win_security_evtx_reconciliation_v1",
        "event_source": WIN_SECURITY_EVENT_SOURCE,
        "input_count": input_count,
        "normalized_count": len(events),
        "dropped_count": len(dropped),
        "reconciled": True,
        "events": events,
        "dropped": dropped,
    }
