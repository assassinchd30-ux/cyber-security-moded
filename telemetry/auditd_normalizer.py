"""Linux `auditd` raw-log parser, multi-line correlator, and OCSF v1.1.0 normalizer.

PROTOTYPE / LAB — pure Python stdlib.
Supports standard Linux `auditd` record types (`SYSCALL`, `EXECVE`, `PROCTITLE`,
`USER_AUTH`, `USER_CMD`, `PATH`, `SOCKADDR`, `SERVICE_START`, `SERVICE_STOP`),
bounded hex decoding (`proctitle=`, `a0=`/`a1=`, `cmd=`, `saddr=`), multi-line
correlation by `audit(<epoch>.<ms>:<serial>)`, and fail-closed handling of
malformed, truncated, or adversarial lines.
"""

from __future__ import annotations

import ipaddress
import math
import re
import struct
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

OCSF_VERSION = "1.1.0"
AUDITD_EVENT_SOURCE = "linux_auditd"
SUPPORTED_AUDITD_TYPES: frozenset[str] = frozenset(
    {
        "SYSCALL",
        "EXECVE",
        "PROCTITLE",
        "USER_AUTH",
        "USER_CMD",
        "PATH",
        "SOCKADDR",
        "SERVICE_START",
        "SERVICE_STOP",
    }
)
MAX_AUDITD_LINE_LEN = 65536
MAX_DECODED_ARG_BYTES = 4096
MAX_EXECVE_ARGS = 128

_LINE_HEADER_RE = re.compile(
    r"^(?:node=(?P<node>\S+)\s+)?"
    r"type=(?P<type>[A-Z0-9_]+)\s+"
    r"msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*"
    r"(?P<body>.*)$"
)
_KV_RE = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_.-]*)=(?:"([^"]*)"|'([^']*)'|(\S*))"""
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_EXECVE_ARG_RE = re.compile(r"^a(\d+)$")
_PRIMARY_PRIORITY: tuple[str, ...] = (
    "SYSCALL",
    "USER_AUTH",
    "USER_CMD",
    "SERVICE_START",
    "SERVICE_STOP",
    "EXECVE",
    "PROCTITLE",
    "PATH",
    "SOCKADDR",
)
_SYSCALL_UNMAP_MSG_KEYS: tuple[str, ...] = (
    "acct",
    "cmd",
    "cwd",
    "exe",
    "unit",
    "addr",
    "hostname",
    "terminal",
    "res",
    "op",
)


def _epoch_str_to_utc(epoch_str: str) -> tuple[str, int, float]:
    epoch = float(epoch_str)
    if not math.isfinite(epoch) or epoch < 0.0:
        raise ValueError(f"Invalid auditd epoch timestamp: {epoch_str!r}")
    try:
        dt = datetime.fromtimestamp(epoch, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"Out-of-range auditd timestamp: {epoch_str!r}") from exc
    epoch_ms = round(epoch * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms, epoch


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw == "-":
            return None
        try:
            return int(raw)
        except ValueError:
            return None
    return None


def _clean_field(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped or stripped in {"(null)", "?", "-"}:
        return None
    return stripped


def _dedupe_entities(items: Iterable[tuple[str, Any]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for entity_type, raw_value in items:
        if raw_value is None:
            continue
        val = str(raw_value).strip()
        if not val or val in {"(null)", "?", "-"}:
            continue
        key = (entity_type, val)
        if key not in seen:
            seen.add(key)
            out.append({"type": entity_type, "value": val})
    return out


def decode_auditd_hex(
    raw: str,
    *,
    max_bytes: int = MAX_DECODED_ARG_BYTES,
    is_proctitle: bool = False,
) -> str:
    """Safely decode bounded auditd hex strings (UTF-8 errors='replace')."""
    if not isinstance(raw, str):
        return ""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a strict int >= 1")
    stripped = raw.strip()
    if not stripped:
        return ""
    # Truncate hex input BEFORE decoding to cap memory allocation.
    max_hex_chars = max_bytes * 2
    capped = stripped[:max_hex_chars]
    if len(capped) % 2 == 1:
        capped = capped[:-1]
    if not capped or not _HEX_RE.fullmatch(capped):
        fallback = stripped[:max_bytes]
        return fallback.replace("\x00", " ").strip() if is_proctitle else fallback
    try:
        decoded = bytes.fromhex(capped).decode("utf-8", errors="replace")
    except ValueError:
        return stripped[:max_bytes]
    if is_proctitle or "\x00" in decoded:
        decoded = decoded.replace("\x00", " ")
    return " ".join(decoded.split()) if is_proctitle else decoded


def decode_auditd_saddr(saddr_hex: str) -> dict[str, Any]:
    """Safely decode Linux auditd SOCKADDR hex into family/ip/port/path."""
    if not isinstance(saddr_hex, str):
        return {}
    capped = saddr_hex.strip()[: MAX_DECODED_ARG_BYTES * 2]
    if len(capped) < 4 or len(capped) % 2 == 1 or not _HEX_RE.fullmatch(capped):
        return {}
    try:
        raw = bytes.fromhex(capped)
    except ValueError:
        return {}
    family = struct.unpack_from("<H", raw, 0)[0]
    if family == 2 and len(raw) >= 8:  # AF_INET
        port = struct.unpack_from(">H", raw, 2)[0]
        ip = str(ipaddress.IPv4Address(raw[4:8]))
        return {"family": "AF_INET", "ip": ip, "port": port}
    if family == 10 and len(raw) >= 24:  # AF_INET6
        port = struct.unpack_from(">H", raw, 2)[0]
        ip = str(ipaddress.IPv6Address(raw[8:24]))
        return {"family": "AF_INET6", "ip": ip, "port": port}
    if family == 1 and len(raw) > 2:  # AF_UNIX
        path_bytes = raw[2:].split(b"\x00", 1)[0]
        path = path_bytes.decode("utf-8", errors="replace").strip()
        return {"family": "AF_UNIX", "path": path} if path else {"family": "AF_UNIX"}
    return {}


def _tokenize_kv_pairs(text: str) -> list[tuple[str, str, bool]]:
    pairs: list[tuple[str, str, bool]] = []
    for match in _KV_RE.finditer(text):
        key = match.group(1)
        if match.group(2) is not None:
            pairs.append((key, match.group(2), True))
        elif match.group(3) is not None:
            pairs.append((key, match.group(3), True))
        else:
            pairs.append((key, match.group(4) or "", False))
    return pairs


def _maybe_decode_field(key: str, value: str, quoted: bool) -> str:
    if quoted:
        return value[:MAX_DECODED_ARG_BYTES]
    low = key.lower()
    if low == "proctitle":
        return decode_auditd_hex(value, is_proctitle=True)
    if (
        (low == "cmd" or _EXECVE_ARG_RE.fullmatch(low))
        and len(value) >= 2
        and len(value) % 2 == 0
        and _HEX_RE.fullmatch(value[: MAX_DECODED_ARG_BYTES * 2])
    ):
        return decode_auditd_hex(value)
    return value[:MAX_DECODED_ARG_BYTES]


def _extract_embedded_msg_fields(msg_text: str) -> dict[str, str]:
    sub: dict[str, str] = {}
    for k, v, quoted in _tokenize_kv_pairs(msg_text):
        kl = k.lower()
        decoded = _maybe_decode_field(kl, v, quoted)
        if kl in _SYSCALL_UNMAP_MSG_KEYS or kl not in sub:
            sub[kl] = decoded
    return sub


def parse_auditd_line_safe(line: Any) -> dict[str, Any]:
    """Parse one raw Linux auditd line without raising unhandled exceptions."""
    if not isinstance(line, str):
        return {
            "ok": False,
            "dropped": True,
            "error": f"expected str line, got {type(line).__name__}",
        }
    if not line.strip():
        return {"ok": False, "dropped": True, "error": "empty auditd line"}
    if len(line) > MAX_AUDITD_LINE_LEN:
        return {
            "ok": False,
            "dropped": True,
            "error": f"auditd line exceeds max length {MAX_AUDITD_LINE_LEN}",
        }
    try:
        stripped = line.strip()
        match = _LINE_HEADER_RE.match(stripped)
        if match is None:
            return {
                "ok": False,
                "dropped": True,
                "error": "malformed auditd header (missing type/msg=audit)",
            }
        rec_type = match.group("type").upper()
        if rec_type not in SUPPORTED_AUDITD_TYPES:
            return {
                "ok": False,
                "dropped": True,
                "record_type": rec_type,
                "error": f"unsupported auditd record type {rec_type!r}",
            }
        epoch_str = match.group("epoch")
        serial = match.group("serial")
        node = _clean_field(match.group("node"))
        body = match.group("body")
        iso_utc, time_ms, epoch_f = _epoch_str_to_utc(epoch_str)

        fields: dict[str, str] = {}
        msg_subfields: dict[str, str] = {}
        execve_args: dict[int, str] = {}
        raw_saddr: str | None = None

        for key, value, quoted in _tokenize_kv_pairs(body):
            kl = key.lower()
            if kl == "msg" and quoted:
                msg_subfields = _extract_embedded_msg_fields(value)
                continue
            if kl == "saddr" and not quoted:
                raw_saddr = value[: MAX_DECODED_ARG_BYTES * 2]
                fields[kl] = raw_saddr
                continue
            arg_match = _EXECVE_ARG_RE.fullmatch(kl)
            if rec_type == "EXECVE" and arg_match is not None:
                arg_idx = int(arg_match.group(1))
                if arg_idx < MAX_EXECVE_ARGS:
                    execve_args[arg_idx] = _maybe_decode_field(kl, value, quoted)
                continue
            fields[kl] = _maybe_decode_field(kl, value, quoted)

        if not fields and not msg_subfields and not execve_args:
            return {
                "ok": False,
                "dropped": True,
                "record_type": rec_type,
                "error": "truncated auditd record (no key=value fields)",
            }

        saddr_decoded = decode_auditd_saddr(raw_saddr) if raw_saddr else {}
        ordered_args = [execve_args[i] for i in sorted(execve_args)]
        return {
            "ok": True,
            "dropped": False,
            "record_type": rec_type,
            "node": node,
            "epoch_str": epoch_str,
            "epoch": epoch_f,
            "serial": serial,
            "group_key": (epoch_str, serial),
            "time": iso_utc,
            "time_ms": time_ms,
            "fields": fields,
            "msg_fields": msg_subfields,
            "execve_args": ordered_args,
            "saddr": saddr_decoded,
        }
    except Exception as exc:  # noqa: BLE001 — fail closed per line
        return {
            "ok": False,
            "dropped": True,
            "error": f"{type(exc).__name__}: {str(exc)[:180]}",
        }


def _select_primary(parsed_records: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    rank = {rtype: idx for idx, rtype in enumerate(_PRIMARY_PRIORITY)}
    return min(
        parsed_records,
        key=lambda rec: rank.get(str(rec.get("record_type", "")), len(rank)),
    )


def _class_for_type(primary_type: str) -> tuple[int, str, int, int]:
    if primary_type == "USER_AUTH":
        return 3002, "Authentication", 3, 1
    if primary_type == "PATH":
        return 1001, "File System Activity", 1, 1
    if primary_type == "SOCKADDR":
        return 4001, "Network Activity", 4, 1
    if primary_type == "SERVICE_STOP":
        return 1007, "Process Activity", 1, 2
    return 1007, "Process Activity", 1, 1


def normalize_auditd_group(
    parsed_records: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Merge correlated auditd records sharing audit(epoch:serial) into one OCSF event."""
    if not parsed_records:
        raise ValueError("Cannot normalize empty auditd record group")
    primary = _select_primary(parsed_records)
    primary_type = str(primary["record_type"])
    class_uid, class_name, category_uid, activity_id = _class_for_type(primary_type)

    correlated_types: list[str] = []
    node: str | None = None
    merged_fields: dict[str, str] = {}
    msg_fields: dict[str, str] = {}
    execve_args: list[str] = []
    proctitle: str | None = None
    path_candidates: list[tuple[int, str]] = []
    saddr: dict[str, Any] = {}

    for rec in parsed_records:
        rtype = str(rec.get("record_type", ""))
        if rtype and rtype not in correlated_types:
            correlated_types.append(rtype)
        if node is None and rec.get("node"):
            node = str(rec["node"])
        r_fields = rec.get("fields", {})
        r_msg = rec.get("msg_fields", {})
        if isinstance(r_fields, Mapping):
            for k, v in r_fields.items():
                if k == "proctitle" and v:
                    proctitle = str(v)
                if k not in merged_fields or rtype == primary_type:
                    merged_fields[k] = str(v)
        if isinstance(r_msg, Mapping):
            for k, v in r_msg.items():
                if k not in msg_fields or rtype == primary_type:
                    msg_fields[k] = str(v)
        if rtype == "EXECVE" and rec.get("execve_args"):
            execve_args = [str(a) for a in rec["execve_args"]]
        if rtype == "PATH" and isinstance(r_fields, Mapping):
            name = _clean_field(r_fields.get("name"))
            if name:
                nametype = str(r_fields.get("nametype", "")).upper()
                prio = 1 if nametype == "PARENT" else 0
                path_candidates.append((prio, name))
        if rtype == "SOCKADDR" and rec.get("saddr"):
            saddr = dict(rec["saddr"])

    success_raw = _clean_field(
        merged_fields.get("success") or msg_fields.get("res")
    )
    success_norm: str | None = None
    severity_id = 1
    if success_raw is not None:
        sl = success_raw.lower()
        if sl in {"yes", "success", "succeeded", "true", "0"}:
            success_norm = "success"
        elif sl in {"no", "failed", "failure", "false"}:
            success_norm = "failed"
            severity_id = 3 if primary_type == "USER_AUTH" else 2
        else:
            success_norm = sl

    exit_code = _safe_int(merged_fields.get("exit"))
    pid = _safe_int(merged_fields.get("pid"))
    ppid = _safe_int(merged_fields.get("ppid"))
    uid = _safe_int(merged_fields.get("uid"))
    euid = _safe_int(merged_fields.get("euid"))
    auid = _safe_int(merged_fields.get("auid"))

    exe = _clean_field(merged_fields.get("exe") or msg_fields.get("exe"))
    comm = _clean_field(merged_fields.get("comm"))
    unit = _clean_field(msg_fields.get("unit") or merged_fields.get("unit"))
    actor_name = _clean_field(
        msg_fields.get("acct")
        or merged_fields.get("acct")
        or merged_fields.get("uid_name")
        or (str(uid) if uid is not None else None)
    )
    cmd_line = (
        " ".join(execve_args).strip()
        if execve_args
        else _clean_field(msg_fields.get("cmd") or merged_fields.get("cmd"))
        or _clean_field(proctitle)
    )
    if cmd_line:
        cmd_line = cmd_line[:MAX_DECODED_ARG_BYTES]

    file_path: str | None = None
    if path_candidates:
        path_candidates.sort(key=lambda item: item[0])
        file_path = path_candidates[0][1]
    elif saddr.get("family") == "AF_UNIX" and saddr.get("path"):
        file_path = str(saddr["path"])

    hostname = node or _clean_field(msg_fields.get("hostname"))
    dst_ip: str | None = None
    dst_port: int | None = None
    if saddr.get("family") in {"AF_INET", "AF_INET6"}:
        dst_ip = str(saddr["ip"])
        dst_port = int(saddr["port"])
    elif _clean_field(msg_fields.get("addr")):
        dst_ip = _clean_field(msg_fields.get("addr"))

    metadata: dict[str, Any] = {
        "product": "Linux auditd",
        "event_source": AUDITD_EVENT_SOURCE,
        "event_code": f"auditd:{primary_type}",
        "audit_serial": str(primary["serial"]),
        "correlated_types": correlated_types,
    }
    if merged_fields.get("syscall"):
        metadata["syscall"] = merged_fields["syscall"]
    if merged_fields.get("arch"):
        metadata["arch"] = merged_fields["arch"]
    key_tag = _clean_field(merged_fields.get("key"))
    if key_tag:
        metadata["key"] = key_tag
    if success_norm is not None:
        metadata["success"] = success_norm
    if exit_code is not None:
        metadata["exit_code"] = exit_code
    if unit is not None:
        metadata["unit"] = unit
    if msg_fields.get("op"):
        metadata["op"] = msg_fields["op"]
    if msg_fields.get("terminal"):
        metadata["terminal"] = msg_fields["terminal"]

    actor: dict[str, Any] = {}
    user_obj: dict[str, Any] = {}
    if actor_name is not None:
        user_obj["name"] = actor_name
    if uid is not None:
        user_obj["uid"] = uid
    if euid is not None:
        user_obj["euid"] = euid
    if auid is not None:
        user_obj["auid"] = auid
    if user_obj:
        actor["user"] = user_obj

    process: dict[str, Any] = {}
    if exe:
        process["name"] = exe
    elif comm:
        process["name"] = comm
    if comm:
        process["comm"] = comm
    if pid is not None:
        process["pid"] = pid
    if ppid is not None:
        process["ppid"] = ppid
        process["parent_process"] = {"pid": ppid}
    if cmd_line:
        process["cmd_line"] = cmd_line

    dst_endpoint: dict[str, Any] = {}
    if dst_ip:
        dst_endpoint["ip"] = dst_ip
    if dst_port is not None:
        dst_endpoint["port"] = dst_port

    finding_info: dict[str, Any] = {}
    if primary_type in {"USER_AUTH", "SERVICE_START", "SERVICE_STOP"} or key_tag:
        title_parts = [f"auditd {primary_type}"]
        if unit:
            title_parts.append(unit)
        elif key_tag:
            title_parts.append(f"key={key_tag}")
        finding_info = {
            "uid": f"auditd:{primary['epoch_str']}:{primary['serial']}",
            "title": " ".join(title_parts),
            "category": primary_type.lower(),
        }

    file_obj = {"path": file_path} if file_path else {}
    device_obj = {"hostname": hostname} if hostname else {}
    network_obj = {"family": saddr["family"]} if saddr.get("family") else {}

    entities = _dedupe_entities(
        [
            ("host", hostname),
            ("user", actor_name),
            ("process", exe or comm),
            ("file", file_path),
            ("ip", dst_ip),
            ("service", unit),
        ]
    )

    return {
        "ocsf_version": OCSF_VERSION,
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "activity_id": activity_id,
        "severity_id": severity_id,
        "time": str(primary["time"]),
        "time_ms": int(primary["time_ms"]),
        "raw_source": AUDITD_EVENT_SOURCE,
        "event_source": AUDITD_EVENT_SOURCE,
        "metadata": metadata,
        "device": device_obj,
        "actor": actor,
        "process": process,
        "src_endpoint": {},
        "dst_endpoint": dst_endpoint,
        "network": network_obj,
        "file": file_obj,
        "finding_info": finding_info,
        "entities": entities,
    }


def correlate_auditd_lines(lines: Iterable[Any]) -> dict[str, Any]:
    """Parse and group raw auditd lines by audit(epoch:serial), never raising."""
    groups: OrderedDict[tuple[str, str], list[dict[str, Any]]] = OrderedDict()
    dropped: list[dict[str, Any]] = []
    input_lines = 0
    matched_lines = 0

    for idx, line in enumerate(lines):
        input_lines += 1
        parsed = parse_auditd_line_safe(line)
        if not parsed.get("ok"):
            dropped.append(
                {
                    "index": idx,
                    "error": parsed.get("error", "parse_error"),
                    "record_type": parsed.get("record_type"),
                }
            )
            continue
        matched_lines += 1
        key = parsed["group_key"]
        groups.setdefault(key, []).append(parsed)

    events = [normalize_auditd_group(recs) for recs in groups.values()]
    assert input_lines == matched_lines + len(dropped)
    return {
        "schema": "auditd_correlation_v1",
        "event_source": AUDITD_EVENT_SOURCE,
        "input_lines": input_lines,
        "matched_lines": matched_lines,
        "dropped_count": len(dropped),
        "reconciled": True,
        "events": events,
        "dropped": dropped,
    }


normalize_auditd_lines = correlate_auditd_lines


def normalize_auditd(record: Mapping[str, Any] | str) -> dict[str, Any]:
    """Normalize a single auditd line, correlated line bundle, or mapping to OCSF."""
    if isinstance(record, str):
        parsed = parse_auditd_line_safe(record)
        if not parsed.get("ok"):
            raise ValueError(str(parsed.get("error", "Invalid auditd line")))
        return normalize_auditd_group([parsed])

    if not isinstance(record, Mapping):
        raise TypeError(
            f"Expected str or mapping for linux_auditd record, "
            f"got {type(record).__name__}"
        )

    raw_lines = record.get("lines")
    if isinstance(raw_lines, Sequence) and not isinstance(
        raw_lines, (str, bytes, bytearray)
    ):
        corr = correlate_auditd_lines(raw_lines)
        if not corr["events"]:
            first_err = (
                corr["dropped"][0]["error"] if corr["dropped"] else "no valid lines"
            )
            raise ValueError(f"All auditd lines rejected: {first_err}")
        if len(corr["events"]) > 1:
            raise ValueError(
                "Expected single correlated audit(ts:serial) group in 'lines'; "
                "use normalize_auditd_lines() for multi-event streams"
            )
        return corr["events"][0]

    for key in ("raw_line", "auditd_line", "line"):
        raw = record.get(key)
        if isinstance(raw, str):
            parsed = parse_auditd_line_safe(raw)
            if not parsed.get("ok"):
                raise ValueError(str(parsed.get("error", "Invalid auditd line")))
            event = normalize_auditd_group([parsed])
            if record.get("sensor_id"):
                event["metadata"]["sensor_id"] = str(record["sensor_id"])
            if record.get("hostname") and not event["device"].get("hostname"):
                event["device"] = {"hostname": str(record["hostname"])}
            return event

    # Support pre-parsed auditd dict with `type` + `msg` (containing `audit(...)`).
    raw_type = record.get("type")
    raw_msg = record.get("msg")
    if isinstance(raw_type, str) and isinstance(raw_msg, str):
        synth = f"type={raw_type.strip().upper()} msg={raw_msg.strip()}"
        parsed = parse_auditd_line_safe(synth)
        if parsed.get("ok"):
            return normalize_auditd_group([parsed])
        raise ValueError(str(parsed.get("error", "Invalid auditd mapping")))

    raise ValueError(
        "linux_auditd mapping requires 'raw_line', 'auditd_line', 'line', 'lines', "
        "or ('type', 'msg')"
    )
