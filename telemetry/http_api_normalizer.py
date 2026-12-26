"""HTTP/WAF/API access-log normalizer emitting canonical OCSF v1.1.0 events.

PROTOTYPE / LAB — pure Python stdlib.
Supports structured HTTP/WAF/API mappings, JSON access-log lines, and
Apache/Nginx Common/Combined Log Format (CLF) lines. Preserves raw ordered
header pairs (`http_raw_headers`) so duplicate `Content-Length` or conflicting
`Transfer-Encoding` headers remain visible to `L3AppSecGuard`.
"""

from __future__ import annotations

import json
import math
import re
import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

OCSF_VERSION = "1.1.0"
HTTP_API_EVENT_SOURCE = "http_api"
HTTP_API_ALIASES: frozenset[str] = frozenset({"http_api", "waf_http"})

MAX_HTTP_LINE_LEN = 65536
MAX_URL_CHARS = 8192
MAX_BODY_SNIPPET_CHARS = 4096
MAX_HEADER_COUNT = 128
MAX_HEADER_VALUE_CHARS = 2048
MAX_JSON_DEPTH = 32

# Linear-time anchored Apache/Nginx Common or Combined Log Format regex.
_CLF_RE = re.compile(
    r"^(?P<client_ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+"
    r"\[(?P<time>[^\]]{1,64})\]\s+"
    r'"(?P<method>[A-Za-z]{1,16})\s+(?P<uri>\S{1,8192})\s+'
    r'(?P<proto>HTTP/\d\.\d)"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\S+)"
    r'(?:\s+"(?P<referer>[^"]{0,2048})"\s+"(?P<ua>[^"]{0,2048})")?$'
)


def is_clf_access_log_line(line: str) -> bool:
    """Return True if line matches bounded Common/Combined HTTP access log format."""
    if not isinstance(line, str):
        return False
    stripped = line.strip()
    if not stripped or len(stripped) > MAX_HTTP_LINE_LEN:
        return False
    return _CLF_RE.match(stripped) is not None


def _check_depth(node: Any, _depth: int = 0) -> None:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("HTTP/API JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        for val in node.values():
            _check_depth(val, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _check_depth(item, _depth + 1)


def _parse_http_timestamp(value: Any) -> tuple[str, int]:
    if value is None or value == "":
        raise ValueError("HTTP/API timestamp is missing")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value)
        if not math.isfinite(epoch) or epoch < 0.0:
            raise ValueError(f"Invalid HTTP/API epoch timestamp: {value!r}")
        dt = datetime.fromtimestamp(epoch, tz=UTC)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 128:
            raise ValueError(f"Invalid HTTP/API timestamp string: {value!r}")
        try:
            epoch = float(raw)
        except ValueError:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt_parsed: datetime | None = None
            try:
                dt_parsed = datetime.fromisoformat(iso)
            except ValueError:
                for fmt in (
                    "%d/%b/%Y:%H:%M:%S %z",
                    "%Y-%m-%d %H:%M:%S.%f",
                    "%Y-%m-%d %H:%M:%S",
                ):
                    try:
                        dt_parsed = datetime.strptime(raw, fmt)
                        break
                    except ValueError:
                        continue
            if dt_parsed is None:
                raise ValueError(f"Unsupported HTTP/API timestamp: {value!r}") from None
            dt = (
                dt_parsed.replace(tzinfo=UTC)
                if dt_parsed.tzinfo is None
                else dt_parsed.astimezone(UTC)
            )
        else:
            if not math.isfinite(epoch) or epoch < 0.0:
                raise ValueError(f"Invalid HTTP/API epoch timestamp: {value!r}")
            dt = datetime.fromtimestamp(epoch, tz=UTC)
    else:
        raise TypeError(f"Unsupported HTTP/API timestamp type: {type(value).__name__}")

    epoch_ms = round(dt.timestamp() * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms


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


def _normalize_headers(
    headers_raw: Any,
    raw_headers_list: Any,
) -> tuple[dict[str, Any], list[list[str]]]:
    normalized: dict[str, Any] = {}
    ordered_pairs: list[list[str]] = []

    def _add_pair(name_raw: Any, val_raw: Any) -> None:
        if len(ordered_pairs) >= MAX_HEADER_COUNT:
            return
        name = str(name_raw).strip()
        if not name or len(name) > 128:
            return
        val = str(val_raw)[:MAX_HEADER_VALUE_CHARS]
        low = name.lower()
        ordered_pairs.append([name, val])
        if low in normalized:
            existing = normalized[low]
            if isinstance(existing, list):
                existing.append(val)
            else:
                normalized[low] = [existing, val]
        else:
            normalized[low] = val

    if isinstance(raw_headers_list, Sequence) and not isinstance(
        raw_headers_list, (str, bytes, bytearray)
    ):
        for item in raw_headers_list:
            if isinstance(item, str) and ":" in item:
                hname, hval = item.split(":", 1)
                _add_pair(hname, hval.lstrip(" \t"))
            elif (
                isinstance(item, Sequence)
                and not isinstance(item, (str, bytes, bytearray))
                and len(item) == 2
            ):
                _add_pair(item[0], item[1])

    if isinstance(headers_raw, Mapping):
        for name_k, val_v in headers_raw.items():
            if isinstance(val_v, Sequence) and not isinstance(
                val_v, (str, bytes, bytearray)
            ):
                for sub_v in val_v:
                    _add_pair(name_k, sub_v)
            else:
                _add_pair(name_k, val_v)

    return normalized, ordered_pairs


def _split_url_fields(
    raw_url: str,
    explicit_path: Any = None,
    explicit_query: Any = None,
) -> tuple[str, str, str]:
    capped_url = raw_url[:MAX_URL_CHARS]
    parsed = urllib.parse.urlsplit(capped_url)
    path = (
        str(explicit_path)[:MAX_URL_CHARS]
        if isinstance(explicit_path, str) and explicit_path
        else parsed.path or capped_url.split("?", 1)[0]
    )
    query = (
        str(explicit_query)[:MAX_URL_CHARS].lstrip("?")
        if isinstance(explicit_query, str) and explicit_query
        else parsed.query
    )
    if not capped_url:
        capped_url = f"{path}?{query}" if query else path
    return capped_url[:MAX_URL_CHARS], path[:MAX_URL_CHARS], query[:MAX_URL_CHARS]


def _normalize_body_snippet(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body[:MAX_BODY_SNIPPET_CHARS]
    if isinstance(body, (Mapping, list)):
        try:
            dumped = json.dumps(body, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError):
            return str(body)[:MAX_BODY_SNIPPET_CHARS]
        return dumped[:MAX_BODY_SNIPPET_CHARS]
    return str(body)[:MAX_BODY_SNIPPET_CHARS]


def _parse_status_code(value: Any) -> int | None:
    if value is None or value == "" or value == "-":
        return None
    if isinstance(value, bool):
        raise TypeError("status_code must be an int (bool rejected)")
    code = int(value)
    if not 100 <= code <= 599:
        raise ValueError(f"HTTP status_code out of range 100..599: {code}")
    return code


def _normalize_mapping(record: Mapping[str, Any]) -> dict[str, Any]:
    _check_depth(record)
    for line_key in ("access_log", "clf_line"):
        raw_clf = record.get(line_key)
        if isinstance(raw_clf, str):
            event = _normalize_clf_line(raw_clf)
            if record.get("sensor_id"):
                event["metadata"]["sensor_id"] = str(record["sensor_id"])
            return event

    ts_raw = (
        record.get("timestamp")
        or record.get("time")
        or record.get("@timestamp")
        or record.get("ts")
    )
    time_iso, time_ms = _parse_http_timestamp(ts_raw)

    method_raw = (
        record.get("method")
        or record.get("http_method")
        or record.get("request_method")
        or "GET"
    )
    if not isinstance(method_raw, str) or not method_raw.strip():
        raise ValueError("HTTP/API record requires non-empty method")
    method = method_raw.strip().upper()[:16]

    raw_url_val = record.get("url") or record.get("uri") or record.get("http_uri") or ""
    if not isinstance(raw_url_val, str):
        raise TypeError("HTTP/API url/uri must be a string")
    if len(raw_url_val) > MAX_HTTP_LINE_LEN:
        raise ValueError(f"HTTP/API URL exceeds max length {MAX_HTTP_LINE_LEN}")
    raw_url, path, query = _split_url_fields(
        raw_url_val,
        explicit_path=record.get("path"),
        explicit_query=record.get("query") or record.get("query_string"),
    )
    if not raw_url and not path:
        raise ValueError("HTTP/API record requires url, uri, or path")

    status_code = _parse_status_code(
        record.get("status_code", record.get("status"))
    )
    headers_norm, raw_headers = _normalize_headers(
        record.get("headers"), record.get("raw_headers")
    )
    body_raw = record.get("body", record.get("body_snippet", record.get("request_body")))
    if isinstance(body_raw, str) and len(body_raw) > MAX_HTTP_LINE_LEN:
        raise ValueError(f"HTTP/API body exceeds max length {MAX_HTTP_LINE_LEN}")
    body_snippet = _normalize_body_snippet(body_raw)

    client_ip = (
        record.get("client_ip")
        or record.get("src_ip")
        or record.get("remote_addr")
        or record.get("ip")
    )
    host = record.get("host")
    if not host and isinstance(headers_norm.get("host"), str):
        host = headers_norm["host"]
    user_agent = record.get("user_agent") or record.get("http_user_agent")
    if not user_agent:
        ua_hdr = headers_norm.get("user-agent")
        user_agent = ua_hdr[0] if isinstance(ua_hdr, list) and ua_hdr else ua_hdr
    if user_agent is not None:
        user_agent = str(user_agent)[:MAX_HEADER_VALUE_CHARS]

    user = record.get("user") or record.get("username")
    auth_raw = record.get("auth_state")
    if isinstance(auth_raw, str) and auth_raw.strip():
        auth_state = auth_raw.strip().lower()[:64]
    elif headers_norm.get("authorization") or (
        isinstance(user, str) and user.strip() and user.strip() != "-"
    ):
        auth_state = "authenticated"
    else:
        auth_state = "anonymous"

    metadata: dict[str, Any] = {
        "product": "HTTP/API",
        "event_source": HTTP_API_EVENT_SOURCE,
        "event_code": f"http:{method}",
        "auth_state": auth_state,
    }
    if record.get("sensor_id"):
        metadata["sensor_id"] = str(record["sensor_id"])
    if record.get("request_id"):
        metadata["request_id"] = str(record["request_id"])[:128]
    if status_code is not None:
        metadata["status_code"] = status_code

    network: dict[str, Any] = {
        "protocol": "http",
        "http_method": method,
        "http_uri": raw_url,
        "http_path": path,
    }
    if query:
        network["http_query"] = query
    if status_code is not None:
        network["http_status_code"] = status_code
    if user_agent:
        network["http_user_agent"] = user_agent
    if headers_norm:
        network["http_headers"] = headers_norm
    if raw_headers:
        network["http_raw_headers"] = raw_headers
    if body_snippet:
        network["http_body_snippet"] = body_snippet

    actor: dict[str, Any] = {}
    if isinstance(user, str) and user.strip() and user.strip() != "-":
        actor = {"user": {"name": user.strip()[:128]}}

    src_endpoint = {"ip": str(client_ip)[:64]} if client_ip else {}
    dst_endpoint = {"domain": str(host)[:255]} if host else {}
    device_obj = {"hostname": str(host)[:255]} if host else {}

    severity_id = 1
    if status_code is not None and status_code >= 500:
        severity_id = 2

    entities = _dedupe_entities(
        [
            ("ip", client_ip),
            ("domain", host),
            ("user", user if isinstance(user, str) else None),
        ]
    )

    return {
        "ocsf_version": OCSF_VERSION,
        "class_uid": 4002,
        "class_name": "HTTP Activity",
        "category_uid": 4,
        "activity_id": 1,
        "severity_id": severity_id,
        "time": time_iso,
        "time_ms": time_ms,
        "raw_source": HTTP_API_EVENT_SOURCE,
        "event_source": HTTP_API_EVENT_SOURCE,
        "metadata": metadata,
        "device": device_obj,
        "actor": actor,
        "process": {},
        "src_endpoint": src_endpoint,
        "dst_endpoint": dst_endpoint,
        "network": network,
        "file": {},
        "finding_info": {},
        "entities": entities,
    }


def _normalize_clf_line(line: str) -> dict[str, Any]:
    stripped = line.strip()
    if not stripped:
        raise ValueError("Empty HTTP access log line")
    if len(stripped) > MAX_HTTP_LINE_LEN:
        raise ValueError(f"HTTP access log line exceeds max length {MAX_HTTP_LINE_LEN}")
    match = _CLF_RE.match(stripped)
    if match is None:
        raise ValueError("Malformed HTTP CLF access log line")

    headers: dict[str, Any] = {}
    ua = match.group("ua")
    ref = match.group("referer")
    if ua and ua != "-":
        headers["User-Agent"] = ua
    if ref and ref != "-":
        headers["Referer"] = ref
    user = match.group("user")
    return _normalize_mapping(
        {
            "timestamp": match.group("time"),
            "client_ip": match.group("client_ip"),
            "user": None if user == "-" else user,
            "method": match.group("method"),
            "url": match.group("uri"),
            "status_code": int(match.group("status")),
            "headers": headers,
        }
    )


def normalize_http_api(record: Mapping[str, Any] | str) -> dict[str, Any]:
    """Normalize an HTTP/WAF/API dict, JSON line, or CLF access log to OCSF v1.1.0."""
    if isinstance(record, str):
        stripped = record.strip()
        if not stripped:
            raise ValueError("Empty HTTP/API string record")
        if len(stripped) > MAX_HTTP_LINE_LEN:
            raise ValueError(
                f"HTTP/API string record exceeds max length {MAX_HTTP_LINE_LEN}"
            )
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"Invalid HTTP/API JSON line: {exc}") from exc
            if not isinstance(parsed, Mapping):
                raise ValueError("HTTP/API JSON line must decode to an object")
            return _normalize_mapping(parsed)
        return _normalize_clf_line(stripped)

    if isinstance(record, Mapping):
        return _normalize_mapping(record)

    raise TypeError(
        f"Expected mapping or str for http_api record, got {type(record).__name__}"
    )


def parse_http_api_safe(record: Any) -> dict[str, Any]:
    """Parse one HTTP/API record safely without raising unhandled exceptions."""
    try:
        event = normalize_http_api(record)
        return {"ok": True, "dropped": False, "event": event}
    except Exception as exc:  # noqa: BLE001 — fail closed per record
        return {
            "ok": False,
            "dropped": True,
            "error_type": type(exc).__name__,
            "error": str(exc).strip()[:240] or type(exc).__name__,
        }


def normalize_http_api_stream(records: Iterable[Any]) -> dict[str, Any]:
    """Normalize a stream of HTTP/API records with exact reconciliation accounting."""
    events: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    input_count = 0
    for idx, rec in enumerate(records):
        input_count += 1
        res = parse_http_api_safe(rec)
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
        "schema": "http_api_reconciliation_v1",
        "event_source": HTTP_API_EVENT_SOURCE,
        "input_count": input_count,
        "normalized_count": len(events),
        "dropped_count": len(dropped),
        "reconciled": True,
        "events": events,
        "dropped": dropped,
    }
