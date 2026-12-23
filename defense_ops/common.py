"""Shared Python-stdlib utilities, strict validators, and I/O helpers for defense_ops.

PROTOTYPE / LAB — strictly defensive helpers:
- Exit codes: 0 (ok), 1 (problem found), 2 (could not check / OpsError).
- Strict ASCII target/tenant validation matching gateway/durable_gateway.py
  without importing non-stdlib modules.
- Strict non-bool integer and finite bounded float checks (rejecting NaN/Inf).
- Depth-guarded JSON/JSONL parsing with atomic writes.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_PROBLEM = 1
EXIT_ERROR = 2

STRICT_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
MAX_JSON_DEPTH = 64


class OpsError(RuntimeError):
    """Raised when an operational check cannot execute safely (exit code 2)."""


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_now_iso(now: datetime | None = None) -> str:
    """Format a datetime (default: current UTC) as millisecond ISO-8601 UTC string."""
    dt = utc_now() if now is None else now
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_utc_timestamp(value: Any, field_name: str = "timestamp") -> datetime:
    """Parse an ISO-8601 string, datetime, or finite epoch seconds into UTC datetime."""
    if value is None or isinstance(value, bool):
        raise OpsError(
            f"Invalid {field_name!r}: expected ISO-8601 string or epoch seconds, "
            f"got {type(value).__name__}"
        )
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, (int, float)):
        if not math.isfinite(float(value)):
            raise OpsError(f"Invalid {field_name!r}: non-finite epoch timestamp")
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise OpsError(
                f"Invalid {field_name!r}: epoch timestamp out of range"
            ) from exc
    if not isinstance(value, str):
        raise OpsError(
            f"Invalid {field_name!r}: expected str or number, got {type(value).__name__}"
        )
    raw = value.strip()
    if not raw:
        raise OpsError(f"Invalid {field_name!r}: timestamp string must not be empty")
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise OpsError(
            f"Invalid {field_name!r}: could not parse ISO-8601 timestamp {value!r}"
        ) from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def require_strict_int(
    value: Any,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Require an actual int (rejecting bool) within optional inclusive bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise OpsError(
            f"Invalid {field_name!r}: expected strict int (bool rejected), "
            f"got {type(value).__name__}"
        )
    if minimum is not None and value < minimum:
        raise OpsError(f"Invalid {field_name!r}: must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise OpsError(f"Invalid {field_name!r}: must be <= {maximum}, got {value}")
    return value


def require_strict_float(
    value: Any,
    field_name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """Require a finite float (rejecting None, bool, NaN, Inf) within bounds."""
    if value is None or isinstance(value, bool):
        raise OpsError(
            f"Invalid {field_name!r}: expected finite number (bool/None rejected), "
            f"got {type(value).__name__}"
        )
    if isinstance(value, (int, float)):
        num = float(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise OpsError(f"Invalid {field_name!r}: numeric string must not be empty")
        try:
            num = float(stripped)
        except ValueError as exc:
            raise OpsError(
                f"Invalid {field_name!r}: could not parse number {value!r}"
            ) from exc
    else:
        raise OpsError(
            f"Invalid {field_name!r}: expected finite number, got {type(value).__name__}"
        )
    if not math.isfinite(num):
        raise OpsError(f"Invalid {field_name!r}: non-finite float {value!r} rejected")
    if minimum is not None and num < minimum:
        raise OpsError(f"Invalid {field_name!r}: must be >= {minimum}, got {num}")
    if maximum is not None and num > maximum:
        raise OpsError(f"Invalid {field_name!r}: must be <= {maximum}, got {num}")
    return num


def validate_ascii_target_id(value: Any, field_name: str = "target_id") -> str:
    """Validate strict ASCII identifier matching gateway/durable_gateway.py rules."""
    if not isinstance(value, str):
        raise OpsError(
            f"Invalid {field_name!r}: expected str, got {type(value).__name__}"
        )
    if not value:
        raise OpsError(f"Invalid {field_name!r}: must not be empty")
    if not value.isascii():
        raise OpsError(
            f"Invalid {field_name!r}: non-ASCII characters detected (homoglyph guard)"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise OpsError(f"Invalid {field_name!r}: control characters detected")
    decoded = urllib.parse.unquote(value)
    if (
        ".." in value
        or ".." in decoded
        or "/" in value
        or "\\" in value
        or "/" in decoded
        or "\\" in decoded
    ):
        raise OpsError(
            f"Invalid {field_name!r}: path traversal or separator detected"
        )
    if not STRICT_ASCII_ID_RE.fullmatch(value):
        raise OpsError(
            f"Invalid {field_name!r}: value {value!r} violates ASCII allowlist"
        )
    return value


def normalize_hostname(value: Any) -> str:
    """Strip whitespace and trailing dots and casefold; returns '' if blank/non-str."""
    if not isinstance(value, str):
        return ""
    return value.strip().rstrip(".").casefold()


def check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject JSON payloads whose container nesting depth exceeds max_depth."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise OpsError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def safe_json_loads(raw: str | bytes, *, source: str = "<input>") -> Any:
    """Parse JSON safely with linear depth check and explicit error conversion."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    except UnicodeDecodeError as exc:
        raise OpsError(f"Invalid UTF-8 in {source}: {exc}") from exc
    if not isinstance(text, str):
        raise OpsError(f"Expected str or bytes for JSON input in {source}")
    check_json_depth(text)
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise OpsError(f"Invalid JSON in {source}: {exc}") from exc


def load_json_object(path: Path) -> dict[str, Any]:
    """Read a JSON file that must decode to a single object (dict)."""
    target = Path(path)
    if not target.is_file():
        raise OpsError(f"JSON object file not found: {target}")
    try:
        content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise OpsError(f"Failed to read {target}: {exc}") from exc
    parsed = safe_json_loads(content, source=str(target))
    if not isinstance(parsed, dict):
        raise OpsError(f"Expected JSON object in {target}, got {type(parsed).__name__}")
    return parsed


def load_records(path: Path) -> list[dict[str, Any]]:
    """Load a list of JSON object records from a .json or .jsonl file."""
    target = Path(path)
    if not target.is_file():
        raise OpsError(f"Input file not found: {target}")
    try:
        content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise OpsError(f"Failed to read {target}: {exc}") from exc

    if target.suffix.lower() == ".jsonl":
        records: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            parsed = safe_json_loads(line, source=f"{target}:{line_no}")
            if not isinstance(parsed, dict):
                raise OpsError(
                    f"Expected JSON object on line {line_no} of {target}, "
                    f"got {type(parsed).__name__}"
                )
            records.append(parsed)
        return records

    parsed = safe_json_loads(content, source=str(target))
    if isinstance(parsed, list):
        raw_list = parsed
    elif isinstance(parsed, dict):
        if isinstance(parsed.get("records"), list):
            raw_list = parsed["records"]
        elif isinstance(parsed.get("items"), list):
            raw_list = parsed["items"]
        else:
            raw_list = [parsed]
    else:
        raise OpsError(
            f"Expected JSON list or object in {target}, got {type(parsed).__name__}"
        )

    validated: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise OpsError(
                f"Expected JSON object at index {idx} of {target}, "
                f"got {type(item).__name__}"
            )
        validated.append(item)
    return validated


def write_json_atomic(path: Path, payload: Any) -> Path:
    """Atomically write JSON payload to path using a temp file in the same directory."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
        os.replace(tmp_name, target)
    except OSError:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return target


def append_jsonl(path: Path, record: Mapping[str, Any]) -> None:
    """Append a single JSON object as one line to a JSONL file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(record), sort_keys=True) + "\n")


def emit_cli_json(payload: Mapping[str, Any]) -> None:
    """Print structured JSON output cleanly to stdout."""
    sys.stdout.write(json.dumps(dict(payload), indent=2, sort_keys=True) + "\n")
