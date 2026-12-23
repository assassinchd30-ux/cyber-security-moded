"""Sliding-window alert deduplication and storm suppression (stdlib only).

PROTOTYPE / LAB — strictly defensive alert triage hygiene:
- Deduplicates bursts keyed by `(tenant_id, target_id, rule_sig)` within a
  configurable sliding window into a single incident carrying
  `duplicate_count`, `first_seen`, and `last_seen`.
- NEVER suppresses `passive_canary` / honeytoken signals.
- NEVER downgrades incident severity (monotonic max over collapsed alerts).
"""

from __future__ import annotations

import copy
import hashlib
import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

SEVERITY_NAME_TO_ID: dict[str, int] = {
    "informational": 1,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}
SEVERITY_ID_TO_NAME: dict[int, str] = {
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}
_CANARY_SIGNAL_TYPES: frozenset[str] = frozenset(
    {"canary", "passive_canary", "honeytoken"}
)


def _require_strict_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"Expected strict int for {name!r} (bool rejected), "
            f"got {type(value).__name__}"
        )
    if value < 1:
        raise ValueError(f"{name!r} must be >= 1, got {value}")
    return value


def _epoch_to_iso_utc(epoch_s: float) -> str:
    dt = datetime.fromtimestamp(epoch_s, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_iso_or_epoch(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or value is None:
        raise TypeError(
            f"Invalid {field_name!r}: expected ISO-8601 string or epoch seconds"
        )
    if isinstance(value, (int, float)):
        num = float(value)
        if not math.isfinite(num):
            raise ValueError(f"Non-finite timestamp in {field_name!r}: {value!r}")
        return num
    if not isinstance(value, str):
        raise TypeError(
            f"Invalid {field_name!r}: expected str or number, "
            f"got {type(value).__name__}"
        )
    raw = value.strip()
    if not raw:
        raise ValueError(f"Blank timestamp string in {field_name!r}")
    try:
        num = float(raw)
    except ValueError:
        candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise ValueError(
                f"Could not parse ISO-8601 timestamp for {field_name!r}: {value!r}"
            ) from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.timestamp()
    if not math.isfinite(num):
        raise ValueError(f"Non-finite numeric timestamp in {field_name!r}: {value!r}")
    return num


def _parse_timestamp(alert: Mapping[str, Any], now_ts: float | None) -> tuple[float, str]:
    if now_ts is not None:
        ts = _parse_iso_or_epoch(now_ts, "now_ts")
        return ts, _epoch_to_iso_utc(ts)
    time_ms = alert.get("time_ms")
    if time_ms is not None and not isinstance(time_ms, bool):
        ts = _parse_iso_or_epoch(time_ms, "time_ms") / 1000.0
        return ts, _epoch_to_iso_utc(ts)
    for key in ("timestamp", "time", "triggered_at", "sent"):
        raw = alert.get(key)
        if raw is not None and str(raw).strip() != "":
            ts = _parse_iso_or_epoch(raw, key)
            return ts, _epoch_to_iso_utc(ts)
    raise ValueError("Alert is missing a parseable timestamp")


def _parse_severity_id(alert: Mapping[str, Any]) -> int:
    raw_id = alert.get("severity_id")
    if raw_id is not None:
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            raise TypeError(
                f"severity_id must be a strict int (bool rejected), "
                f"got {type(raw_id).__name__}"
            )
        if not 1 <= raw_id <= 5:
            raise ValueError(f"severity_id must be in [1, 5], got {raw_id}")
        return raw_id
    raw_name = alert.get("severity")
    if isinstance(raw_name, str):
        key = raw_name.strip().lower()
        if key in SEVERITY_NAME_TO_ID:
            return SEVERITY_NAME_TO_ID[key]
    return 1


def _is_passive_canary(alert: Mapping[str, Any]) -> bool:
    if str(alert.get("raw_source", "")).strip().lower() == "passive_canary":
        return True
    if str(alert.get("source", "")).strip().lower() == "passive_canary":
        return True
    if str(alert.get("signal_type", "")).strip().lower() in _CANARY_SIGNAL_TYPES:
        return True
    return "canary_id" in alert


def _extract_dedup_key(alert: Mapping[str, Any]) -> tuple[str, str, str]:
    meta = alert.get("metadata") if isinstance(alert.get("metadata"), Mapping) else {}
    device = alert.get("device") if isinstance(alert.get("device"), Mapping) else {}
    finding = (
        alert.get("finding_info")
        if isinstance(alert.get("finding_info"), Mapping)
        else {}
    )

    tenant_raw = alert.get("tenant_id") or meta.get("tenant_id") or "default"
    target_raw = (
        alert.get("target_id")
        or alert.get("host")
        or device.get("hostname")
        or "unknown-target"
    )
    rule_raw = (
        alert.get("rule_sig")
        or alert.get("rule_id")
        or alert.get("signature")
        or finding.get("uid")
        or finding.get("title")
        or "unknown-rule"
    )
    tenant = str(tenant_raw).strip()
    target = str(target_raw).strip().rstrip(".").casefold()
    rule_sig = str(rule_raw).strip()
    return (tenant or "default", target or "unknown-target", rule_sig or "unknown-rule")


def _build_incident_id(key: tuple[str, str, str], seq: int) -> str:
    raw = f"{key[0]}|{key[1]}|{key[2]}|{seq}".encode()
    return f"inc-{hashlib.sha256(raw).hexdigest()[:12]}"


class StormDeduplicator:
    """Sliding-window deduplicator keyed by (tenant_id, target_id, rule_sig)."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.window_seconds = _require_strict_positive_int(
            window_seconds, "window_seconds"
        )
        self._active: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._seq = 0
        self._incidents: list[dict[str, Any]] = []
        self._suppressed_count = 0
        self._canary_passthrough_count = 0

    def _snapshot(self, state: Mapping[str, Any], *, suppressed: bool) -> dict[str, Any]:
        return {
            "incident_id": state["incident_id"],
            "tenant_id": state["tenant_id"],
            "target_id": state["target_id"],
            "rule_sig": state["rule_sig"],
            "dedup_key": [state["tenant_id"], state["target_id"], state["rule_sig"]],
            "duplicate_count": int(state["duplicate_count"]),
            "first_seen": _epoch_to_iso_utc(float(state["first_seen_ts"])),
            "last_seen": _epoch_to_iso_utc(float(state["last_seen_ts"])),
            "severity_id": int(state["severity_id"]),
            "severity": SEVERITY_ID_TO_NAME[int(state["severity_id"])],
            "suppressed": suppressed,
            "passive_canary": bool(state["passive_canary"]),
            "bypass_dedup_reason": state.get("bypass_dedup_reason"),
            "sample_alert": copy.deepcopy(state["sample_alert"]),
        }

    def ingest(
        self,
        alert: Mapping[str, Any],
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Ingest one alert; collapse bursts unless passive_canary."""
        if not isinstance(alert, Mapping):
            raise TypeError(f"Expected mapping alert, got {type(alert).__name__}")

        ts, _iso = _parse_timestamp(alert, now_ts)
        sev_id = _parse_severity_id(alert)
        key = _extract_dedup_key(alert)

        if _is_passive_canary(alert):
            self._seq += 1
            self._canary_passthrough_count += 1
            state: dict[str, Any] = {
                "incident_id": _build_incident_id(key, self._seq),
                "tenant_id": key[0],
                "target_id": key[1],
                "rule_sig": key[2],
                "duplicate_count": 1,
                "first_seen_ts": ts,
                "last_seen_ts": ts,
                "severity_id": sev_id,
                "passive_canary": True,
                "bypass_dedup_reason": "passive_canary_never_suppressed",
                "sample_alert": copy.deepcopy(dict(alert)),
            }
            self._incidents.append(state)
            return self._snapshot(state, suppressed=False)

        existing = self._active.get(key)
        if existing is not None:
            within_after = (ts - float(existing["last_seen_ts"])) <= self.window_seconds
            within_before = ts >= (float(existing["first_seen_ts"]) - self.window_seconds)
            if within_after and within_before:
                existing["duplicate_count"] = int(existing["duplicate_count"]) + 1
                existing["first_seen_ts"] = min(float(existing["first_seen_ts"]), ts)
                existing["last_seen_ts"] = max(float(existing["last_seen_ts"]), ts)
                # Monotonic max: never downgrade incident severity during collapse.
                existing["severity_id"] = max(int(existing["severity_id"]), sev_id)
                self._suppressed_count += 1
                return self._snapshot(existing, suppressed=True)

        self._seq += 1
        new_state: dict[str, Any] = {
            "incident_id": _build_incident_id(key, self._seq),
            "tenant_id": key[0],
            "target_id": key[1],
            "rule_sig": key[2],
            "duplicate_count": 1,
            "first_seen_ts": ts,
            "last_seen_ts": ts,
            "severity_id": sev_id,
            "passive_canary": False,
            "bypass_dedup_reason": None,
            "sample_alert": copy.deepcopy(dict(alert)),
        }
        self._active[key] = new_state
        self._incidents.append(new_state)
        return self._snapshot(new_state, suppressed=False)

    def get_incidents(self) -> list[dict[str, Any]]:
        """Return snapshots of all collapsed and passthrough incidents."""
        return [self._snapshot(st, suppressed=False) for st in self._incidents]

    def deduplicate_batch(
        self, alerts: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        """Process a batch of alerts and return collapsed incident summary."""
        if not isinstance(alerts, Sequence) or isinstance(alerts, (str, bytes)):
            raise TypeError("alerts must be a sequence of alert mappings")
        start_inc = len(self._incidents)
        start_sup = self._suppressed_count
        start_can = self._canary_passthrough_count
        for item in alerts:
            self.ingest(item)
        incidents = [
            self._snapshot(st, suppressed=False) for st in self._incidents[start_inc:]
        ]
        return {
            "schema": "storm_dedup_summary_v1",
            "window_seconds": self.window_seconds,
            "input_count": len(alerts),
            "incident_count": len(incidents),
            "suppressed_count": self._suppressed_count - start_sup,
            "passive_canary_passthrough_count": (
                self._canary_passthrough_count - start_can
            ),
            "incidents": incidents,
        }
