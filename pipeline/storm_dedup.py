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
import time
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


def _extract_canary_id(alert: Mapping[str, Any]) -> str:
    finding = (
        alert.get("finding_info")
        if isinstance(alert.get("finding_info"), Mapping)
        else {}
    )
    meta = alert.get("metadata") if isinstance(alert.get("metadata"), Mapping) else {}
    raw = (
        alert.get("canary_id")
        or finding.get("uid")
        or meta.get("canary_id")
        or finding.get("title")
        or "unknown-canary"
    )
    return str(raw).strip() or "unknown-canary"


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


def _extract_security_fields(
    alert: Mapping[str, Any],
    security_key_fields: Sequence[str] = (),
) -> str:
    """Build deterministic string of security-relevant attributes for dedup keys."""
    src = (
        alert.get("src_endpoint")
        if isinstance(alert.get("src_endpoint"), Mapping)
        else {}
    )
    dst = (
        alert.get("dst_endpoint")
        if isinstance(alert.get("dst_endpoint"), Mapping)
        else {}
    )
    actor = alert.get("actor") if isinstance(alert.get("actor"), Mapping) else {}
    user_obj = actor.get("user") if isinstance(actor.get("user"), Mapping) else {}
    proc = alert.get("process") if isinstance(alert.get("process"), Mapping) else {}
    file_info = alert.get("file") if isinstance(alert.get("file"), Mapping) else {}

    extracted: dict[str, Any] = {
        "src_ip": src.get("ip") or alert.get("src_ip"),
        "dst_ip": dst.get("ip") or alert.get("dst_ip") or alert.get("dest_ip"),
        "dst_domain": dst.get("domain") or alert.get("domain"),
        "user": user_obj.get("name") or alert.get("user"),
        "process_name": proc.get("name") or alert.get("process_name"),
        "file_path": file_info.get("path") or alert.get("file_path"),
    }
    fields = (
        tuple(security_key_fields)
        if security_key_fields
        else ("src_ip", "dst_ip", "dst_domain", "user", "process_name")
    )
    parts: list[str] = []
    for fname in fields:
        val = extracted.get(fname) if fname in extracted else alert.get(fname)
        if val is not None and not isinstance(val, bool) and str(val).strip():
            parts.append(f"{fname}={str(val).strip().casefold()}")
    return "|".join(parts) if parts else "default"


def _build_incident_id(key: tuple[str, ...], seq: int) -> str:
    raw = ("|".join(key) + f"|{seq}").encode("utf-8")
    return f"inc-{hashlib.sha256(raw).hexdigest()[:12]}"


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(float(sorted_vals[0]), 6)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(float(sorted_vals[lo]), 6)
    frac = rank - lo
    val = float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac
    return round(val, 6)


class PerCanaryTokenBucket:
    """Per-canary token bucket: hit #1 alerts immediately; #2..N coalesce with count."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.window_seconds = _require_strict_positive_int(
            window_seconds, "window_seconds"
        )
        self._buckets: dict[tuple[str, str], dict[str, Any]] = {}

    def record(
        self,
        canary_id: str,
        host: str,
        *,
        ts: float,
        alert: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one canary hit; never drops first hit, coalesces within window."""
        cid = str(canary_id).strip()
        if not cid:
            raise ValueError("canary_id must be a non-empty string")
        host_norm = str(host).strip().rstrip(".").casefold() or "unknown-target"
        ts_f = _parse_iso_or_epoch(ts, "ts")
        key = (cid, host_norm)
        existing = self._buckets.get(key)
        if (
            existing is not None
            and (ts_f - float(existing["window_start_ts"])) <= self.window_seconds
            and ts_f >= float(existing["window_start_ts"])
        ):
            existing["hit_count"] = int(existing["hit_count"]) + 1
            existing["last_seen_ts"] = max(float(existing["last_seen_ts"]), ts_f)
            return {
                "canary_id": cid,
                "host": host_norm,
                "alert_now": False,
                "coalesced": True,
                "hit_count": int(existing["hit_count"]),
                "window_seconds": self.window_seconds,
                "first_seen": _epoch_to_iso_utc(float(existing["window_start_ts"])),
                "last_seen": _epoch_to_iso_utc(float(existing["last_seen_ts"])),
            }

        state: dict[str, Any] = {
            "canary_id": cid,
            "host": host_norm,
            "window_start_ts": ts_f,
            "last_seen_ts": ts_f,
            "hit_count": 1,
            "sample_alert": copy.deepcopy(dict(alert)) if alert is not None else None,
        }
        self._buckets[key] = state
        return {
            "canary_id": cid,
            "host": host_norm,
            "alert_now": True,
            "coalesced": False,
            "hit_count": 1,
            "window_seconds": self.window_seconds,
            "first_seen": _epoch_to_iso_utc(ts_f),
            "last_seen": _epoch_to_iso_utc(ts_f),
        }

    def get_summaries(self) -> list[dict[str, Any]]:
        """Return current window summaries across all tracked canaries."""
        out: list[dict[str, Any]] = []
        for state in self._buckets.values():
            out.append(
                {
                    "canary_id": state["canary_id"],
                    "host": state["host"],
                    "hit_count": int(state["hit_count"]),
                    "window_seconds": self.window_seconds,
                    "first_seen": _epoch_to_iso_utc(float(state["window_start_ts"])),
                    "last_seen": _epoch_to_iso_utc(float(state["last_seen_ts"])),
                }
            )
        return out


class StormDeduplicator:
    """Sliding-window deduplicator with optional severity-aware keys & priority lane."""

    def __init__(
        self,
        window_seconds: int = 300,
        *,
        include_severity_in_key: bool = False,
        security_key_fields: Sequence[str] = (),
        priority_lane_severity_floor: int = 4,
        canary_token_bucket_window: int | None = None,
    ) -> None:
        self.window_seconds = _require_strict_positive_int(
            window_seconds, "window_seconds"
        )
        if not isinstance(include_severity_in_key, bool):
            raise TypeError("include_severity_in_key must be a bool")
        self.include_severity_in_key = include_severity_in_key
        self.security_key_fields = tuple(str(f) for f in security_key_fields)
        self.priority_lane_severity_floor = _require_strict_positive_int(
            priority_lane_severity_floor, "priority_lane_severity_floor"
        )
        if self.priority_lane_severity_floor > 5:
            raise ValueError("priority_lane_severity_floor must be in [1, 5]")
        self.canary_bucket: PerCanaryTokenBucket | None = (
            PerCanaryTokenBucket(window_seconds=canary_token_bucket_window)
            if canary_token_bucket_window is not None
            else None
        )
        self._active: dict[tuple[str, ...], dict[str, Any]] = {}
        self._seq = 0
        self._incidents: list[dict[str, Any]] = []
        self._suppressed_count = 0
        self._canary_passthrough_count = 0
        self._canary_coalesced_count = 0

    def _snapshot(self, state: Mapping[str, Any], *, suppressed: bool) -> dict[str, Any]:
        return {
            "incident_id": state["incident_id"],
            "tenant_id": state["tenant_id"],
            "target_id": state["target_id"],
            "rule_sig": state["rule_sig"],
            "dedup_key": list(state["public_dedup_key"]),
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

    def _build_keys(
        self, alert: Mapping[str, Any], sev_id: int
    ) -> tuple[tuple[str, ...], list[str], tuple[str, str, str]]:
        tenant, target, rule_sig = _extract_dedup_key(alert)
        if self.include_severity_in_key:
            sev_name = SEVERITY_ID_TO_NAME[sev_id]
            sec_fields = _extract_security_fields(alert, self.security_key_fields)
            # Keep tenant isolation in internal dict key while exposing 4-part spec key.
            internal_key: tuple[str, ...] = (
                tenant,
                sev_name,
                target,
                rule_sig,
                sec_fields,
            )
            public_key = [sev_name, target, rule_sig, sec_fields]
            return internal_key, public_key, (tenant, target, rule_sig)
        internal_key = (tenant, target, rule_sig)
        public_key = [tenant, target, rule_sig]
        return internal_key, public_key, (tenant, target, rule_sig)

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
        internal_key, public_key, (tenant, target, rule_sig) = self._build_keys(
            alert, sev_id
        )

        if _is_passive_canary(alert):
            if self.canary_bucket is not None:
                cid = _extract_canary_id(alert)
                rec = self.canary_bucket.record(cid, target, ts=ts, alert=alert)
                if rec["coalesced"]:
                    self._canary_coalesced_count += 1
                    existing_c = self._active.get(("__canary__", cid, target))
                    if existing_c is not None:
                        existing_c["duplicate_count"] = int(rec["hit_count"])
                        existing_c["last_seen_ts"] = max(
                            float(existing_c["last_seen_ts"]), ts
                        )
                        existing_c["severity_id"] = max(
                            int(existing_c["severity_id"]), sev_id
                        )
                        snap = self._snapshot(existing_c, suppressed=True)
                        snap["canary_alert_now"] = False
                        snap["canary_coalesced"] = True
                        return snap

            self._seq += 1
            self._canary_passthrough_count += 1
            state: dict[str, Any] = {
                "incident_id": _build_incident_id(internal_key, self._seq),
                "tenant_id": tenant,
                "target_id": target,
                "rule_sig": rule_sig,
                "public_dedup_key": public_key,
                "duplicate_count": 1,
                "first_seen_ts": ts,
                "last_seen_ts": ts,
                "severity_id": sev_id,
                "passive_canary": True,
                "bypass_dedup_reason": "passive_canary_never_suppressed",
                "sample_alert": copy.deepcopy(dict(alert)),
            }
            if self.canary_bucket is not None:
                self._active[("__canary__", _extract_canary_id(alert), target)] = state
            self._incidents.append(state)
            snap = self._snapshot(state, suppressed=False)
            if self.canary_bucket is not None:
                snap["canary_alert_now"] = True
                snap["canary_coalesced"] = False
            return snap

        existing = self._active.get(internal_key)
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
            "incident_id": _build_incident_id(internal_key, self._seq),
            "tenant_id": tenant,
            "target_id": target,
            "rule_sig": rule_sig,
            "public_dedup_key": public_key,
            "duplicate_count": 1,
            "first_seen_ts": ts,
            "last_seen_ts": ts,
            "severity_id": sev_id,
            "passive_canary": False,
            "bypass_dedup_reason": None,
            "sample_alert": copy.deepcopy(dict(alert)),
        }
        self._active[internal_key] = new_state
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

    def route_batch(
        self,
        alerts: Sequence[Mapping[str, Any]],
        *,
        priority_lane_severity_floor: int | None = None,
    ) -> dict[str, Any]:
        """Route a batch via dedicated priority lane, canary bucket, and storm dedup."""
        if not isinstance(alerts, Sequence) or isinstance(alerts, (str, bytes)):
            raise TypeError("alerts must be a sequence of alert mappings")
        floor = (
            self.priority_lane_severity_floor
            if priority_lane_severity_floor is None
            else _require_strict_positive_int(
                priority_lane_severity_floor, "priority_lane_severity_floor"
            )
        )
        if floor > 5:
            raise ValueError("priority_lane_severity_floor must be in [1, 5]")

        priority_events: list[Mapping[str, Any]] = []
        canary_events: list[Mapping[str, Any]] = []
        standard_events: list[Mapping[str, Any]] = []

        # Partition BEFORE storm dedup so critical hits bypass low-sev queues.
        for item in alerts:
            if not isinstance(item, Mapping):
                raise TypeError(f"Expected mapping alert, got {type(item).__name__}")
            if _is_passive_canary(item):
                canary_events.append(item)
            elif _parse_severity_id(item) >= floor:
                priority_events.append(item)
            else:
                standard_events.append(item)

        latencies_ms: list[float] = []
        priority_lane: list[dict[str, Any]] = []
        for item in priority_events:
            t0 = time.perf_counter()
            res = self.ingest(item)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            priority_lane.append(res)

        canary_immediate = 0
        canary_coalesced = 0
        canary_incidents: list[dict[str, Any]] = []
        for item in canary_events:
            t0 = time.perf_counter()
            res = self.ingest(item)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res.get("canary_coalesced"):
                canary_coalesced += 1
            else:
                canary_immediate += 1
                canary_incidents.append(res)

        start_inc = len(self._incidents)
        for item in standard_events:
            t0 = time.perf_counter()
            self.ingest(item)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        standard_incidents = [
            self._snapshot(st, suppressed=False) for st in self._incidents[start_inc:]
        ]

        sorted_lat = sorted(latencies_ms)
        return {
            "schema": "storm_route_summary_v1",
            "priority_lane_severity_floor": floor,
            "input_count": len(alerts),
            "critical_input_count": len(priority_events),
            "critical_delivered_count": len(priority_lane),
            "priority_lane": priority_lane,
            "canary_input_count": len(canary_events),
            "canary_immediate_count": canary_immediate,
            "canary_coalesced_count": canary_coalesced,
            "canary_incidents": canary_incidents,
            "standard_input_count": len(standard_events),
            "standard_incident_count": len(standard_incidents),
            "incidents": [*priority_lane, *canary_incidents, *standard_incidents],
            "latency_ms": {
                "p50": _percentile(sorted_lat, 50.0),
                "p95": _percentile(sorted_lat, 95.0),
                "max": round(sorted_lat[-1], 6) if sorted_lat else 0.0,
            },
        }
