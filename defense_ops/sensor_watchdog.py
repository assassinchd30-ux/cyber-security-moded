"""Pure-stdlib SensorHeartbeatWatchdog detecting blind spots & sensor tampering.

PROTOTYPE / LAB — strictly defensive fail-closed monitor tracking registered
sensors (`sysmon`, `auditd`, `zeek`, `suricata`, `wazuh`, etc.) across three
blind-spot failure modes:
  1. `SENSOR_SILENT`: `now - last_seen_ts > grace_multiplier * expected_interval_s`
  2. `VOLUME_ANOMALY_DROP`: sensor keeps pinging while event volume drops sharply
     against an established non-zero baseline (e.g., `auditctl -D`), without
     poisoning the rolling baseline with dropped counts.
  3. `CLOCK_SKEW_OR_REPLAY`: event timestamp jumps outside `±max_skew_s` or
     regresses monotonically beyond tolerance (never advances sensor timers).

When any `critical=True` sensor is unhealthy, fails closed with
`auto_containment_allowed=False` without overriding Kill Switch (T1),
OT/ICS Safe-Stop (T2), or Cap-Free Rollback (T5).
"""

from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from defense_ops.common import OpsError

ALERT_SENSOR_SILENT = "SENSOR_SILENT"
ALERT_VOLUME_ANOMALY_DROP = "VOLUME_ANOMALY_DROP"
ALERT_CLOCK_SKEW_OR_REPLAY = "CLOCK_SKEW_OR_REPLAY"

DEFAULT_GRACE_MULTIPLIER = 3.0
DEFAULT_MAX_SKEW_SECONDS = 30.0
DEFAULT_REGRESSION_TOLERANCE_SECONDS = 2.0
DEFAULT_VOLUME_DROP_RATIO = 0.15
DEFAULT_MIN_VOLUME_BASELINE_SAMPLES = 4
DEFAULT_MIN_BASELINE_MEAN_EVENTS = 5.0
DEFAULT_VOLUME_WINDOW_SIZE = 20

_SOURCE_ALIASES: dict[str, str] = {
    "linux_auditd": "auditd",
    "auditd": "auditd",
    "sysmon": "sysmon",
    "zeek": "zeek",
    "suricata": "suricata",
    "wazuh": "wazuh",
}


def _require_strict_int(value: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OpsError(f"{name} must be a strict int (bool rejected)")
    if value < minimum:
        raise OpsError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_epoch_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OpsError(f"{name} must be a finite epoch number (bool rejected)")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise OpsError(f"{name} must be finite and >= 0.0, got {value!r}")
    return num


def _require_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OpsError(f"{name} must be a finite positive number (bool rejected)")
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise OpsError(f"{name} must be finite and > 0.0, got {value!r}")
    return num


def _extract_ocsf_epoch(event: Mapping[str, Any], fallback: float) -> float:
    raw_ms = event.get("time_ms")
    if (
        isinstance(raw_ms, (int, float))
        and not isinstance(raw_ms, bool)
        and math.isfinite(float(raw_ms))
        and float(raw_ms) >= 0.0
    ):
        return float(raw_ms) / 1000.0
    raw_iso = event.get("time")
    if isinstance(raw_iso, str) and raw_iso.strip():
        iso = raw_iso.strip()
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return fallback
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    return fallback


@dataclass(frozen=True)
class WatchdogStatus:
    """Structured fail-closed health summary from SensorHeartbeatWatchdog."""

    healthy: bool
    auto_containment_allowed: bool
    blind_sensors: list[str]
    critical_blind_sensors: list[str]
    alerts: list[dict[str, Any]]
    checked_at: float
    sensor_count: int
    invariants_preserved: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SensorHeartbeatWatchdog:
    """Tracks sensor liveness, volume drops, and clock skew/replay tampering."""

    def __init__(
        self,
        *,
        grace_multiplier: float = DEFAULT_GRACE_MULTIPLIER,
        max_skew_s: float = DEFAULT_MAX_SKEW_SECONDS,
        regression_tolerance_s: float = DEFAULT_REGRESSION_TOLERANCE_SECONDS,
        volume_drop_ratio: float = DEFAULT_VOLUME_DROP_RATIO,
        min_volume_baseline_samples: int = DEFAULT_MIN_VOLUME_BASELINE_SAMPLES,
        min_baseline_mean_events: float = DEFAULT_MIN_BASELINE_MEAN_EVENTS,
        volume_window_size: int = DEFAULT_VOLUME_WINDOW_SIZE,
    ) -> None:
        self.grace_multiplier = _require_positive_float(
            grace_multiplier, "grace_multiplier"
        )
        self.max_skew_s = _require_positive_float(max_skew_s, "max_skew_s")
        self.regression_tolerance_s = _require_epoch_float(
            regression_tolerance_s, "regression_tolerance_s"
        )
        ratio = _require_positive_float(volume_drop_ratio, "volume_drop_ratio")
        if ratio >= 1.0:
            raise OpsError("volume_drop_ratio must be strictly in (0.0, 1.0)")
        self.volume_drop_ratio = ratio
        self.min_volume_baseline_samples = _require_strict_int(
            min_volume_baseline_samples, "min_volume_baseline_samples", minimum=1
        )
        self.min_baseline_mean_events = _require_positive_float(
            min_baseline_mean_events, "min_baseline_mean_events"
        )
        self.volume_window_size = _require_strict_int(
            volume_window_size,
            "volume_window_size",
            minimum=self.min_volume_baseline_samples,
        )
        self._sensors: dict[str, dict[str, Any]] = {}

    def register_sensor(
        self,
        sensor_id: str,
        *,
        sensor_type: str,
        expected_interval_s: float = 60.0,
        critical: bool = True,
        registered_at: float | None = None,
    ) -> None:
        """Register a telemetry sensor to monitor for silent/tamper blind spots."""
        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise OpsError("sensor_id must be a non-empty string")
        sid = sensor_id.strip()
        if sid in self._sensors:
            raise OpsError(f"Sensor {sid!r} is already registered")
        if not isinstance(sensor_type, str) or not sensor_type.strip():
            raise OpsError("sensor_type must be a non-empty string")
        if not isinstance(critical, bool):
            raise OpsError("critical must be a bool")
        interval = _require_positive_float(expected_interval_s, "expected_interval_s")
        reg_ts = (
            time.time()
            if registered_at is None
            else _require_epoch_float(registered_at, "registered_at")
        )
        stype_norm = sensor_type.strip().lower()
        stype_norm = _SOURCE_ALIASES.get(stype_norm, stype_norm)
        self._sensors[sid] = {
            "sensor_id": sid,
            "sensor_type": stype_norm,
            "expected_interval_s": interval,
            "critical": critical,
            "last_seen_ts": reg_ts,
            "last_event_ts": None,
            "volume_history": deque(maxlen=self.volume_window_size),
            "volume_drop_alert": None,
            "clock_alert": None,
        }

    def record_heartbeat(
        self,
        sensor_id: str,
        *,
        event_ts: float,
        event_count: int = 0,
        received_at: float | None = None,
    ) -> dict[str, Any]:
        """Record one sensor heartbeat & volume count; reject skew/replay beats."""
        sid = sensor_id.strip() if isinstance(sensor_id, str) else ""
        if sid not in self._sensors:
            raise OpsError(f"Unknown sensor_id: {sensor_id!r}")
        ev_ts = _require_epoch_float(event_ts, "event_ts")
        cnt = _require_strict_int(event_count, "event_count", minimum=0)
        now_val = (
            time.time()
            if received_at is None
            else _require_epoch_float(received_at, "received_at")
        )

        state = self._sensors[sid]
        skew = ev_ts - now_val
        if abs(skew) > self.max_skew_s:
            alert = {
                "alert_type": ALERT_CLOCK_SKEW_OR_REPLAY,
                "sensor_id": sid,
                "sensor_type": state["sensor_type"],
                "critical": state["critical"],
                "reason": "clock_skew_exceeded",
                "skew_seconds": round(skew, 6),
                "max_skew_s": self.max_skew_s,
                "event_ts": ev_ts,
                "received_at": now_val,
            }
            state["clock_alert"] = alert
            return {"accepted": False, "sensor_id": sid, "alert": alert}

        last_ev_ts = state["last_event_ts"]
        if (
            last_ev_ts is not None
            and ev_ts < float(last_ev_ts) - self.regression_tolerance_s
        ):
            alert = {
                "alert_type": ALERT_CLOCK_SKEW_OR_REPLAY,
                "sensor_id": sid,
                "sensor_type": state["sensor_type"],
                "critical": state["critical"],
                "reason": "timestamp_regression_or_replay",
                "event_ts": ev_ts,
                "last_event_ts": float(last_ev_ts),
                "regression_seconds": round(float(last_ev_ts) - ev_ts, 6),
            }
            state["clock_alert"] = alert
            return {"accepted": False, "sensor_id": sid, "alert": alert}

        # Valid timestamp: update liveness timers.
        state["last_seen_ts"] = now_val
        state["last_event_ts"] = ev_ts

        # Volume drop check without poisoning baseline with dropped counts.
        history: deque[int] = state["volume_history"]
        vol_alert: dict[str, Any] | None = None
        if len(history) >= self.min_volume_baseline_samples:
            baseline_mean = sum(history) / len(history)
            threshold = baseline_mean * self.volume_drop_ratio
            if baseline_mean >= self.min_baseline_mean_events and cnt <= threshold:
                vol_alert = {
                    "alert_type": ALERT_VOLUME_ANOMALY_DROP,
                    "sensor_id": sid,
                    "sensor_type": state["sensor_type"],
                    "critical": state["critical"],
                    "reason": "event_volume_dropped_near_zero",
                    "observed_count": cnt,
                    "baseline_mean": round(baseline_mean, 4),
                    "drop_threshold": round(threshold, 4),
                }
                state["volume_drop_alert"] = vol_alert
            else:
                history.append(cnt)
                state["volume_drop_alert"] = None
        else:
            history.append(cnt)
            state["volume_drop_alert"] = None

        return {
            "accepted": True,
            "sensor_id": sid,
            "alert": vol_alert,
            "last_seen_ts": now_val,
            "last_event_ts": ev_ts,
            "observed_count": cnt,
        }

    def record_ocsf_batch(
        self,
        ocsf_events: Sequence[Mapping[str, Any]],
        *,
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """Map incoming OCSF events to registered sensors and record heartbeats."""
        now_val = (
            time.time()
            if now_ts is None
            else _require_epoch_float(now_ts, "now_ts")
        )
        grouped: dict[str, list[float]] = {}
        for ev in ocsf_events:
            if not isinstance(ev, Mapping):
                continue
            meta = ev.get("metadata") if isinstance(ev.get("metadata"), Mapping) else {}
            explicit_sid = meta.get("sensor_id")
            matched_sids: list[str] = []
            if isinstance(explicit_sid, str) and explicit_sid.strip() in self._sensors:
                matched_sids.append(explicit_sid.strip())
            else:
                raw_src = str(
                    ev.get("event_source") or ev.get("raw_source") or ""
                ).strip().lower()
                norm_src = _SOURCE_ALIASES.get(raw_src, raw_src)
                if norm_src:
                    matched_sids.extend(
                        sid
                        for sid, st in self._sensors.items()
                        if st["sensor_type"] == norm_src
                    )
            if not matched_sids:
                continue
            ev_ts = _extract_ocsf_epoch(ev, now_val)
            for sid in matched_sids:
                grouped.setdefault(sid, []).append(ev_ts)

        results: list[dict[str, Any]] = []
        for sid, timestamps in sorted(grouped.items()):
            # Pick the most extreme skewed timestamp if any; else latest valid beat.
            chosen_ts = max(
                timestamps,
                key=lambda t: (abs(t - now_val) > self.max_skew_s, t),
            )
            results.append(
                self.record_heartbeat(
                    sid,
                    event_ts=chosen_ts,
                    event_count=len(timestamps),
                    received_at=now_val,
                )
            )
        return results

    def acknowledge_sensor_alerts(self, sensor_id: str) -> None:
        """Clear sticky tamper/volume alerts after human operator review."""
        sid = sensor_id.strip() if isinstance(sensor_id, str) else ""
        if sid not in self._sensors:
            raise OpsError(f"Unknown sensor_id: {sensor_id!r}")
        self._sensors[sid]["clock_alert"] = None
        self._sensors[sid]["volume_drop_alert"] = None

    def evaluate(self, *, now_ts: float | None = None) -> WatchdogStatus:
        """Evaluate all registered sensors and return fail-closed WatchdogStatus."""
        now_val = (
            time.time()
            if now_ts is None
            else _require_epoch_float(now_ts, "now_ts")
        )
        alerts: list[dict[str, Any]] = []
        blind_sensors: list[str] = []
        critical_blind_sensors: list[str] = []

        for sid in sorted(self._sensors):
            state = self._sensors[sid]
            sensor_unhealthy = False
            silence_limit = (
                self.grace_multiplier * float(state["expected_interval_s"])
            )
            elapsed = now_val - float(state["last_seen_ts"])
            if elapsed > silence_limit:
                alerts.append(
                    {
                        "alert_type": ALERT_SENSOR_SILENT,
                        "sensor_id": sid,
                        "sensor_type": state["sensor_type"],
                        "critical": state["critical"],
                        "reason": "sensor_heartbeat_timeout",
                        "elapsed_seconds": round(elapsed, 6),
                        "silence_limit_seconds": round(silence_limit, 6),
                        "last_seen_ts": float(state["last_seen_ts"]),
                    }
                )
                sensor_unhealthy = True
            if state["volume_drop_alert"] is not None:
                alerts.append(dict(state["volume_drop_alert"]))
                sensor_unhealthy = True
            if state["clock_alert"] is not None:
                alerts.append(dict(state["clock_alert"]))
                sensor_unhealthy = True

            if sensor_unhealthy:
                blind_sensors.append(sid)
                if state["critical"]:
                    critical_blind_sensors.append(sid)

        healthy = len(alerts) == 0
        auto_containment_allowed = len(critical_blind_sensors) == 0
        return WatchdogStatus(
            healthy=healthy,
            auto_containment_allowed=auto_containment_allowed,
            blind_sensors=blind_sensors,
            critical_blind_sensors=critical_blind_sensors,
            alerts=alerts,
            checked_at=now_val,
            sensor_count=len(self._sensors),
            invariants_preserved={
                "T1_kill_switch": True,
                "T2_ot_ics_safe_stop": True,
                "T5_cap_free_rollback": True,
            },
        )
