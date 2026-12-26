"""Defensive operational add-ons for the cyber-security-moded lab (stdlib only)."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    "EXIT_OK": "defense_ops.common",
    "EXIT_PROBLEM": "defense_ops.common",
    "EXIT_ERROR": "defense_ops.common",
    "OpsError": "defense_ops.common",
    "STRICT_ASCII_ID_RE": "defense_ops.common",
    "normalize_hostname": "defense_ops.common",
    "validate_ascii_target_id": "defense_ops.common",
    "Alert": "defense_ops.alerts",
    "AlertSink": "defense_ops.alerts",
    "build_alert": "defense_ops.alerts",
    "ALERT_CLOCK_SKEW_OR_REPLAY": "defense_ops.sensor_watchdog",
    "ALERT_SENSOR_SILENT": "defense_ops.sensor_watchdog",
    "ALERT_VOLUME_ANOMALY_DROP": "defense_ops.sensor_watchdog",
    "SensorHeartbeatWatchdog": "defense_ops.sensor_watchdog",
    "WatchdogStatus": "defense_ops.sensor_watchdog",
}

_SUBMODULES: frozenset[str] = frozenset(
    {
        "alerts",
        "common",
        "coverage",
        "deception",
        "feedback",
        "heartbeat",
        "inventory",
        "patching",
        "replay",
        "sensor_watchdog",
        "timeline",
    }
)

__all__ = [
    "ALERT_CLOCK_SKEW_OR_REPLAY",
    "ALERT_SENSOR_SILENT",
    "ALERT_VOLUME_ANOMALY_DROP",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_PROBLEM",
    "STRICT_ASCII_ID_RE",
    "Alert",
    "AlertSink",
    "OpsError",
    "SensorHeartbeatWatchdog",
    "WatchdogStatus",
    "alerts",
    "build_alert",
    "common",
    "coverage",
    "deception",
    "feedback",
    "heartbeat",
    "inventory",
    "normalize_hostname",
    "patching",
    "replay",
    "sensor_watchdog",
    "timeline",
    "validate_ascii_target_id",
]


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        module = importlib.import_module(_EXPORTS[name])
        return getattr(module, name)
    if name in _SUBMODULES:
        return importlib.import_module(f"defense_ops.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
