"""Defensive telemetry normalization and correlation."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    "AUDITD_EVENT_SOURCE": "telemetry.auditd_normalizer",
    "SUPPORTED_AUDITD_TYPES": "telemetry.auditd_normalizer",
    "correlate_auditd_lines": "telemetry.auditd_normalizer",
    "decode_auditd_hex": "telemetry.auditd_normalizer",
    "decode_auditd_saddr": "telemetry.auditd_normalizer",
    "normalize_auditd": "telemetry.auditd_normalizer",
    "normalize_auditd_group": "telemetry.auditd_normalizer",
    "normalize_auditd_lines": "telemetry.auditd_normalizer",
    "parse_auditd_line_safe": "telemetry.auditd_normalizer",
    "HTTP_API_ALIASES": "telemetry.http_api_normalizer",
    "HTTP_API_EVENT_SOURCE": "telemetry.http_api_normalizer",
    "is_clf_access_log_line": "telemetry.http_api_normalizer",
    "normalize_http_api": "telemetry.http_api_normalizer",
    "normalize_http_api_stream": "telemetry.http_api_normalizer",
    "parse_http_api_safe": "telemetry.http_api_normalizer",
    "POSTURE_AUDIT_ALIASES": "telemetry.posture_audit_normalizer",
    "POSTURE_AUDIT_EVENT_SOURCE": "telemetry.posture_audit_normalizer",
    "POSTURE_SCANNER_TYPES": "telemetry.posture_audit_normalizer",
    "is_posture_audit_record": "telemetry.posture_audit_normalizer",
    "normalize_posture_audit": "telemetry.posture_audit_normalizer",
    "normalize_posture_audit_report": "telemetry.posture_audit_normalizer",
    "normalize_posture_audit_stream": "telemetry.posture_audit_normalizer",
    "parse_posture_audit_safe": "telemetry.posture_audit_normalizer",
    "DCSYNC_REPLICATION_GUIDS": "telemetry.win_security_evtx_normalizer",
    "SUPPORTED_WIN_SECURITY_EVENT_IDS": "telemetry.win_security_evtx_normalizer",
    "WIN_SECURITY_ALIASES": "telemetry.win_security_evtx_normalizer",
    "WIN_SECURITY_EVENT_SOURCE": "telemetry.win_security_evtx_normalizer",
    "is_win_security_evtx_record": "telemetry.win_security_evtx_normalizer",
    "normalize_win_security_evtx": "telemetry.win_security_evtx_normalizer",
    "normalize_win_security_evtx_stream": "telemetry.win_security_evtx_normalizer",
    "parse_win_security_evtx_safe": "telemetry.win_security_evtx_normalizer",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        module = importlib.import_module(_EXPORTS[name])
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
