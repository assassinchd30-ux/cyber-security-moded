"""Structured defensive alert builder and offline-safe sink (stdlib only).

PROTOTYPE / LAB — webhook egress is disabled by default (`allow_network=False`)
so lab checks and unit tests fail closed with zero network calls.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    OpsError,
    append_jsonl,
    emit_cli_json,
    safe_json_loads,
    utc_now_iso,
)

ALERT_SEVERITIES: frozenset[str] = frozenset(
    {"info", "low", "medium", "high", "critical"}
)


@dataclass(frozen=True)
class Alert:
    """Immutable structured operational alert record."""

    check: str
    severity: str
    title: str
    summary: str
    details: dict[str, Any]
    created_at: str
    tainted: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable deep copy of this alert."""
        return {
            "check": self.check,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "details": copy.deepcopy(self.details),
            "created_at": self.created_at,
            "tainted": self.tainted,
        }


def build_alert(
    check: str,
    severity: str,
    title: str,
    summary: str,
    *,
    details: Mapping[str, Any] | None = None,
    tainted: bool = False,
) -> Alert:
    """Validate and construct a structured defensive Alert."""
    if not isinstance(check, str) or not check.strip():
        raise OpsError("Alert 'check' must be a non-empty string")
    if not isinstance(severity, str):
        raise OpsError("Alert 'severity' must be a string")
    norm_sev = severity.strip().lower()
    if norm_sev not in ALERT_SEVERITIES:
        allowed = ", ".join(sorted(ALERT_SEVERITIES))
        raise OpsError(f"Alert severity must be one of ({allowed}), got {severity!r}")
    if not isinstance(title, str) or not title.strip():
        raise OpsError("Alert 'title' must be a non-empty string")
    if not isinstance(summary, str) or not summary.strip():
        raise OpsError("Alert 'summary' must be a non-empty string")
    if details is not None and not isinstance(details, Mapping):
        raise OpsError("Alert 'details' must be a mapping when provided")
    if not isinstance(tainted, bool):
        raise OpsError("Alert 'tainted' must be a bool")

    return Alert(
        check=check.strip(),
        severity=norm_sev,
        title=title.strip(),
        summary=summary.strip(),
        details=copy.deepcopy(dict(details)) if details is not None else {},
        created_at=utc_now_iso(),
        tainted=tainted,
    )


class AlertSink:
    """Emits alerts to JSONL and/or a text stream; blocks webhooks while offline."""

    def __init__(
        self,
        *,
        jsonl_path: Path | None = None,
        webhook_url: str | None = None,
        allow_network: bool = False,
        stream: Any = None,
    ) -> None:
        self.jsonl_path = Path(jsonl_path) if jsonl_path is not None else None
        self.webhook_url = webhook_url
        self.allow_network = bool(allow_network)
        self.stream = stream

    def emit(self, alert: Alert) -> dict[str, Any]:
        """Deliver alert to configured local sinks and fail closed on offline egress."""
        if not isinstance(alert, Alert):
            raise OpsError(f"Expected Alert instance, got {type(alert).__name__}")
        record = alert.to_dict()
        if self.webhook_url is not None and not self.allow_network:
            raise OpsError(
                "Network alert delivery is disabled (offline mode): "
                "set allow_network=True explicitly to permit HTTPS webhooks"
            )
        if self.jsonl_path is not None:
            try:
                append_jsonl(self.jsonl_path, record)
            except OSError as exc:
                raise OpsError(
                    f"Failed to append alert to {self.jsonl_path}: {exc}"
                ) from exc
        if self.stream is not None:
            self.stream.write(json.dumps(record, sort_keys=True) + "\n")
        if self.webhook_url is not None:
            self._post_webhook(record)
        return record

    def _post_webhook(self, record: Mapping[str, Any]) -> None:
        assert self.webhook_url is not None
        parsed = urllib.parse.urlparse(self.webhook_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise OpsError(
                f"Webhook URL must use https:// with a host, got {self.webhook_url!r}"
            )
        body = json.dumps(dict(record), sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                _ = resp.read(0)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OpsError(f"Webhook delivery failed: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to emit a structured defensive alert record."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.alerts",
        description="Emit a structured defensive operational alert (offline-safe).",
    )
    parser.add_argument("--check", required=True, help="Source check name.")
    parser.add_argument(
        "--severity",
        required=True,
        choices=sorted(ALERT_SEVERITIES),
        help="Alert severity level.",
    )
    parser.add_argument("--title", required=True, help="Short alert title.")
    parser.add_argument("--summary", required=True, help="Alert summary text.")
    parser.add_argument("--details-json", help="Optional JSON object for details.")
    parser.add_argument("--tainted", action="store_true", help="Mark alert tainted.")
    parser.add_argument("--jsonl", type=Path, help="Append alert to JSONL path.")
    parser.add_argument("--webhook-url", help="Optional HTTPS webhook URL.")
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="Explicitly permit outbound HTTPS webhook delivery.",
    )
    args = parser.parse_args(argv)

    try:
        details: dict[str, Any] = {}
        if args.details_json is not None:
            parsed = safe_json_loads(args.details_json, source="--details-json")
            if not isinstance(parsed, dict):
                raise OpsError("--details-json must decode to a JSON object")
            details = parsed
        alert = build_alert(
            check=args.check,
            severity=args.severity,
            title=args.title,
            summary=args.summary,
            details=details,
            tainted=args.tainted,
        )
        sink = AlertSink(
            jsonl_path=args.jsonl,
            webhook_url=args.webhook_url,
            allow_network=args.allow_network,
        )
        emitted = sink.emit(alert)
        emit_cli_json({"ok": True, "exit_code": EXIT_OK, "alert": emitted})
        return EXIT_OK
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
