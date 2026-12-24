"""v10.2 (Rev C) fail-closed control-plane gates.

PROTOTYPE / LAB — strictly defensive governance controls (Python stdlib only):
- `EgressBlock`: blocks customer, tenant, PII, secret, or untagged records from
  cloud training exports.
- `AdvisorGate`: defaults to `offline_mode=True`; blocks offline calls, requires
  `redacted=True` when explicitly online, and strips tool/credential fields.
- `AnalystQueue`: durable in-memory/JSONL queue for Layer-0 high-severity alerts
  bypassing AI and rejected proposals from verifiers or the gateway.
- `QuarantineQueue`: durable in-memory/JSONL queue for sanitized telemetry and
  failed runs awaiting offline human review; rejects raw/unredacted records.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_FORBIDDEN_EGRESS_BOOL_FLAGS: tuple[str, ...] = (
    "contains_pii",
    "is_customer_data",
    "is_tenant_data",
    "has_secrets",
    "proprietary",
)
_FORBIDDEN_EGRESS_KEYS: frozenset[str] = frozenset(
    {
        "customer_id",
        "tenant_id",
        "account_secret",
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "private_key",
        "ssn",
    }
)
_FORBIDDEN_CLASSIFICATION_TERMS: tuple[str, ...] = (
    "customer",
    "tenant",
    "pii",
    "confidential",
    "proprietary",
    "restricted",
    "secret",
)
_FORBIDDEN_EGRESS_TAGS: frozenset[str] = frozenset(
    {
        "customer",
        "tenant",
        "pii",
        "secret",
        "credential",
        "proprietary",
        "customer_alert",
        "tenant_telemetry",
    }
)

_ADVISOR_STRIP_KEYS: frozenset[str] = frozenset(
    {
        "tools",
        "tool_calls",
        "tool_definitions",
        "functions",
        "credentials",
        "api_key",
        "api_keys",
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "secret",
        "secrets",
        "password",
        "passwords",
        "authorization",
        "cookie",
        "cookies",
        "private_key",
        "ssh_key",
        "aws_secret_access_key",
    }
)

_QUARANTINE_RAW_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "raw_payload",
        "raw_log",
        "raw_event",
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "private_key",
        "secret",
        "secrets",
        "credentials",
        "ssn",
    }
)

LAYER0_BYPASS_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})
REJECTED_PROPOSAL_SOURCES: frozenset[str] = frozenset({"verifier", "gateway"})
PROPOSAL_TYPES: frozenset[str] = frozenset({"patch", "rule", "remediation", "action"})
QUARANTINE_CATEGORIES: frozenset[str] = frozenset(
    {"sanitized_telemetry", "failed_run"}
)


class ControlPlaneError(PermissionError):
    """Base error raised when a fail-closed Rev C control-plane gate rejects data."""


class EgressBlockedError(ControlPlaneError):
    """Raised when EgressBlock rejects a record from cloud training export."""


class AdvisorBlockedError(ControlPlaneError):
    """Raised when AdvisorGate blocks an offline or unredacted Advisor API call."""


class QuarantineRejectedError(ControlPlaneError):
    """Raised when QuarantineQueue rejects a raw, unredacted, or secret record."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _is_non_empty(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (Mapping, Sequence)) and not isinstance(value, (str, bytes)):
        return len(value) > 0
    return True


def _find_forbidden_keys_recursive(
    node: Any,
    forbidden: frozenset[str],
    prefix: str = "",
) -> list[str]:
    hits: list[str] = []
    if isinstance(node, Mapping):
        for key, value in node.items():
            key_str = str(key)
            key_path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in forbidden and _is_non_empty(value):
                hits.append(key_path)
            else:
                hits.extend(_find_forbidden_keys_recursive(value, forbidden, key_path))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            item_path = f"{prefix}[{idx}]"
            hits.extend(_find_forbidden_keys_recursive(item, forbidden, item_path))
    return hits


def _strip_keys_recursive(
    node: Any,
    strip_keys: frozenset[str],
    prefix: str = "",
) -> tuple[Any, list[str]]:
    stripped: list[str] = []
    if isinstance(node, Mapping):
        cleaned: dict[str, Any] = {}
        for key, value in node.items():
            key_str = str(key)
            key_path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in strip_keys:
                stripped.append(key_path)
                continue
            nested_val, nested_stripped = _strip_keys_recursive(
                value, strip_keys, key_path
            )
            cleaned[key_str] = nested_val
            stripped.extend(nested_stripped)
        return cleaned, stripped
    if isinstance(node, list):
        cleaned_list: list[Any] = []
        for idx, item in enumerate(node):
            item_path = f"{prefix}[{idx}]"
            nested_val, nested_stripped = _strip_keys_recursive(
                item, strip_keys, item_path
            )
            cleaned_list.append(nested_val)
            stripped.extend(nested_stripped)
        return cleaned_list, stripped
    return copy.deepcopy(node), stripped


def _load_jsonl_queue(storage_path: Path | None) -> list[dict[str, Any]]:
    if storage_path is None or not storage_path.exists():
        return []
    items: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(
        storage_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        line = raw_line.strip()
        if not line:
            continue
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise TypeError(
                f"Expected JSON object on line {line_no} of {storage_path}"
            )
        items.append(parsed)
    return items


def _append_jsonl(storage_path: Path | None, entry: Mapping[str, Any]) -> None:
    if storage_path is None:
        return
    storage_path.parent.mkdir(parents=True, exist_ok=True)
    with storage_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(entry), sort_keys=True) + "\n")


class EgressBlock:
    """Fail-closed egress gate protecting cloud training exports."""

    def validate_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Allow only explicitly public/synthetic records free of restricted markers."""
        if not isinstance(record, Mapping):
            raise TypeError(f"Expected mapping record, got {type(record).__name__}")

        if record.get("public_or_synthetic") is not True:
            raise EgressBlockedError(
                "Egress blocked: record must explicitly set public_or_synthetic=True"
            )

        for flag in _FORBIDDEN_EGRESS_BOOL_FLAGS:
            if record.get(flag):
                raise EgressBlockedError(
                    f"Egress blocked: restricted flag {flag!r} is set"
                )

        forbidden_hits = _find_forbidden_keys_recursive(
            record, _FORBIDDEN_EGRESS_KEYS
        )
        if forbidden_hits:
            raise EgressBlockedError(
                "Egress blocked: forbidden customer/tenant/secret fields present: "
                + ", ".join(sorted(forbidden_hits))
            )

        for field in ("classification", "data_class", "data_origin", "origin"):
            raw_val = record.get(field)
            if raw_val is not None:
                lowered = str(raw_val).strip().lower()
                if any(term in lowered for term in _FORBIDDEN_CLASSIFICATION_TERMS):
                    raise EgressBlockedError(
                        f"Egress blocked: restricted {field!r} value {raw_val!r}"
                    )

        tags = record.get("tags")
        if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes)):
            lowered_tags = {str(tag).strip().lower() for tag in tags}
            bad_tags = sorted(lowered_tags & _FORBIDDEN_EGRESS_TAGS)
            if bad_tags:
                raise EgressBlockedError(
                    f"Egress blocked: restricted tags present: {', '.join(bad_tags)}"
                )

        return copy.deepcopy(dict(record))

    def validate_batch(
        self,
        records: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Atomically validate all records before allowing cloud training export."""
        return [self.validate_record(rec) for rec in records]

    def export_for_cloud_training(
        self,
        records: Sequence[Mapping[str, Any]],
        output_path: Path,
    ) -> Path:
        """Validate the full batch before writing JSONL; fails closed with no output."""
        validated = self.validate_batch(records)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            for row in validated:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
        return output_path


class AdvisorGate:
    """Offline-by-default gate guarding external Advisor API calls."""

    def __init__(
        self,
        *,
        offline_mode: bool = True,
        handler: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.offline_mode = bool(offline_mode)
        self._handler = handler

    def prepare_payload(
        self,
        payload: Mapping[str, Any],
    ) -> tuple[dict[str, Any], list[str]]:
        """Block offline or unredacted payloads and strip tool/credential fields."""
        if not isinstance(payload, Mapping):
            raise TypeError(f"Expected mapping payload, got {type(payload).__name__}")
        if self.offline_mode:
            raise AdvisorBlockedError(
                "Advisor API call blocked: offline_mode=True (no external API egress)"
            )
        if payload.get("redacted") is not True:
            raise AdvisorBlockedError(
                "Advisor API call blocked: online calls require redacted=True"
            )
        sanitized, stripped = _strip_keys_recursive(dict(payload), _ADVISOR_STRIP_KEYS)
        return sanitized, sorted(stripped)

    def call(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, redact/strip tool & credential fields, then invoke handler."""
        sanitized, stripped = self.prepare_payload(payload)
        response = self._handler(sanitized) if self._handler is not None else None
        return {
            "allowed": True,
            "stripped_fields": stripped,
            "payload": sanitized,
            "response": response,
        }


class AnalystQueue:
    """Durable in-memory/JSONL queue for Layer-0 bypass alerts & rejected proposals."""

    def __init__(self, storage_path: Path | None = None) -> None:
        self.storage_path = storage_path
        self._items: list[dict[str, Any]] = _load_jsonl_queue(storage_path)

    def __len__(self) -> int:
        return len(self._items)

    def _next_id(self) -> str:
        return f"aq-{len(self._items) + 1:06d}"

    def _append(self, entry: dict[str, Any]) -> dict[str, Any]:
        _append_jsonl(self.storage_path, entry)
        self._items.append(entry)
        return copy.deepcopy(entry)

    def enqueue_layer0_alert(
        self,
        alert: Mapping[str, Any],
        *,
        severity: str,
        reason: str = "Layer-0 high-severity bypass",
    ) -> dict[str, Any]:
        """Route a Layer-0 high/critical alert directly to human review."""
        if not isinstance(alert, Mapping):
            raise TypeError(f"Expected mapping alert, got {type(alert).__name__}")
        sev = severity.strip().lower()
        if sev not in LAYER0_BYPASS_SEVERITIES:
            allowed = ", ".join(sorted(LAYER0_BYPASS_SEVERITIES))
            raise ValueError(
                f"Layer-0 bypass requires severity in ({allowed}), got {severity!r}"
            )
        entry = {
            "queue": "analyst_queue",
            "item_id": self._next_id(),
            "enqueued_at": _utc_now_iso(),
            "category": "layer0_high_severity_bypass",
            "severity": sev,
            "reason": reason.strip() or "Layer-0 high-severity bypass",
            "status": "pending_human_review",
            "auto_execute": False,
            "payload": copy.deepcopy(dict(alert)),
        }
        return self._append(entry)

    def enqueue_rejected_proposal(
        self,
        proposal: Mapping[str, Any],
        *,
        rejected_by: str,
        reason: str,
        proposal_type: str = "patch",
    ) -> dict[str, Any]:
        """Route a verifier/gateway rejected patch or rule to human review."""
        if not isinstance(proposal, Mapping):
            raise TypeError(
                f"Expected mapping proposal, got {type(proposal).__name__}"
            )
        source = rejected_by.strip().lower()
        if source not in REJECTED_PROPOSAL_SOURCES:
            allowed = ", ".join(sorted(REJECTED_PROPOSAL_SOURCES))
            raise ValueError(
                f"rejected_by must be one of ({allowed}), got {rejected_by!r}"
            )
        cleaned_reason = reason.strip()
        if not cleaned_reason:
            raise ValueError("Rejection reason must not be blank")
        ptype = proposal_type.strip().lower()
        if ptype not in PROPOSAL_TYPES:
            allowed_types = ", ".join(sorted(PROPOSAL_TYPES))
            raise ValueError(
                f"proposal_type must be one of ({allowed_types}), "
                f"got {proposal_type!r}"
            )
        entry = {
            "queue": "analyst_queue",
            "item_id": self._next_id(),
            "enqueued_at": _utc_now_iso(),
            "category": f"{source}_rejected_proposal",
            "rejected_by": source,
            "proposal_type": ptype,
            "reason": cleaned_reason,
            "status": "pending_human_review",
            "auto_execute": False,
            "payload": copy.deepcopy(dict(proposal)),
        }
        return self._append(entry)

    def list_items(self, *, category: str | None = None) -> list[dict[str, Any]]:
        """Return a deep copy of queued items, optionally filtered by category."""
        if category is None:
            return copy.deepcopy(self._items)
        return copy.deepcopy(
            [item for item in self._items if item.get("category") == category]
        )


class QuarantineQueue:
    """Durable queue for sanitized telemetry & failed runs awaiting offline review."""

    def __init__(
        self,
        storage_path: Path | None = None,
        *,
        max_items: int | None = None,
        max_bytes: int | None = None,
        retention_seconds: int | None = None,
    ) -> None:
        self.storage_path = storage_path
        for name, val in (
            ("max_items", max_items),
            ("max_bytes", max_bytes),
            ("retention_seconds", retention_seconds),
        ):
            if val is not None and (
                isinstance(val, bool) or not isinstance(val, int) or val < 1
            ):
                raise ValueError(
                    f"{name} must be a strict int >= 1 (bool rejected), got {val!r}"
                )
        self.max_items = max_items
        self.max_bytes = max_bytes
        self.retention_seconds = retention_seconds
        self._items: list[dict[str, Any]] = _load_jsonl_queue(storage_path)
        self._seq = len(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def _next_id(self) -> str:
        self._seq += 1
        return f"qq-{self._seq:06d}"

    @staticmethod
    def _entry_size_bytes(entry: Mapping[str, Any]) -> int:
        return len((json.dumps(dict(entry), sort_keys=True) + "\n").encode("utf-8"))

    @staticmethod
    def _entry_ts(entry: Mapping[str, Any]) -> float:
        raw = str(entry.get("enqueued_at", "")).strip()
        if not raw:
            return 0.0
        candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()

    @staticmethod
    def _ts_to_iso(now_ts: float | None) -> tuple[float, str]:
        if now_ts is None:
            dt = datetime.now(UTC)
        else:
            dt = datetime.fromtimestamp(float(now_ts), tz=UTC)
        return dt.timestamp(), dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    def _rewrite_storage(self) -> None:
        if self.storage_path is None:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = "".join(
            json.dumps(item, sort_keys=True) + "\n" for item in self._items
        )
        self.storage_path.write_text(payload, encoding="utf-8")

    def prune(self, *, now_ts: float | None = None) -> dict[str, int]:
        """Enforce retention_seconds, max_items, and max_bytes caps (oldest first)."""
        ref_ts, _ = self._ts_to_iso(now_ts)
        expired_count = 0
        evicted_items = 0
        evicted_bytes = 0

        if self.retention_seconds is not None:
            cutoff = ref_ts - float(self.retention_seconds)
            kept: list[dict[str, Any]] = []
            for item in self._items:
                if self._entry_ts(item) < cutoff:
                    expired_count += 1
                else:
                    kept.append(item)
            self._items = kept

        if self.max_items is not None and len(self._items) > self.max_items:
            drop_n = len(self._items) - self.max_items
            self._items = self._items[drop_n:]
            evicted_items += drop_n

        if self.max_bytes is not None:
            total = sum(self._entry_size_bytes(it) for it in self._items)
            while self._items and total > self.max_bytes:
                dropped = self._items.pop(0)
                total -= self._entry_size_bytes(dropped)
                evicted_bytes += 1

        if expired_count or evicted_items or evicted_bytes:
            self._rewrite_storage()
        return {
            "expired_count": expired_count,
            "evicted_items": evicted_items,
            "evicted_bytes": evicted_bytes,
            "remaining": len(self._items),
        }

    def stats(self) -> dict[str, Any]:
        """Return current queue item count, byte usage, and configured caps."""
        total_bytes = sum(self._entry_size_bytes(it) for it in self._items)
        return {
            "item_count": len(self._items),
            "total_bytes": total_bytes,
            "max_items": self.max_items,
            "max_bytes": self.max_bytes,
            "retention_seconds": self.retention_seconds,
        }

    def validate_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Reject raw, unredacted, PII-bearing, or secret-bearing records."""
        if not isinstance(record, Mapping):
            raise TypeError(f"Expected mapping record, got {type(record).__name__}")

        if (
            record.get("raw") is True
            or record.get("unredacted") is True
            or record.get("redacted") is False
            or record.get("sanitized") is False
            or record.get("contains_pii") is True
            or record.get("has_secrets") is True
        ):
            raise QuarantineRejectedError(
                "Quarantine rejected: raw, unredacted, PII, or secret record"
            )

        if record.get("sanitized") is not True and record.get("redacted") is not True:
            raise QuarantineRejectedError(
                "Quarantine rejected: record must set sanitized=True or redacted=True"
            )

        forbidden_hits = _find_forbidden_keys_recursive(
            record, _QUARANTINE_RAW_SECRET_KEYS
        )
        if forbidden_hits:
            raise QuarantineRejectedError(
                "Quarantine rejected: raw/secret fields present: "
                + ", ".join(sorted(forbidden_hits))
            )

        return copy.deepcopy(dict(record))

    def enqueue(
        self,
        record: Mapping[str, Any],
        *,
        category: str = "sanitized_telemetry",
        reason: str = "offline_human_review",
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Validate sanitization, enforce size/retention caps, and persist entry."""
        if category not in QUARANTINE_CATEGORIES:
            allowed = ", ".join(sorted(QUARANTINE_CATEGORIES))
            raise ValueError(
                f"category must be one of ({allowed}), got {category!r}"
            )
        clean_record = self.validate_record(record)
        ref_ts, iso_ts = self._ts_to_iso(now_ts)
        entry = {
            "queue": "quarantine_queue",
            "item_id": self._next_id(),
            "enqueued_at": iso_ts,
            "category": category,
            "reason": reason.strip() or "offline_human_review",
            "status": "pending_offline_review",
            "payload": clean_record,
        }
        entry_bytes = self._entry_size_bytes(entry)
        if self.max_bytes is not None and entry_bytes > self.max_bytes:
            raise QuarantineRejectedError(
                f"Quarantine rejected: entry size {entry_bytes} bytes exceeds "
                f"max_bytes={self.max_bytes}"
            )
        self._items.append(entry)
        if (
            self.max_items is not None
            or self.max_bytes is not None
            or self.retention_seconds is not None
        ):
            self.prune(now_ts=ref_ts)
            self._rewrite_storage()
        else:
            _append_jsonl(self.storage_path, entry)
        return copy.deepcopy(entry)

    def list_items(self, *, category: str | None = None) -> list[dict[str, Any]]:
        """Return a deep copy of quarantined items, optionally filtered by category."""
        if category is None:
            return copy.deepcopy(self._items)
        return copy.deepcopy(
            [item for item in self._items if item.get("category") == category]
        )
