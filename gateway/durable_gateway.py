"""SQLite-persisted v10.2 durable trust kernel wired into Rev C controls.

PROTOTYPE / LAB — strictly defensive control-plane enforcement:
- Strict ASCII allowlist on entity/target/tenant/order/collector identifiers
  (blocks Cyrillic/non-ASCII homoglyphs, control chars, and `..` traversal).
- Strict `int` guards rejecting `bool` anywhere an `int` is expected.
- Ed25519 collector-signed evidence + canonical SHA-256 replay deduplication
  (normalizing JSON formatting and string whitespace).
- Revoked key enforcement at intake, approval, execution refresh, and execute.
- Multi-approver Ed25519 sign-off deduplicated strictly by approver public key
  (never by display name).
- Durable SQLite blast-radius caps (`5` auto + `3` approved / hour), 60s lease
  expiry, out-of-band kill switch, and key revocation.
- Automatic Rev C routing: rejected proposals/orders -> `AnalystQueue`;
  sanitized failed runs -> `QuarantineQueue`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gateway.policy_check import (
    CONTAINMENT_ACTIONS,
    DECEPTION_ACTION,
    DEFAULT_SIG_ALG,
    POLICY_VERSION,
    PRIORITY_TIERS,
    PROTECTED_ASSET_CLASSES,
    CompositeRiskScore,
    _require_unit_float,
    coerce_risk_score,
    evaluate_gateway_policy_pure,
    evaluate_tiered_budget,
    extract_protected_classes,
)
from gateway.rev_c_controls import AnalystQueue, ControlPlaneError, QuarantineQueue

STRICT_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_VALID_MODES: frozenset[str] = frozenset({"auto", "approved"})
_EVIDENCE_ID_KEYS: tuple[str, ...] = ("target", "target_id", "entity_id", "tenant_id")
_SECONDS_PER_HOUR = 3600
_MAX_JSON_DEPTH = 64

AUDIT_RECEIPT_SCHEMA_VERSION = "1.1.0"
GENESIS_RECEIPT_HASH = "0" * 64


class GatewayValidationError(ControlPlaneError):
    """Raised on non-ASCII homoglyphs, control chars, traversal, or bad IDs."""


class EvidenceSignatureError(ControlPlaneError):
    """Raised when Ed25519 signature verification fails or key is unknown."""


class EvidenceReplayError(ControlPlaneError):
    """Raised when canonical SHA-256 evidence digest has already been accepted."""


class KeyRevokedError(ControlPlaneError):
    """Raised when a collector or approver key has been revoked."""


class DuplicateApproverError(ControlPlaneError):
    """Raised when the same approver public key signs an order more than once."""


class InsufficientApprovalsError(ControlPlaneError):
    """Raised when an order lacks enough non-revoked distinct approver keys."""


class BlastRadiusExceededError(ControlPlaneError):
    """Raised when rolling 1-hour auto or approved execution cap is exhausted."""


class LeaseExpiredError(ControlPlaneError):
    """Raised when an execution lease is missing, invalid, consumed, or expired."""


class KillSwitchEngagedError(ControlPlaneError):
    """Raised when the SQLite or out-of-band file kill switch is engaged."""


class ProtectedAssetSafeStopError(ControlPlaneError):
    """Raised when OT/ICS Safe-Stop or deception allowlist blocks an action."""


class RiskEscalationRequiredError(ControlPlaneError):
    """Raised when CompositeRiskScore escalates an action to HUMAN_QUEUE."""


_coerce_risk_score = coerce_risk_score
_POLICY_ERROR_MAP: dict[str, type[ControlPlaneError]] = {
    "protected_asset_safe_stop": ProtectedAssetSafeStopError,
    "risk_escalation_required": RiskEscalationRequiredError,
}

__all__ = [
    "AUDIT_RECEIPT_SCHEMA_VERSION",
    "CONTAINMENT_ACTIONS",
    "DECEPTION_ACTION",
    "DEFAULT_SIG_ALG",
    "GENESIS_RECEIPT_HASH",
    "POLICY_VERSION",
    "PROTECTED_ASSET_CLASSES",
    "BlastRadiusExceededError",
    "CompositeRiskScore",
    "DuplicateApproverError",
    "DurableGateway",
    "EvidenceReplayError",
    "EvidenceSignatureError",
    "GatewayValidationError",
    "InsufficientApprovalsError",
    "KeyRevokedError",
    "KillSwitchEngagedError",
    "LeaseExpiredError",
    "ProtectedAssetSafeStopError",
    "RiskEscalationRequiredError",
    "approval_message",
    "asset_tag_edit_message",
    "bound_rollback_message",
    "canonical_evidence_sha256",
    "canonicalize_for_dedup",
    "evaluate_gateway_policy",
    "extract_protected_classes",
    "generate_ed25519_keypair",
    "require_strict_int",
    "rollback_message",
    "sign_bytes",
    "validate_ascii_identifier",
    "verify_audit_receipt_chain",
    "verify_ed25519_signature",
]


def evaluate_gateway_policy(
    *,
    action: str,
    mode: str,
    target_id: str,
    required_approvals: int,
    asset_metadata: Mapping[str, Any] | None = None,
    risk_score: CompositeRiskScore | float | None = None,
    escalation_threshold: float = 0.70,
    deception_allowlist: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Evaluate OT/ICS Safe-Stop, deception allowlist, and escalation-only risk."""
    res = evaluate_gateway_policy_pure(
        action=action,
        mode=mode,
        target_id=target_id,
        required_approvals=required_approvals,
        asset_metadata=asset_metadata,
        risk_score=risk_score,
        escalation_threshold=escalation_threshold,
        deception_allowlist=deception_allowlist,
    )
    err_code = res.get("error_code")
    error_cls = _POLICY_ERROR_MAP.get(str(err_code)) if err_code is not None else None
    return {
        "policy_version": res["policy_version"],
        "decision": res["decision"],
        "base_decision": res["base_decision"],
        "protected_classes": res["protected_classes"],
        "reason": res["reason"],
        "error_cls": error_cls,
        "risk_evaluation": res["risk_evaluation"],
    }


def require_strict_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Require an actual `int` and reject `bool` (`isinstance(True, int)` trap)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"Expected strict int for {name!r} (bool rejected), "
            f"got {type(value).__name__}"
        )
    if minimum is not None and value < minimum:
        raise ValueError(f"{name!r} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name!r} must be <= {maximum}, got {value}")
    return value


def validate_ascii_identifier(value: Any, field_name: str = "identifier") -> str:
    """Enforce strict ASCII identifier allowlist blocking homoglyphs & traversal."""
    if not isinstance(value, str):
        raise TypeError(
            f"Expected str for {field_name!r}, got {type(value).__name__}"
        )
    if not value:
        raise GatewayValidationError(f"{field_name!r} must not be empty")
    if not value.isascii():
        raise GatewayValidationError(
            f"{field_name!r} rejected: non-ASCII characters detected (homoglyph guard)"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise GatewayValidationError(
            f"{field_name!r} rejected: control characters detected"
        )
    decoded = urllib.parse.unquote(value)
    if (
        ".." in value
        or ".." in decoded
        or "/" in value
        or "\\" in value
        or "/" in decoded
        or "\\" in decoded
    ):
        raise GatewayValidationError(
            f"{field_name!r} rejected: path traversal or separator detected"
        )
    if not STRICT_ASCII_ID_RE.fullmatch(value):
        raise GatewayValidationError(
            f"{field_name!r} rejected: value {value!r} violates ASCII allowlist"
        )
    return value


def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, str]:
    """Generate an Ed25519 keypair returning (private_key, raw_pubkey_hex)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    raw_pub = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return private_key, raw_pub.hex()


def sign_bytes(private_key: ed25519.Ed25519PrivateKey, payload: bytes) -> str:
    """Sign raw bytes with an Ed25519 private key and return hex signature."""
    if not isinstance(payload, bytes):
        raise TypeError(f"Expected bytes payload, got {type(payload).__name__}")
    return private_key.sign(payload).hex()


def _validate_hex_bytes(value: str, expected_bytes: int, label: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"Expected hex string for {label}, got {type(value).__name__}")
    cleaned = value.strip().lower()
    if len(cleaned) != expected_bytes * 2 or not _HEX_RE.fullmatch(cleaned):
        raise EvidenceSignatureError(
            f"Invalid {label}: expected {expected_bytes * 2} hex chars"
        )
    return bytes.fromhex(cleaned)


def verify_ed25519_signature(
    pubkey_hex: str,
    payload: bytes,
    signature_hex: str,
) -> None:
    """Verify a raw 32-byte Ed25519 pubkey and 64-byte signature over payload."""
    pub_bytes = _validate_hex_bytes(pubkey_hex, 32, "Ed25519 public key")
    sig_bytes = _validate_hex_bytes(signature_hex, 64, "Ed25519 signature")
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, payload)
    except (ValueError, InvalidSignature) as exc:
        raise EvidenceSignatureError("Ed25519 signature verification failed") from exc


def _normalize_whitespace_recursive(node: Any, _depth: int = 0) -> Any:
    if _depth > _MAX_JSON_DEPTH:
        raise GatewayValidationError("Evidence rejected: JSON nesting depth exceeded")
    if isinstance(node, str):
        return " ".join(node.split())
    if isinstance(node, Mapping):
        return {
            " ".join(str(k).split()): _normalize_whitespace_recursive(v, _depth + 1)
            for k, v in sorted(
                node.items(), key=lambda pair: " ".join(str(pair[0]).split())
            )
        }
    if isinstance(node, list):
        return [_normalize_whitespace_recursive(item, _depth + 1) for item in node]
    return node


def _check_json_nesting_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                raise GatewayValidationError(
                    "Evidence rejected: JSON nesting depth exceeded"
                )
        elif ch in "]}" and depth > 0:
            depth -= 1


def canonicalize_for_dedup(raw_payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Canonicalize JSON/text evidence by normalizing whitespace and sorting keys."""
    if isinstance(raw_payload, Mapping):
        normalized = _normalize_whitespace_recursive(raw_payload)
        return json.dumps(
            normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

    if isinstance(raw_payload, bytes):
        try:
            text = raw_payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GatewayValidationError(
                "Evidence rejected: invalid UTF-8 encoding"
            ) from exc
    elif isinstance(raw_payload, str):
        text = raw_payload
    else:
        raise TypeError(
            f"Unsupported evidence payload type: {type(raw_payload).__name__}"
        )

    _check_json_nesting_depth(text)
    try:
        parsed = json.loads(text)
    except RecursionError as exc:
        raise GatewayValidationError(
            "Evidence rejected: JSON nesting depth exceeded"
        ) from exc
    except json.JSONDecodeError:
        collapsed = " ".join(text.split())
        return collapsed.encode("utf-8")

    normalized = _normalize_whitespace_recursive(parsed)
    return json.dumps(
        normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def canonical_evidence_sha256(raw_payload: bytes | str | Mapping[str, Any]) -> str:
    """Return canonical SHA-256 hex digest used to block re-signed replays."""
    return hashlib.sha256(canonicalize_for_dedup(raw_payload)).hexdigest()


def approval_message(order_id: str, order_digest: str) -> bytes:
    """Return the canonical Ed25519 message bytes signed by approvers."""
    return f"approve:{order_id}:{order_digest}".encode("ascii")


def rollback_message(
    order_id: str,
    order_digest: str,
    reason: str = "operator_rollback",
) -> bytes:
    """Return the canonical Ed25519 message bytes signed for containment rollback."""
    clean_reason = reason.strip() or "operator_rollback"
    return f"rollback:{order_id}:{order_digest}:{clean_reason}".encode("ascii")


def bound_rollback_message(
    *,
    order_id: str,
    order_digest: str,
    target_id: str,
    nonce: str,
    actor_id: str,
    reason: str = "operator_rollback",
) -> bytes:
    """Return canonical Ed25519 bytes binding rollback to target, nonce, actor, reason."""
    oid = validate_ascii_identifier(order_id, "order_id")
    tid = validate_ascii_identifier(target_id, "target_id")
    non = validate_ascii_identifier(nonce, "nonce")
    act = validate_ascii_identifier(actor_id, "actor_id")
    clean_reason = reason.strip() or "operator_rollback"
    if not clean_reason.isascii():
        raise GatewayValidationError("Rollback reason must contain ASCII only")
    return (
        f"rollback_v2:{oid}:{order_digest}:{tid}:{non}:{act}:{clean_reason}"
    ).encode("ascii")


def asset_tag_edit_message(
    *,
    tenant_id: str,
    target_id: str,
    protected_classes: Sequence[str],
    criticality: str,
    nonce: str,
) -> bytes:
    """Return canonical Ed25519 bytes binding asset-tag edits to tenant/target/nonce."""
    ten = validate_ascii_identifier(tenant_id, "tenant_id")
    tid = validate_ascii_identifier(target_id, "target_id")
    non = validate_ascii_identifier(nonce, "nonce")
    crit = criticality.strip().lower()
    if not crit.isascii() or not crit:
        raise GatewayValidationError("criticality must be non-empty ASCII")
    classes_norm = sorted({str(c).strip().lower() for c in protected_classes if str(c).strip()})
    body = {
        "criticality": crit,
        "nonce": non,
        "protected_classes": classes_norm,
        "target_id": tid,
        "tenant_id": ten,
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return f"asset_tag_edit:{encoded}".encode("ascii")


def _compute_receipt_sha256(receipt_body: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(dict(receipt_body), sort_keys=True, separators=(",", ":")).encode(
            "ascii"
        )
    ).hexdigest()


def verify_audit_receipt_chain(
    receipts: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Verify hash-chained audit_receipt_v1 integrity, schema, and link continuity."""
    required_fields = (
        "schema",
        "schema_version",
        "prev_receipt_hash",
        "actor_id",
        "reason",
        "policy_version",
        "sig_alg",
        "receipt_sha256",
    )
    expected_prev = GENESIS_RECEIPT_HASH
    for idx, rec in enumerate(receipts):
        if not isinstance(rec, Mapping):
            return {
                "valid": False,
                "checked_count": idx,
                "error_index": idx,
                "reason": f"Receipt at index {idx} is not a mapping",
            }
        missing = [f for f in required_fields if f not in rec or rec[f] is None]
        if missing:
            return {
                "valid": False,
                "checked_count": idx,
                "error_index": idx,
                "reason": f"Receipt {idx} missing required fields: {missing}",
            }
        if rec["schema"] != "audit_receipt_v1":
            return {
                "valid": False,
                "checked_count": idx,
                "error_index": idx,
                "reason": f"Receipt {idx} unexpected schema {rec['schema']!r}",
            }
        if rec["prev_receipt_hash"] != expected_prev:
            return {
                "valid": False,
                "checked_count": idx,
                "error_index": idx,
                "reason": (
                    f"Chain break at index {idx}: expected prev_receipt_hash="
                    f"{expected_prev[:12]}..., got {str(rec['prev_receipt_hash'])[:12]}..."
                ),
            }
        body = {
            k: v
            for k, v in rec.items()
            if k not in {"receipt_sha256", "executor_result"}
        }
        recomputed = _compute_receipt_sha256(body)
        if not secrets.compare_digest(recomputed, str(rec["receipt_sha256"])):
            return {
                "valid": False,
                "checked_count": idx,
                "error_index": idx,
                "reason": f"Digest mismatch at index {idx}",
            }
        expected_prev = recomputed
    return {
        "valid": True,
        "checked_count": len(receipts),
        "head_hash": expected_prev,
        "error_index": None,
        "reason": "ok",
    }


def _compute_order_digest(
    *,
    order_id: str,
    collector_id: str,
    evidence_sha256: str,
    target_id: str,
    tenant_id: str,
    action: str,
    mode: str,
    required_approvals: int,
    ttl_seconds: int | None = None,
) -> str:
    body: dict[str, Any] = {
        "action": action,
        "collector_id": collector_id,
        "evidence_sha256": evidence_sha256,
        "mode": mode,
        "order_id": order_id,
        "required_approvals": required_approvals,
        "target_id": target_id,
        "tenant_id": tenant_id,
    }
    if ttl_seconds is not None:
        body["ttl_seconds"] = ttl_seconds
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


class DurableGateway:
    """SQLite-backed v10.2 trust kernel enforcing fail-closed Rev C governance."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        analyst_queue: AnalystQueue | None = None,
        quarantine_queue: QuarantineQueue | None = None,
        kill_switch_file: Path | None = None,
        external_state_file: Path | None = None,
        auto_cap_per_hour: int = 5,
        approved_cap_per_hour: int = 3,
        critical_reserve_cap_per_hour: int = 2,
        rollback_hysteresis_seconds: int = 30,
        require_signed_asset_tags: bool = False,
        lock_timeout_seconds: float = 10.0,
        lease_seconds: int = 60,
        deception_target_allowlist: Sequence[str] | None = None,
        risk_escalation_threshold: float = 0.70,
        illusionist: Any | None = None,
    ) -> None:
        self.auto_cap_per_hour = require_strict_int(
            auto_cap_per_hour, "auto_cap_per_hour", minimum=1
        )
        self.approved_cap_per_hour = require_strict_int(
            approved_cap_per_hour, "approved_cap_per_hour", minimum=1
        )
        self.critical_reserve_cap_per_hour = require_strict_int(
            critical_reserve_cap_per_hour, "critical_reserve_cap_per_hour", minimum=0
        )
        self.rollback_hysteresis_seconds = require_strict_int(
            rollback_hysteresis_seconds, "rollback_hysteresis_seconds", minimum=0
        )
        self.require_signed_asset_tags = bool(require_signed_asset_tags)
        if isinstance(lock_timeout_seconds, bool) or not isinstance(
            lock_timeout_seconds, (int, float)
        ):
            raise TypeError(
                "Expected finite positive number for 'lock_timeout_seconds'"
            )
        lock_t = float(lock_timeout_seconds)
        if not math.isfinite(lock_t) or lock_t <= 0.0:
            raise ValueError(
                f"lock_timeout_seconds must be > 0.0, got {lock_timeout_seconds!r}"
            )
        self.lock_timeout_seconds = lock_t
        self.lease_seconds = require_strict_int(
            lease_seconds, "lease_seconds", minimum=1
        )
        self.risk_escalation_threshold = _require_unit_float(
            risk_escalation_threshold, "risk_escalation_threshold"
        )
        self.deception_target_allowlist: frozenset[str] | None = (
            frozenset(
                validate_ascii_identifier(t, "deception_target")
                for t in deception_target_allowlist
            )
            if deception_target_allowlist is not None
            else None
        )
        if illusionist is not None:
            if not callable(getattr(illusionist, "handle_redirect", None)):
                raise TypeError(
                    "illusionist must implement callable handle_redirect(...)"
                )
            if (
                getattr(illusionist, "zone", None) != "DECEPTION_ZONE"
                or getattr(illusionist, "production_access", True) is not False
                or getattr(illusionist, "egress_blocked", False) is not True
                or getattr(illusionist, "zero_real_data", False) is not True
            ):
                raise ValueError(
                    "illusionist violates Z3 Theorem T7 isolation requirements "
                    "(zone=DECEPTION_ZONE, production_access=False, "
                    "egress_blocked=True, zero_real_data=True)"
                )
        self.illusionist: Any | None = illusionist
        self.db_path = str(db_path)
        self.kill_switch_file = kill_switch_file
        self.external_state_file = (
            Path(external_state_file) if external_state_file is not None else None
        )
        self.analyst_queue = (
            analyst_queue if analyst_queue is not None else AnalystQueue()
        )
        self.quarantine_queue = (
            quarantine_queue if quarantine_queue is not None else QuarantineQueue()
        )

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, timeout=self.lock_timeout_seconds, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        busy_ms = max(1, int(self.lock_timeout_seconds * 1000))
        self._conn.execute(f"PRAGMA busy_timeout={busy_ms}")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    @property
    def in_transaction(self) -> bool:
        """Return True when this SQLite connection holds an open transaction."""
        return bool(self._conn.in_transaction)

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        """Acquire an atomic SQLite write reservation via BEGIN IMMEDIATE."""
        deadline = time.monotonic() + self.lock_timeout_seconds
        while True:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and time.monotonic() < deadline:
                    time.sleep(0.005)
                    continue
                raise
        try:
            yield
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise
        else:
            if self._conn.in_transaction:
                self._conn.execute("COMMIT")

    def _now(self, now_ts: int | None) -> int:
        if now_ts is None:
            return int(time.time())
        return require_strict_int(now_ts, "now_ts", minimum=0)

    def _load_external_state(self) -> dict[str, Any]:
        """Load external kill-switch & revocation JSON store (fail-closed on corrupt)."""
        if self.external_state_file is None or not self.external_state_file.exists():
            return {
                "kill_switch": False,
                "revoked_collectors": {},
                "revoked_approvers": {},
            }
        try:
            loaded = json.loads(self.external_state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KillSwitchEngagedError(
                f"External state store unreadable or corrupt: {exc}"
            ) from exc
        if not isinstance(loaded, dict):
            raise KillSwitchEngagedError("External state store must be a JSON object")
        return {
            "kill_switch": bool(loaded.get("kill_switch", False)),
            "revoked_collectors": (
                dict(loaded["revoked_collectors"])
                if isinstance(loaded.get("revoked_collectors"), dict)
                else {}
            ),
            "revoked_approvers": (
                dict(loaded["revoked_approvers"])
                if isinstance(loaded.get("revoked_approvers"), dict)
                else {}
            ),
        }

    def _save_external_state(self, state: Mapping[str, Any]) -> None:
        if self.external_state_file is None:
            return
        self.external_state_file.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(dict(state), indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.external_state_file.parent),
            prefix=".ext_state_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.external_state_file)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _append_audit_receipt_tx(
        self,
        receipt_body: Mapping[str, Any],
        *,
        actor_id: str,
        reason: str,
        created_at: int,
    ) -> dict[str, Any]:
        prev_row = self._conn.execute(
            "SELECT receipt_sha256 FROM audit_receipts ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = (
            str(prev_row["receipt_sha256"])
            if prev_row is not None
            else GENESIS_RECEIPT_HASH
        )
        full_body: dict[str, Any] = {
            **dict(receipt_body),
            "schema": "audit_receipt_v1",
            "schema_version": AUDIT_RECEIPT_SCHEMA_VERSION,
            "sig_alg": DEFAULT_SIG_ALG,
            "prev_receipt_hash": prev_hash,
            "actor_id": actor_id,
            "reason": reason,
            "policy_version": POLICY_VERSION,
        }
        digest = _compute_receipt_sha256(full_body)
        receipt = {**full_body, "receipt_sha256": digest}
        self._conn.execute(
            """
            INSERT INTO audit_receipts
                (receipt_sha256, prev_receipt_hash, receipt_json, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (digest, prev_hash, json.dumps(receipt, sort_keys=True), created_at),
        )
        return receipt

    def get_audit_receipt_chain(self) -> list[dict[str, Any]]:
        """Return ordered list of persisted hash-chained audit_receipt_v1 records."""
        rows = self._conn.execute(
            "SELECT receipt_json FROM audit_receipts ORDER BY seq ASC"
        ).fetchall()
        return [json.loads(str(r["receipt_json"])) for r in rows]

    def _init_schema(self) -> None:
        with self._write_tx():
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    reason TEXT
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS collector_keys (
                    collector_id TEXT PRIMARY KEY,
                    pubkey_hex TEXT NOT NULL UNIQUE,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER,
                    revoke_reason TEXT
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approver_keys (
                    pubkey_hex TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER,
                    revoke_reason TEXT
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_dedup (
                    canonical_sha256 TEXT PRIMARY KEY,
                    collector_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    accepted_at INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    collector_id TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    required_approvals INTEGER NOT NULL,
                    order_digest TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    lease_token TEXT,
                    lease_issued_at INTEGER,
                    lease_expires_at INTEGER,
                    ttl_seconds INTEGER,
                    containment_status TEXT,
                    containment_expires_at INTEGER,
                    rolled_back_at INTEGER,
                    rollback_reason TEXT,
                    priority_tier TEXT DEFAULT 'standard',
                    applied_at INTEGER
                )
                """
            )
            order_cols = {
                str(col["name"])
                for col in self._conn.execute("PRAGMA table_info(orders)").fetchall()
            }
            for col_name, col_type in (
                ("ttl_seconds", "INTEGER"),
                ("containment_status", "TEXT"),
                ("containment_expires_at", "INTEGER"),
                ("rolled_back_at", "INTEGER"),
                ("rollback_reason", "TEXT"),
                ("priority_tier", "TEXT DEFAULT 'standard'"),
                ("applied_at", "INTEGER"),
            ):
                if col_name not in order_cols:
                    self._conn.execute(
                        f"ALTER TABLE orders ADD COLUMN {col_name} {col_type}"
                    )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rollback_ledger (
                    rollback_id TEXT PRIMARY KEY,
                    order_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    approver_pubkey_hex TEXT,
                    signature_hex TEXT,
                    reason TEXT NOT NULL,
                    transition_status TEXT NOT NULL,
                    transitioned_at INTEGER NOT NULL,
                    nonce TEXT,
                    actor_id TEXT
                )
                """
            )
            rb_cols = {
                str(col["name"])
                for col in self._conn.execute(
                    "PRAGMA table_info(rollback_ledger)"
                ).fetchall()
            }
            for col_name, col_type in (("nonce", "TEXT"), ("actor_id", "TEXT")):
                if col_name not in rb_cols:
                    self._conn.execute(
                        f"ALTER TABLE rollback_ledger ADD COLUMN {col_name} {col_type}"
                    )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS order_approvals (
                    order_id TEXT NOT NULL,
                    approver_pubkey_hex TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    approved_at INTEGER NOT NULL,
                    PRIMARY KEY (order_id, approver_pubkey_hex)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_ledger (
                    exec_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    order_id TEXT NOT NULL UNIQUE,
                    mode TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    executed_at INTEGER NOT NULL,
                    lease_nonce TEXT UNIQUE,
                    budget_bucket TEXT DEFAULT 'standard'
                )
                """
            )
            ex_cols = {
                str(col["name"])
                for col in self._conn.execute(
                    "PRAGMA table_info(execution_ledger)"
                ).fetchall()
            }
            if "budget_bucket" not in ex_cols:
                self._conn.execute(
                    "ALTER TABLE execution_ledger "
                    "ADD COLUMN budget_bucket TEXT DEFAULT 'standard'"
                )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS asset_policies (
                    tenant_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    protected_classes TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, target_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS used_nonces (
                    scope TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    used_at INTEGER NOT NULL,
                    PRIMARY KEY (scope, nonce)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_sha256 TEXT NOT NULL UNIQUE,
                    prev_receipt_hash TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS target_transitions (
                    tenant_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    last_state TEXT NOT NULL,
                    transitioned_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, target_id)
                )
                """
            )

    def _is_approver_revoked_external(self, pub_norm: str) -> bool:
        ext_state = self._load_external_state()
        return pub_norm in ext_state.get("revoked_approvers", {})

    def _is_collector_revoked_external(self, collector_id: str) -> bool:
        ext_state = self._load_external_state()
        return collector_id in ext_state.get("revoked_collectors", {})

    def _apply_asset_policy_signed(
        self,
        *,
        ten: str,
        tid: str,
        protected: list[str],
        crit: str,
        ts: int,
        approver_pubkey_hex: str | None,
        signature_hex: str | None,
        nonce: str | None,
        actor_id: str | None,
        emit_receipt: bool,
    ) -> dict[str, Any]:
        summary = {
            "stage": "asset_tag_edit",
            "tenant_id": ten,
            "target_id": tid,
            "protected_classes": protected,
            "criticality": crit,
        }
        if not approver_pubkey_hex or not signature_hex or not nonce:
            reason = (
                "Unsigned asset-tag edit refused: approver_pubkey_hex, "
                "signature_hex, and nonce are required"
            )
            self._reject_to_analyst_queue(summary, reason)
            raise EvidenceSignatureError(reason)
        pub_norm = _validate_hex_bytes(
            approver_pubkey_hex, 32, "approver public key"
        ).hex()
        non = self._validate_identifier_or_reject(nonce, "nonce", summary)
        actor = self._validate_identifier_or_reject(
            actor_id or pub_norm[:16], "actor_id", summary
        )
        msg = asset_tag_edit_message(
            tenant_id=ten,
            target_id=tid,
            protected_classes=protected,
            criticality=crit,
            nonce=non,
        )
        deferred: list[tuple[Mapping[str, Any], str]] = []
        receipt: dict[str, Any] | None = None
        try:
            with self._write_tx():
                approver_row = self._conn.execute(
                    "SELECT * FROM approver_keys WHERE pubkey_hex = ?",
                    (pub_norm,),
                ).fetchone()
                if approver_row is None:
                    err_msg = f"Unknown approver public key {pub_norm[:12]}..."
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise EvidenceSignatureError(err_msg)
                if approver_row["revoked"] == 1 or self._is_approver_revoked_external(
                    pub_norm
                ):
                    err_msg = f"Revoked approver public key {pub_norm[:12]}... rejected"
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise KeyRevokedError(err_msg)
                try:
                    verify_ed25519_signature(pub_norm, msg, signature_hex)
                except (EvidenceSignatureError, TypeError) as exc:
                    self._emit_or_defer_rejection(summary, str(exc), deferred)
                    raise
                used_row = self._conn.execute(
                    "SELECT nonce FROM used_nonces WHERE scope = ? AND nonce = ?",
                    ("asset_tag_edit", non),
                ).fetchone()
                if used_row is not None:
                    err_msg = f"Replay blocked: asset_tag_edit nonce {non!r}"
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise EvidenceReplayError(err_msg)
                self._conn.execute(
                    "INSERT INTO used_nonces (scope, nonce, used_at) VALUES (?, ?, ?)",
                    ("asset_tag_edit", non, ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO asset_policies
                        (tenant_id, target_id, protected_classes, criticality,
                         updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, target_id) DO UPDATE SET
                        protected_classes=excluded.protected_classes,
                        criticality=excluded.criticality,
                        updated_at=excluded.updated_at
                    """,
                    (ten, tid, json.dumps(protected), crit, ts),
                )
                if emit_receipt:
                    receipt = self._append_audit_receipt_tx(
                        {
                            "tenant_id": ten,
                            "target_id": tid,
                            "action": "asset_tag_edit",
                            "protected_classes": protected,
                            "criticality": crit,
                            "nonce": non,
                            "approver_pubkey_hex": pub_norm,
                            "status": "updated",
                            "updated_at": ts,
                        },
                        actor_id=actor,
                        reason="signed_asset_tag_edit",
                        created_at=ts,
                    )
        finally:
            self._flush_deferred_rejections(deferred)
        return {
            "tenant_id": ten,
            "target_id": tid,
            "protected_classes": protected,
            "criticality": crit,
            "updated_at": ts,
            "audit_receipt": receipt,
        }

    def update_asset_policy(
        self,
        tenant_id: str,
        target_id: str,
        asset_metadata: Mapping[str, Any],
        *,
        approver_pubkey_hex: str,
        signature_hex: str,
        nonce: str,
        actor_id: str | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Signed update of asset criticality/protected-class tags with audit chain."""
        ten = validate_ascii_identifier(tenant_id, "tenant_id")
        tid = validate_ascii_identifier(target_id, "target_id")
        protected = extract_protected_classes(asset_metadata)
        crit = str(asset_metadata.get("criticality", "medium")).strip().lower()
        ts = self._now(now_ts)
        return self._apply_asset_policy_signed(
            ten=ten,
            tid=tid,
            protected=protected,
            crit=crit,
            ts=ts,
            approver_pubkey_hex=approver_pubkey_hex,
            signature_hex=signature_hex,
            nonce=nonce,
            actor_id=actor_id,
            emit_receipt=True,
        )

    def register_asset_policy(
        self,
        tenant_id: str,
        target_id: str,
        asset_metadata: Mapping[str, Any],
        *,
        approver_pubkey_hex: str | None = None,
        signature_hex: str | None = None,
        nonce: str | None = None,
        actor_id: str | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Persist protected asset class metadata; edits to protected tags need sig."""
        ten = validate_ascii_identifier(tenant_id, "tenant_id")
        tid = validate_ascii_identifier(target_id, "target_id")
        protected = extract_protected_classes(asset_metadata)
        crit = str(asset_metadata.get("criticality", "medium")).strip().lower()
        ts = self._now(now_ts)
        prior_row = self._conn.execute(
            "SELECT protected_classes FROM asset_policies "
            "WHERE tenant_id = ? AND target_id = ?",
            (ten, tid),
        ).fetchone()
        must_sign = (
            self.require_signed_asset_tags
            or prior_row is not None
            or approver_pubkey_hex is not None
            or signature_hex is not None
        )
        if must_sign:
            return self._apply_asset_policy_signed(
                ten=ten,
                tid=tid,
                protected=protected,
                crit=crit,
                ts=ts,
                approver_pubkey_hex=approver_pubkey_hex,
                signature_hex=signature_hex,
                nonce=nonce,
                actor_id=actor_id,
                emit_receipt=True,
            )
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO asset_policies
                    (tenant_id, target_id, protected_classes, criticality, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, target_id) DO UPDATE SET
                    protected_classes=excluded.protected_classes,
                    criticality=excluded.criticality,
                    updated_at=excluded.updated_at
                """,
                (ten, tid, json.dumps(protected), crit, ts),
            )
        return {
            "tenant_id": ten,
            "target_id": tid,
            "protected_classes": protected,
            "criticality": crit,
            "updated_at": ts,
        }

    def _lookup_asset_policy(
        self, tenant_id: str, target_id: str
    ) -> dict[str, Any] | None:
        policy_row = self._conn.execute(
            """
            SELECT protected_classes, criticality
            FROM asset_policies
            WHERE tenant_id = ? AND target_id = ?
            """,
            (tenant_id, target_id),
        ).fetchone()
        if policy_row is None:
            return None
        parsed_classes = json.loads(policy_row["protected_classes"])
        return {
            "tags": list(parsed_classes),
            "criticality": str(policy_row["criticality"]),
        }

    def _merge_asset_metadata(
        self,
        tenant_id: str,
        target_id: str,
        inline_metadata: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        persisted = self._lookup_asset_policy(tenant_id, target_id)
        if persisted is None and inline_metadata is None:
            return None
        merged_classes = set(extract_protected_classes(persisted))
        merged_classes.update(extract_protected_classes(inline_metadata))
        crit = "medium"
        if persisted is not None:
            crit = str(persisted.get("criticality", crit))
        if inline_metadata is not None and inline_metadata.get("criticality"):
            crit = str(inline_metadata["criticality"])
        return {"tags": sorted(merged_classes), "criticality": crit}

    def _validate_action_or_reject(
        self,
        value: Any,
        proposal: Mapping[str, Any],
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> str:
        if value == DECEPTION_ACTION:
            return DECEPTION_ACTION
        return self._validate_identifier_or_reject(
            value, "action", proposal, defer_queue=defer_queue
        )

    def _get_active_approver_pubkeys(self, order_id: str) -> list[str]:
        ext_state = self._load_external_state()
        ext_revoked = ext_state.get("revoked_approvers", {})
        rows = self._conn.execute(
            """
            SELECT DISTINCT oa.approver_pubkey_hex
            FROM order_approvals oa
            JOIN approver_keys ak ON ak.pubkey_hex = oa.approver_pubkey_hex
            WHERE oa.order_id = ? AND ak.revoked = 0
            ORDER BY oa.approver_pubkey_hex
            """,
            (order_id,),
        ).fetchall()
        return [
            str(item["approver_pubkey_hex"])
            for item in rows
            if str(item["approver_pubkey_hex"]) not in ext_revoked
        ]

    def _reject_to_analyst_queue(
        self,
        proposal: Mapping[str, Any],
        reason: str,
        proposal_type: str = "action",
    ) -> None:
        self.analyst_queue.enqueue_rejected_proposal(
            proposal,
            rejected_by="gateway",
            reason=reason,
            proposal_type=proposal_type,
        )

    def engage_kill_switch(
        self,
        reason: str = "operator_kill_switch",
        *,
        now_ts: int | None = None,
    ) -> None:
        """Durably engage the kill switch in SQLite, external store, & lockfile."""
        ts = self._now(now_ts)
        clean_reason = reason.strip() or "operator_kill_switch"
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO gateway_state (key, value, updated_at, reason)
                VALUES ('kill_switch', '1', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value='1', updated_at=excluded.updated_at, reason=excluded.reason
                """,
                (ts, clean_reason),
            )
        ext_state = self._load_external_state()
        ext_state["kill_switch"] = True
        ext_state["kill_switch_reason"] = clean_reason
        ext_state["kill_switch_updated_at"] = ts
        self._save_external_state(ext_state)
        if self.kill_switch_file is not None:
            self.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
            self.kill_switch_file.write_text(clean_reason, encoding="utf-8")

    def clear_kill_switch(self, *, now_ts: int | None = None) -> None:
        """Clear the SQLite kill switch flag, external store flag, and lockfile."""
        ts = self._now(now_ts)
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO gateway_state (key, value, updated_at, reason)
                VALUES ('kill_switch', '0', ?, 'cleared')
                ON CONFLICT(key) DO UPDATE SET
                    value='0', updated_at=excluded.updated_at, reason='cleared'
                """,
                (ts,),
            )
        ext_state = self._load_external_state()
        if ext_state.get("kill_switch") or self.external_state_file is not None:
            ext_state["kill_switch"] = False
            ext_state["kill_switch_updated_at"] = ts
            self._save_external_state(ext_state)
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
            self.kill_switch_file.unlink()

    def is_kill_switch_engaged(self) -> bool:
        """Return True if SQLite, external JSON store, or lockfile kill switch is on."""
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
            return True
        if self._load_external_state().get("kill_switch") is True:
            return True
        row = self._conn.execute(
            "SELECT value FROM gateway_state WHERE key = 'kill_switch'"
        ).fetchone()
        return row is not None and row["value"] == "1"

    def _emit_or_defer_rejection(
        self,
        proposal: Mapping[str, Any],
        reason: str,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> None:
        if defer_queue is not None:
            defer_queue.append((dict(proposal), reason))
        else:
            self._reject_to_analyst_queue(proposal, reason)

    def _flush_deferred_rejections(
        self,
        defer_queue: list[tuple[Mapping[str, Any], str]],
    ) -> None:
        for proposal, reason in defer_queue:
            self._reject_to_analyst_queue(proposal, reason)

    def _assert_kill_switch_open(
        self,
        proposal: Mapping[str, Any],
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> None:
        if self.is_kill_switch_engaged():
            reason = "Out-of-band kill switch is engaged"
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise KillSwitchEngagedError(reason)

    def register_collector(self, collector_id: str, pubkey_hex: str) -> None:
        """Register an Ed25519 collector public key."""
        cid = validate_ascii_identifier(collector_id, "collector_id")
        pub_norm = _validate_hex_bytes(pubkey_hex, 32, "collector public key").hex()
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO collector_keys (collector_id, pubkey_hex, revoked)
                VALUES (?, ?, 0)
                """,
                (cid, pub_norm),
            )

    def revoke_collector(
        self,
        collector_id: str,
        reason: str = "revoked",
        *,
        now_ts: int | None = None,
    ) -> None:
        """Durably revoke a collector key across SQLite and external JSON store."""
        cid = validate_ascii_identifier(collector_id, "collector_id")
        ts = self._now(now_ts)
        clean_reason = reason.strip() or "revoked"
        with self._write_tx():
            cur = self._conn.execute(
                """
                UPDATE collector_keys
                SET revoked = 1, revoked_at = ?, revoke_reason = ?
                WHERE collector_id = ?
                """,
                (ts, clean_reason, cid),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown collector_id: {cid!r}")
        if self.external_state_file is not None:
            ext_state = self._load_external_state()
            ext_state["revoked_collectors"][cid] = {
                "revoked_at": ts,
                "reason": clean_reason,
            }
            self._save_external_state(ext_state)

    def register_approver(self, pubkey_hex: str, display_name: str) -> None:
        """Register an Ed25519 approver public key."""
        pub_norm = _validate_hex_bytes(pubkey_hex, 32, "approver public key").hex()
        name = validate_ascii_identifier(display_name, "display_name")
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO approver_keys (pubkey_hex, display_name, revoked)
                VALUES (?, ?, 0)
                """,
                (pub_norm, name),
            )

    def revoke_approver(
        self,
        pubkey_hex: str,
        reason: str = "revoked",
        *,
        now_ts: int | None = None,
    ) -> None:
        """Durably revoke an approver public key in SQLite and external JSON store."""
        pub_norm = _validate_hex_bytes(pubkey_hex, 32, "approver public key").hex()
        ts = self._now(now_ts)
        clean_reason = reason.strip() or "revoked"
        with self._write_tx():
            cur = self._conn.execute(
                """
                UPDATE approver_keys
                SET revoked = 1, revoked_at = ?, revoke_reason = ?
                WHERE pubkey_hex = ?
                """,
                (ts, clean_reason, pub_norm),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown approver pubkey_hex: {pub_norm!r}")
        if self.external_state_file is not None:
            ext_state = self._load_external_state()
            ext_state["revoked_approvers"][pub_norm] = {
                "revoked_at": ts,
                "reason": clean_reason,
            }
            self._save_external_state(ext_state)

    def _get_active_collector(
        self,
        collector_id: str,
        proposal: Mapping[str, Any],
        stage: str,
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> sqlite3.Row:
        if self._is_collector_revoked_external(collector_id):
            reason = (
                f"Revoked collector key {collector_id!r} (external store) "
                f"rejected at {stage}"
            )
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise KeyRevokedError(reason)
        row = self._conn.execute(
            "SELECT * FROM collector_keys WHERE collector_id = ?",
            (collector_id,),
        ).fetchone()
        if row is None:
            reason = f"Unknown collector key {collector_id!r} at {stage}"
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise EvidenceSignatureError(reason)
        if row["revoked"] == 1:
            reason = f"Revoked collector key {collector_id!r} rejected at {stage}"
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise KeyRevokedError(reason)
        return row

    def _executions_in_last_hour(self, mode: str, now_ts: int) -> int:
        window_start = now_ts - _SECONDS_PER_HOUR
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM execution_ledger
            WHERE mode = ?
              AND executed_at > ?
              AND COALESCE(budget_bucket, 'standard') = 'standard'
            """,
            (mode, window_start),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _reserved_executions_in_last_hour(self, now_ts: int) -> int:
        window_start = now_ts - _SECONDS_PER_HOUR
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM execution_ledger
            WHERE executed_at > ?
              AND budget_bucket = 'critical_reserve'
            """,
            (window_start,),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _assert_blast_radius_available(
        self,
        mode: str,
        now_ts: int,
        proposal: Mapping[str, Any],
        *,
        priority_tier: str = "standard",
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> str:
        if priority_tier not in PRIORITY_TIERS:
            raise ValueError(
                f"priority_tier must be one of {sorted(PRIORITY_TIERS)}, "
                f"got {priority_tier!r}"
            )
        cap = (
            self.auto_cap_per_hour if mode == "auto" else self.approved_cap_per_hour
        )
        used = self._executions_in_last_hour(mode, now_ts)
        if used >= cap:
            tier_res = evaluate_tiered_budget(
                mode=mode,
                priority_tier=priority_tier,
                standard_used=used,
                standard_cap=cap,
                reserved_used=self._reserved_executions_in_last_hour(now_ts),
                reserved_cap=self.critical_reserve_cap_per_hour,
            )
            if tier_res["allowed"]:
                return str(tier_res["bucket"])
            reason = str(tier_res["reason"])
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise BlastRadiusExceededError(reason)
        return "standard"

    def _assert_hysteresis_clear(
        self,
        *,
        tenant_id: str,
        target_id: str,
        required_prior_state: str,
        now_ts: int,
        proposal: Mapping[str, Any],
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> None:
        if self.rollback_hysteresis_seconds <= 0:
            return
        tr_row = self._conn.execute(
            """
            SELECT last_state, transitioned_at
            FROM target_transitions
            WHERE tenant_id = ? AND target_id = ?
            """,
            (tenant_id, target_id),
        ).fetchone()
        if tr_row is None or str(tr_row["last_state"]) != required_prior_state:
            return
        elapsed = now_ts - int(tr_row["transitioned_at"])
        if 0 <= elapsed < self.rollback_hysteresis_seconds:
            remaining = self.rollback_hysteresis_seconds - elapsed
            reason = (
                f"hysteresis_cooldown_active: target {target_id!r} transitioned to "
                f"{required_prior_state!r} {elapsed}s ago ({remaining}s remaining)"
            )
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise GatewayValidationError(reason)

    def _count_valid_approvals(self, order_id: str) -> int:
        ext_revoked = self._load_external_state().get("revoked_approvers", {})
        rows = self._conn.execute(
            """
            SELECT DISTINCT oa.approver_pubkey_hex
            FROM order_approvals oa
            JOIN approver_keys ak ON ak.pubkey_hex = oa.approver_pubkey_hex
            WHERE oa.order_id = ? AND ak.revoked = 0
            """,
            (order_id,),
        ).fetchall()
        return sum(
            1 for r in rows if str(r["approver_pubkey_hex"]) not in ext_revoked
        )

    def _validate_identifier_or_reject(
        self,
        value: Any,
        field_name: str,
        proposal: Mapping[str, Any],
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> str:
        try:
            return validate_ascii_identifier(value, field_name)
        except (GatewayValidationError, TypeError) as exc:
            self._emit_or_defer_rejection(proposal, str(exc), defer_queue)
            raise

    def submit_evidence_and_propose(
        self,
        *,
        order_id: str,
        collector_id: str,
        raw_evidence: bytes,
        signature_hex: str,
        target_id: str,
        tenant_id: str,
        action: str,
        mode: str = "approved",
        required_approvals: int = 2,
        priority_tier: str = "standard",
        asset_metadata: Mapping[str, Any] | None = None,
        risk_score: CompositeRiskScore | float | None = None,
        ttl_seconds: int | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Verify collector signature, IDs, policy, and dedup, then store order."""
        ts = self._now(now_ts)
        req_approvals = require_strict_int(
            required_approvals, "required_approvals", minimum=0
        )
        ttl_val = (
            require_strict_int(ttl_seconds, "ttl_seconds", minimum=1)
            if ttl_seconds is not None
            else None
        )
        if not isinstance(raw_evidence, bytes):
            raise TypeError(
                f"Expected bytes raw_evidence, got {type(raw_evidence).__name__}"
            )
        if mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
        if priority_tier not in PRIORITY_TIERS:
            raise ValueError(
                f"priority_tier must be one of {sorted(PRIORITY_TIERS)}, "
                f"got {priority_tier!r}"
            )

        summary = {
            "stage": "intake",
            "order_id": str(order_id),
            "collector_id": str(collector_id),
            "target_id": str(target_id),
            "tenant_id": str(tenant_id),
            "action": str(action),
            "mode": mode,
            "priority_tier": priority_tier,
        }
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        cid = self._validate_identifier_or_reject(collector_id, "collector_id", summary)
        tid = self._validate_identifier_or_reject(target_id, "target_id", summary)
        ten = self._validate_identifier_or_reject(tenant_id, "tenant_id", summary)
        act = self._validate_action_or_reject(action, summary)
        self._assert_kill_switch_open(summary)

        if act in CONTAINMENT_ACTIONS:
            self._assert_hysteresis_clear(
                tenant_id=ten,
                target_id=tid,
                required_prior_state="rolled_back",
                now_ts=ts,
                proposal=summary,
            )

        merged_metadata = self._merge_asset_metadata(ten, tid, asset_metadata)
        policy = evaluate_gateway_policy(
            action=act,
            mode=mode,
            target_id=tid,
            required_approvals=req_approvals,
            asset_metadata=merged_metadata,
            risk_score=risk_score,
            escalation_threshold=self.risk_escalation_threshold,
            deception_allowlist=self.deception_target_allowlist,
        )
        if policy["decision"] != "ALLOW":
            summary["policy_decision"] = policy["decision"]
            summary["protected_classes"] = policy["protected_classes"]
            self._reject_to_analyst_queue(summary, policy["reason"])
            err_cls = policy["error_cls"] or ProtectedAssetSafeStopError
            raise err_cls(policy["reason"])

        collector = self._get_active_collector(cid, summary, "intake")
        try:
            verify_ed25519_signature(collector["pubkey_hex"], raw_evidence, signature_hex)
        except (EvidenceSignatureError, TypeError) as exc:
            self._reject_to_analyst_queue(summary, str(exc))
            raise

        # Validate identifier fields embedded inside JSON evidence as well.
        try:
            parsed_evidence = json.loads(raw_evidence.decode("utf-8"))
        except RecursionError as exc:
            reason = "Evidence rejected: JSON nesting depth exceeded"
            self._reject_to_analyst_queue(summary, reason)
            raise GatewayValidationError(reason) from exc
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_evidence = None
        if isinstance(parsed_evidence, Mapping):
            for key in _EVIDENCE_ID_KEYS:
                if key in parsed_evidence and parsed_evidence[key] is not None:
                    self._validate_identifier_or_reject(
                        parsed_evidence[key], f"evidence.{key}", summary
                    )

        try:
            ev_sha256 = canonical_evidence_sha256(raw_evidence)
        except (GatewayValidationError, RecursionError) as exc:
            reason = str(exc) or "Evidence rejected: JSON nesting depth exceeded"
            self._reject_to_analyst_queue(summary, reason)
            raise GatewayValidationError(reason) from exc

        order_digest = _compute_order_digest(
            order_id=oid,
            collector_id=cid,
            evidence_sha256=ev_sha256,
            target_id=tid,
            tenant_id=ten,
            action=act,
            mode=mode,
            required_approvals=req_approvals,
            ttl_seconds=ttl_val,
        )
        status = "ready" if mode == "auto" else "pending_approval"

        deferred: list[tuple[Mapping[str, Any], str]] = []
        try:
            with self._write_tx():
                self._assert_kill_switch_open(summary, defer_queue=deferred)
                self._get_active_collector(cid, summary, "intake", defer_queue=deferred)
                existing = self._conn.execute(
                    "SELECT canonical_sha256 FROM evidence_dedup "
                    "WHERE canonical_sha256 = ?",
                    (ev_sha256,),
                ).fetchone()
                if existing is not None:
                    reason = (
                        f"Replay blocked: duplicate canonical evidence SHA-256 "
                        f"{ev_sha256}"
                    )
                    self._emit_or_defer_rejection(
                        {**summary, "evidence_sha256": ev_sha256}, reason, deferred
                    )
                    raise EvidenceReplayError(reason)
                dup_order = self._conn.execute(
                    "SELECT order_id FROM orders WHERE order_id = ?",
                    (oid,),
                ).fetchone()
                if dup_order is not None:
                    reason = f"Replay blocked: duplicate order_id {oid!r}"
                    self._emit_or_defer_rejection(
                        {**summary, "evidence_sha256": ev_sha256}, reason, deferred
                    )
                    raise EvidenceReplayError(reason)
                self._conn.execute(
                    """
                    INSERT INTO evidence_dedup
                        (canonical_sha256, collector_id, target_id, tenant_id,
                         accepted_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ev_sha256, cid, tid, ten, ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO orders (
                        order_id, collector_id, evidence_sha256, target_id, tenant_id,
                        action, mode, required_approvals, order_digest, status,
                        created_at, ttl_seconds, containment_status, priority_tier
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                    """,
                    (
                        oid,
                        cid,
                        ev_sha256,
                        tid,
                        ten,
                        act,
                        mode,
                        req_approvals,
                        order_digest,
                        status,
                        ts,
                        ttl_val,
                        priority_tier,
                    ),
                )
        finally:
            self._flush_deferred_rejections(deferred)

        return {
            "order_id": oid,
            "collector_id": cid,
            "target_id": tid,
            "tenant_id": ten,
            "action": act,
            "mode": mode,
            "priority_tier": priority_tier,
            "required_approvals": req_approvals,
            "ttl_seconds": ttl_val,
            "evidence_sha256": ev_sha256,
            "order_digest": order_digest,
            "status": status,
        }

    def approve_order(
        self,
        *,
        order_id: str,
        approver_pubkey_hex: str,
        display_name: str,
        signature_hex: str,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Record an approver signature deduplicated strictly by public key."""
        ts = self._now(now_ts)
        summary = {
            "stage": "approval",
            "order_id": str(order_id),
            "display_name": str(display_name),
        }
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        name = self._validate_identifier_or_reject(display_name, "display_name", summary)
        pub_norm = _validate_hex_bytes(
            approver_pubkey_hex, 32, "approver public key"
        ).hex()
        summary["approver_pubkey_hex"] = pub_norm
        self._assert_kill_switch_open(summary)

        deferred: list[tuple[Mapping[str, Any], str]] = []
        try:
            with self._write_tx():
                self._assert_kill_switch_open(summary, defer_queue=deferred)
                order = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?",
                    (oid,),
                ).fetchone()
                if order is None:
                    raise KeyError(f"Unknown order_id: {oid!r}")
                if order["status"] == "revoked_rejected":
                    reason = f"Order {oid!r} was revoked and rejected"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise KeyRevokedError(reason)
                if order["status"] == "executed":
                    reason = f"Order {oid!r} has already been executed"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason)

                self._get_active_collector(
                    order["collector_id"], summary, "approval", defer_queue=deferred
                )

                approver = self._conn.execute(
                    "SELECT * FROM approver_keys WHERE pubkey_hex = ?",
                    (pub_norm,),
                ).fetchone()
                if approver is None:
                    reason = f"Unknown approver public key {pub_norm[:12]}..."
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise EvidenceSignatureError(reason)
                if approver["revoked"] == 1 or self._is_approver_revoked_external(
                    pub_norm
                ):
                    reason = f"Revoked approver public key {pub_norm[:12]}... rejected"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise KeyRevokedError(reason)

                msg = approval_message(oid, order["order_digest"])
                try:
                    verify_ed25519_signature(pub_norm, msg, signature_hex)
                except (EvidenceSignatureError, TypeError) as exc:
                    self._emit_or_defer_rejection(summary, str(exc), deferred)
                    raise

                dup = self._conn.execute(
                    """
                    SELECT display_name FROM order_approvals
                    WHERE order_id = ? AND approver_pubkey_hex = ?
                    """,
                    (oid, pub_norm),
                ).fetchone()
                if dup is not None:
                    reason = (
                        f"Duplicate approver public key {pub_norm[:12]}... rejected "
                        f"(already signed as {dup['display_name']!r}, "
                        f"retried as {name!r})"
                    )
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise DuplicateApproverError(reason)

                self._conn.execute(
                    """
                    INSERT INTO order_approvals
                        (order_id, approver_pubkey_hex, display_name,
                         signature_hex, approved_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (oid, pub_norm, name, signature_hex.strip().lower(), ts),
                )
                valid_count = self._count_valid_approvals(oid)
                new_status = (
                    "approved"
                    if valid_count >= int(order["required_approvals"])
                    else "pending_approval"
                )
                self._conn.execute(
                    "UPDATE orders SET status = ? WHERE order_id = ?",
                    (new_status, oid),
                )
        finally:
            self._flush_deferred_rejections(deferred)

        return {
            "order_id": oid,
            "approver_pubkey_hex": pub_norm,
            "display_name": name,
            "valid_approvals": valid_count,
            "required_approvals": int(order["required_approvals"]),
            "status": new_status,
        }

    def refresh_for_execution(
        self,
        order_id: str,
        *,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Re-check kill switch, revocations, approvals, and caps, then issue lease."""
        ts = self._now(now_ts)
        summary = {"stage": "refresh_for_execution", "order_id": str(order_id)}
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        self._assert_kill_switch_open(summary)

        deferred: list[tuple[Mapping[str, Any], str]] = []
        revoked_err: KeyRevokedError | None = None
        try:
            with self._write_tx():
                self._assert_kill_switch_open(summary, defer_queue=deferred)
                order = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?",
                    (oid,),
                ).fetchone()
                if order is None:
                    raise KeyError(f"Unknown order_id: {oid!r}")

                summary.update(
                    {
                        "collector_id": order["collector_id"],
                        "target_id": order["target_id"],
                        "mode": order["mode"],
                    }
                )
                if order["status"] == "executed":
                    reason = f"Order {oid!r} has already been executed"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason)
                if order["status"] == "revoked_rejected":
                    reason = f"Order {oid!r} was revoked and rejected"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise KeyRevokedError(reason)

                try:
                    self._get_active_collector(
                        order["collector_id"],
                        summary,
                        "refresh_for_execution",
                        defer_queue=deferred,
                    )
                except KeyRevokedError as exc:
                    self._conn.execute(
                        "UPDATE orders SET status = 'revoked_rejected' "
                        "WHERE order_id = ?",
                        (oid,),
                    )
                    revoked_err = exc
                else:
                    if order["mode"] == "approved":
                        valid_count = self._count_valid_approvals(oid)
                        if valid_count < int(order["required_approvals"]):
                            reason = (
                                f"Insufficient non-revoked approvals for {oid!r}: "
                                f"{valid_count}/{order['required_approvals']}"
                            )
                            self._emit_or_defer_rejection(summary, reason, deferred)
                            raise InsufficientApprovalsError(reason)

                    persisted_policy = self._lookup_asset_policy(
                        order["tenant_id"], order["target_id"]
                    )
                    policy = evaluate_gateway_policy(
                        action=order["action"],
                        mode=order["mode"],
                        target_id=order["target_id"],
                        required_approvals=int(order["required_approvals"]),
                        asset_metadata=persisted_policy,
                        escalation_threshold=self.risk_escalation_threshold,
                        deception_allowlist=self.deception_target_allowlist,
                    )
                    if policy["decision"] != "ALLOW":
                        self._emit_or_defer_rejection(
                            {
                                **summary,
                                "policy_decision": policy["decision"],
                                "protected_classes": policy["protected_classes"],
                            },
                            policy["reason"],
                            deferred,
                        )
                        err_cls = policy["error_cls"] or ProtectedAssetSafeStopError
                        raise err_cls(policy["reason"])

                    order_tier = str(order["priority_tier"] or "standard")
                    if order["action"] in CONTAINMENT_ACTIONS:
                        self._assert_hysteresis_clear(
                            tenant_id=str(order["tenant_id"]),
                            target_id=str(order["target_id"]),
                            required_prior_state="rolled_back",
                            now_ts=ts,
                            proposal=summary,
                            defer_queue=deferred,
                        )
                    self._assert_blast_radius_available(
                        order["mode"],
                        ts,
                        summary,
                        priority_tier=order_tier,
                        defer_queue=deferred,
                    )

                    lease_token = secrets.token_hex(16)
                    expires_at = ts + self.lease_seconds
                    self._conn.execute(
                        """
                        UPDATE orders
                        SET lease_token = ?, lease_issued_at = ?, lease_expires_at = ?
                        WHERE order_id = ?
                        """,
                        (lease_token, ts, expires_at, oid),
                    )
        finally:
            self._flush_deferred_rejections(deferred)

        if revoked_err is not None:
            raise revoked_err

        return {
            "order_id": oid,
            "lease_token": lease_token,
            "lease_issued_at": ts,
            "lease_expires_at": expires_at,
            "mode": order["mode"],
            "target_id": order["target_id"],
        }

    def execute_with_lease(
        self,
        order_id: str,
        lease_token: str,
        *,
        now_ts: int | None = None,
        executor: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically consume lease & ledger slot; invoke executor with no DB lock."""
        ts = self._now(now_ts)
        summary = {"stage": "execute", "order_id": str(order_id)}
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        self._assert_kill_switch_open(summary)

        deferred: list[tuple[Mapping[str, Any], str]] = []
        active_approvers: list[str] = []
        receipt: dict[str, Any] = {}
        try:
            with self._write_tx():
                self._assert_kill_switch_open(summary, defer_queue=deferred)
                order = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?",
                    (oid,),
                ).fetchone()
                if order is None:
                    raise KeyError(f"Unknown order_id: {oid!r}")

                summary.update(
                    {
                        "collector_id": order["collector_id"],
                        "target_id": order["target_id"],
                        "mode": order["mode"],
                    }
                )
                if order["status"] == "revoked_rejected":
                    reason = f"Order {oid!r} was revoked and rejected"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise KeyRevokedError(reason)
                if order["status"] == "executed":
                    reason = f"Execution lease invalid or expired for order {oid!r}"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason)

                self._get_active_collector(
                    order["collector_id"], summary, "execute", defer_queue=deferred
                )

                if order["mode"] == "approved":
                    valid_count = self._count_valid_approvals(oid)
                    if valid_count < int(order["required_approvals"]):
                        reason = (
                            f"Insufficient non-revoked approvals at execute for "
                            f"{oid!r}: {valid_count}/{order['required_approvals']}"
                        )
                        self._emit_or_defer_rejection(summary, reason, deferred)
                        raise InsufficientApprovalsError(reason)

                stored_token = order["lease_token"]
                expires_at = order["lease_expires_at"]
                if (
                    not stored_token
                    or not isinstance(lease_token, str)
                    or not secrets.compare_digest(stored_token, lease_token)
                    or expires_at is None
                    or ts >= int(expires_at)
                ):
                    reason = f"Execution lease invalid or expired for order {oid!r}"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason)

                persisted_policy = self._lookup_asset_policy(
                    order["tenant_id"], order["target_id"]
                )
                policy = evaluate_gateway_policy(
                    action=order["action"],
                    mode=order["mode"],
                    target_id=order["target_id"],
                    required_approvals=int(order["required_approvals"]),
                    asset_metadata=persisted_policy,
                    escalation_threshold=self.risk_escalation_threshold,
                    deception_allowlist=self.deception_target_allowlist,
                )
                if policy["decision"] != "ALLOW":
                    self._emit_or_defer_rejection(
                        {
                            **summary,
                            "policy_decision": policy["decision"],
                            "protected_classes": policy["protected_classes"],
                        },
                        policy["reason"],
                        deferred,
                    )
                    err_cls = policy["error_cls"] or ProtectedAssetSafeStopError
                    raise err_cls(policy["reason"])

                order_tier = str(order["priority_tier"] or "standard")
                budget_bucket = self._assert_blast_radius_available(
                    order["mode"],
                    ts,
                    summary,
                    priority_tier=order_tier,
                    defer_queue=deferred,
                )

                active_approvers = self._get_active_approver_pubkeys(oid)

                try:
                    self._conn.execute(
                        """
                        INSERT INTO execution_ledger
                            (order_id, mode, target_id, executed_at, lease_nonce,
                             budget_bucket)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            oid,
                            order["mode"],
                            order["target_id"],
                            ts,
                            stored_token,
                            budget_bucket,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    reason = f"Execution lease replay blocked for order {oid!r}"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason) from exc

                ttl_raw = order["ttl_seconds"]
                ttl_val = int(ttl_raw) if ttl_raw is not None else None
                containment_expires_at = (
                    ts + ttl_val if ttl_val is not None else None
                )
                self._conn.execute(
                    """
                    UPDATE orders
                    SET status = 'executed',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        containment_status = 'applied',
                        containment_expires_at = ?,
                        applied_at = ?
                    WHERE order_id = ?
                    """,
                    (containment_expires_at, ts, oid),
                )
                self._conn.execute(
                    """
                    INSERT INTO target_transitions
                        (tenant_id, target_id, last_state, transitioned_at)
                    VALUES (?, ?, 'applied', ?)
                    ON CONFLICT(tenant_id, target_id) DO UPDATE SET
                        last_state='applied', transitioned_at=excluded.transitioned_at
                    """,
                    (order["tenant_id"], order["target_id"], ts),
                )
                receipt_body: dict[str, Any] = {
                    "order_id": oid,
                    "collector_id": order["collector_id"],
                    "tenant_id": order["tenant_id"],
                    "action": order["action"],
                    "mode": order["mode"],
                    "priority_tier": order_tier,
                    "budget_bucket": budget_bucket,
                    "target_id": order["target_id"],
                    "evidence_sha256": order["evidence_sha256"],
                    "order_digest": order["order_digest"],
                    "approver_pubkeys": active_approvers,
                    "executed_at": ts,
                    "lease_nonce": stored_token,
                    "status": "executed",
                    "containment_status": "applied",
                    "ttl_seconds": ttl_val,
                    "expires_at": containment_expires_at,
                }
                receipt = self._append_audit_receipt_tx(
                    receipt_body,
                    actor_id=str(order["collector_id"]),
                    reason="authorized_execution",
                    created_at=ts,
                )
        finally:
            self._flush_deferred_rejections(deferred)

        if order["action"] == DECEPTION_ACTION and self.illusionist is not None:
            deception_receipt = self.illusionist.handle_redirect(
                trigger=DECEPTION_ACTION,
                target_id=str(order["target_id"]),
                actor_id=str(order["collector_id"]),
                order_id=oid,
                nonce=stored_token,
            )
            receipt["deception_receipt"] = deception_receipt
            return receipt

        if executor is not None:
            if self.in_transaction:
                raise RuntimeError("Executor callback must never run inside DB tx")
            try:
                callback_result = executor(dict(receipt))
            except Exception as exc:
                try:
                    self.record_failed_run(
                        {
                            "order_id": oid,
                            "stage": "executor_callback",
                            "error_type": type(exc).__name__,
                            "sanitized": True,
                            "redacted": True,
                        },
                        reason=f"Executor callback failed: {type(exc).__name__}",
                    )
                except OSError:
                    pass
                raise
            receipt["executor_result"] = callback_result

        return receipt

    def route_silent_duress_redirect(
        self,
        duress_result: Mapping[str, Any],
        *,
        target_id: str,
        tenant_id: str = "tenant-lab",
        order_id: str | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Route MonolithVault SILENT_DURESS_REDIRECT to isolated IllusionistEngine."""
        if not isinstance(duress_result, Mapping):
            raise TypeError("duress_result must be a mapping")
        if (
            duress_result.get("status") != "SILENT_DURESS_REDIRECT"
            or duress_result.get("route") != "DECEPTION_ZONE"
            or duress_result.get("covert_alarm") is not True
            or duress_result.get("approved") is not False
        ):
            raise ValueError(
                "duress_result must have status='SILENT_DURESS_REDIRECT', "
                "route='DECEPTION_ZONE', covert_alarm=True, approved=False"
            )
        if self.illusionist is None:
            raise ProtectedAssetSafeStopError(
                "No isolated IllusionistEngine configured for SILENT_DURESS_REDIRECT"
            )
        tid = validate_ascii_identifier(target_id, "target_id")
        ten = validate_ascii_identifier(tenant_id, "tenant_id")
        oid = (
            validate_ascii_identifier(order_id, "order_id")
            if order_id is not None
            else None
        )
        ts = self._now(now_ts)

        deception_receipt = self.illusionist.handle_duress_result(
            duress_result, target_id=tid, order_id=oid
        )
        actor_id = "duress-signer"
        signer_ids = duress_result.get("signer_ids")
        if (
            isinstance(signer_ids, Sequence)
            and not isinstance(signer_ids, (str, bytes))
            and signer_ids
        ):
            actor_id = str(signer_ids[0])
        elif isinstance(duress_result.get("receipt"), Mapping):
            actor_id = str(duress_result["receipt"].get("actor_id", actor_id))

        receipt_body: dict[str, Any] = {
            "order_id": oid,
            "tenant_id": ten,
            "target_id": tid,
            "action": DECEPTION_ACTION,
            "status": "silent_duress_redirect",
            "zone": "DECEPTION_ZONE",
            "production_access": False,
            "egress_blocked": True,
            "zero_real_data": True,
            "production_containment_executed": False,
            "covert_alarm": True,
            "canary_token": deception_receipt["canary_token"],
            "nonce": duress_result.get("nonce"),
            "executed_at": ts,
        }
        with self._write_tx():
            audit_receipt = self._append_audit_receipt_tx(
                receipt_body,
                actor_id=actor_id,
                reason="silent_duress_redirect",
                created_at=ts,
            )

        return {
            "status": "SILENT_DURESS_REDIRECT",
            "zone": "DECEPTION_ZONE",
            "covert_alarm": True,
            "production_access": False,
            "production_containment_executed": False,
            "deception_receipt": deception_receipt,
            "audit_receipt": audit_receipt,
        }

    def get_containment_state(self, order_id: str) -> dict[str, Any]:
        """Return durable containment lifecycle state for an order."""
        oid = validate_ascii_identifier(order_id, "order_id")
        order_row = self._conn.execute(
            """
            SELECT order_id, status, ttl_seconds, containment_status,
                   containment_expires_at, rolled_back_at, rollback_reason
            FROM orders
            WHERE order_id = ?
            """,
            (oid,),
        ).fetchone()
        if order_row is None:
            raise KeyError(f"Unknown order_id: {oid!r}")
        c_status = order_row["containment_status"] or (
            "applied" if order_row["status"] == "executed" else "pending"
        )
        return {
            "order_id": str(order_row["order_id"]),
            "order_status": str(order_row["status"]),
            "status": str(c_status),
            "ttl_seconds": (
                int(order_row["ttl_seconds"])
                if order_row["ttl_seconds"] is not None
                else None
            ),
            "expires_at": (
                int(order_row["containment_expires_at"])
                if order_row["containment_expires_at"] is not None
                else None
            ),
            "rolled_back_at": (
                int(order_row["rolled_back_at"])
                if order_row["rolled_back_at"] is not None
                else None
            ),
            "rollback_reason": order_row["rollback_reason"],
        }

    def rollback_order(
        self,
        *,
        order_id: str,
        approver_pubkey_hex: str,
        signature_hex: str,
        reason: str = "operator_rollback",
        nonce: str | None = None,
        actor_id: str | None = None,
        require_bound_rollback: bool = False,
        now_ts: int | None = None,
        executor: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        """Signed rollback (applied -> rolled_back); cap-free, optional binding."""
        ts = self._now(now_ts)
        if not isinstance(reason, str):
            raise TypeError(
                f"Expected str for 'reason', got {type(reason).__name__}"
            )
        clean_reason = reason.strip() or "operator_rollback"
        if not clean_reason.isascii():
            raise GatewayValidationError(
                "Rollback 'reason' rejected: must contain ASCII characters only"
            )
        summary = {
            "stage": "rollback",
            "order_id": str(order_id),
            "reason": clean_reason,
        }
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        pub_norm = _validate_hex_bytes(
            approver_pubkey_hex, 32, "approver public key"
        ).hex()
        summary["approver_pubkey_hex"] = pub_norm

        is_bound = (
            require_bound_rollback or nonce is not None or actor_id is not None
        )
        bound_nonce: str | None = None
        resolved_actor = pub_norm[:16]
        if is_bound:
            if not nonce or not actor_id:
                err_msg = "Bound rollback requires both 'nonce' and 'actor_id'"
                self._reject_to_analyst_queue(summary, err_msg)
                raise GatewayValidationError(err_msg)
            bound_nonce = self._validate_identifier_or_reject(nonce, "nonce", summary)
            resolved_actor = self._validate_identifier_or_reject(
                actor_id, "actor_id", summary
            )
            summary["nonce"] = bound_nonce
            summary["actor_id"] = resolved_actor

        deferred: list[tuple[Mapping[str, Any], str]] = []
        rollback_id = f"rb-{secrets.token_hex(8)}"
        receipt: dict[str, Any] = {}
        try:
            with self._write_tx():
                order_row = self._conn.execute(
                    "SELECT * FROM orders WHERE order_id = ?",
                    (oid,),
                ).fetchone()
                if order_row is None:
                    raise KeyError(f"Unknown order_id: {oid!r}")

                approver_row = self._conn.execute(
                    "SELECT * FROM approver_keys WHERE pubkey_hex = ?",
                    (pub_norm,),
                ).fetchone()
                if approver_row is None:
                    err_msg = f"Unknown approver public key {pub_norm[:12]}..."
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise EvidenceSignatureError(err_msg)
                if approver_row["revoked"] == 1 or self._is_approver_revoked_external(
                    pub_norm
                ):
                    err_msg = f"Revoked approver public key {pub_norm[:12]}... rejected"
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise KeyRevokedError(err_msg)

                if is_bound:
                    assert bound_nonce is not None
                    nonce_row = self._conn.execute(
                        "SELECT nonce FROM used_nonces WHERE scope = ? AND nonce = ?",
                        ("rollback", bound_nonce),
                    ).fetchone()
                    if nonce_row is not None:
                        err_msg = f"Replay blocked: rollback nonce {bound_nonce!r}"
                        self._emit_or_defer_rejection(summary, err_msg, deferred)
                        raise EvidenceReplayError(err_msg)
                    msg = bound_rollback_message(
                        order_id=oid,
                        order_digest=str(order_row["order_digest"]),
                        target_id=str(order_row["target_id"]),
                        nonce=bound_nonce,
                        actor_id=resolved_actor,
                        reason=clean_reason,
                    )
                else:
                    msg = rollback_message(
                        oid, str(order_row["order_digest"]), clean_reason
                    )

                try:
                    verify_ed25519_signature(pub_norm, msg, signature_hex)
                except (EvidenceSignatureError, TypeError) as exc:
                    self._emit_or_defer_rejection(summary, str(exc), deferred)
                    raise

                current_state = order_row["containment_status"] or (
                    "applied" if order_row["status"] == "executed" else "pending"
                )
                if current_state != "applied":
                    err_msg = (
                        f"Cannot roll back order {oid!r}: containment status is "
                        f"{current_state!r} (expected 'applied')"
                    )
                    self._emit_or_defer_rejection(summary, err_msg, deferred)
                    raise GatewayValidationError(err_msg)

                self._assert_hysteresis_clear(
                    tenant_id=str(order_row["tenant_id"]),
                    target_id=str(order_row["target_id"]),
                    required_prior_state="applied",
                    now_ts=ts,
                    proposal=summary,
                    defer_queue=deferred,
                )

                if is_bound and bound_nonce is not None:
                    self._conn.execute(
                        "INSERT INTO used_nonces (scope, nonce, used_at) "
                        "VALUES (?, ?, ?)",
                        ("rollback", bound_nonce, ts),
                    )
                self._conn.execute(
                    """
                    UPDATE orders
                    SET containment_status = 'rolled_back',
                        rolled_back_at = ?,
                        rollback_reason = ?
                    WHERE order_id = ?
                    """,
                    (ts, clean_reason, oid),
                )
                self._conn.execute(
                    """
                    INSERT INTO rollback_ledger (
                        rollback_id, order_id, target_id, tenant_id, action,
                        approver_pubkey_hex, signature_hex, reason,
                        transition_status, transitioned_at, nonce, actor_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'rolled_back', ?, ?, ?)
                    """,
                    (
                        rollback_id,
                        oid,
                        order_row["target_id"],
                        order_row["tenant_id"],
                        order_row["action"],
                        pub_norm,
                        signature_hex.strip().lower(),
                        clean_reason,
                        ts,
                        bound_nonce,
                        resolved_actor,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO target_transitions
                        (tenant_id, target_id, last_state, transitioned_at)
                    VALUES (?, ?, 'rolled_back', ?)
                    ON CONFLICT(tenant_id, target_id) DO UPDATE SET
                        last_state='rolled_back',
                        transitioned_at=excluded.transitioned_at
                    """,
                    (order_row["tenant_id"], order_row["target_id"], ts),
                )
                receipt_body: dict[str, Any] = {
                    "rollback_id": rollback_id,
                    "order_id": oid,
                    "tenant_id": order_row["tenant_id"],
                    "target_id": order_row["target_id"],
                    "action": f"rollback:{order_row['action']}",
                    "previous_status": "applied",
                    "status": "rolled_back",
                    "containment_status": "rolled_back",
                    "approver_pubkey_hex": pub_norm,
                    "nonce": bound_nonce,
                    "rolled_back_at": ts,
                    "consumes_blast_radius_cap": False,
                }
                receipt = self._append_audit_receipt_tx(
                    receipt_body,
                    actor_id=resolved_actor,
                    reason=clean_reason,
                    created_at=ts,
                )
        finally:
            self._flush_deferred_rejections(deferred)

        if executor is not None:
            if self.in_transaction:
                raise RuntimeError("Executor callback must never run inside DB tx")
            callback_result = executor(dict(receipt))
            receipt["executor_result"] = callback_result

        return receipt

    def expire_stale_containments(
        self,
        *,
        now_ts: int | None = None,
        executor: Callable[[dict[str, Any]], Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Expire elapsed TTL containments and route to human review (no reconnect)."""
        ts = self._now(now_ts)
        expired_items: list[dict[str, Any]] = []
        with self._write_tx():
            due_rows = self._conn.execute(
                """
                SELECT order_id, tenant_id, target_id, action,
                       ttl_seconds, containment_expires_at
                FROM orders
                WHERE containment_status = 'applied'
                  AND containment_expires_at IS NOT NULL
                  AND containment_expires_at <= ?
                ORDER BY containment_expires_at, order_id
                """,
                (ts,),
            ).fetchall()
            for due in due_rows:
                exp_ts = int(due["containment_expires_at"])
                if exp_ts <= ts:
                    oid = str(due["order_id"])
                    rollback_id = f"exp-{secrets.token_hex(8)}"
                    reason = "ttl_expired_human_review_required"
                    self._conn.execute(
                        """
                        UPDATE orders
                        SET containment_status = 'expired',
                            rolled_back_at = ?,
                            rollback_reason = ?
                        WHERE order_id = ? AND containment_status = 'applied'
                        """,
                        (ts, reason, oid),
                    )
                    self._conn.execute(
                        """
                        INSERT INTO rollback_ledger (
                            rollback_id, order_id, target_id, tenant_id, action,
                            approver_pubkey_hex, signature_hex, reason,
                            transition_status, transitioned_at, nonce, actor_id
                        )
                        VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, 'expired', ?, NULL, ?)
                        """,
                        (
                            rollback_id,
                            oid,
                            due["target_id"],
                            due["tenant_id"],
                            due["action"],
                            reason,
                            ts,
                            "system:ttl_monitor",
                        ),
                    )
                    self._conn.execute(
                        """
                        INSERT INTO target_transitions
                            (tenant_id, target_id, last_state, transitioned_at)
                        VALUES (?, ?, 'expired', ?)
                        ON CONFLICT(tenant_id, target_id) DO UPDATE SET
                            last_state='expired',
                            transitioned_at=excluded.transitioned_at
                        """,
                        (due["tenant_id"], due["target_id"], ts),
                    )
                    body: dict[str, Any] = {
                        "rollback_id": rollback_id,
                        "order_id": oid,
                        "tenant_id": due["tenant_id"],
                        "target_id": due["target_id"],
                        "action": f"expire:{due['action']}",
                        "previous_status": "applied",
                        "status": "expired",
                        "containment_status": "expired",
                        "ttl_seconds": (
                            int(due["ttl_seconds"])
                            if due["ttl_seconds"] is not None
                            else None
                        ),
                        "expires_at": exp_ts,
                        "expired_at": ts,
                        "consumes_blast_radius_cap": False,
                        "auto_reconnect": False,
                        "requires_human_review": True,
                        "routed_to_analyst_queue": True,
                        "next_action": "human_review_required",
                    }
                    chained = self._append_audit_receipt_tx(
                        body,
                        actor_id="system:ttl_monitor",
                        reason=reason,
                        created_at=ts,
                    )
                    expired_items.append(chained)

        # Route expired containments to AnalystQueue outside the SQLite transaction.
        for item in expired_items:
            self.analyst_queue.enqueue_rejected_proposal(
                {
                    "stage": "ttl_expired",
                    "order_id": item["order_id"],
                    "target_id": item["target_id"],
                    "tenant_id": item["tenant_id"],
                    "auto_reconnect": False,
                    "requires_human_review": True,
                    "receipt_sha256": item["receipt_sha256"],
                },
                rejected_by="gateway",
                reason="ttl_expired_human_review_required",
                proposal_type="action",
            )

        if executor is not None:
            if self.in_transaction:
                raise RuntimeError("Executor callback must never run inside DB tx")
            for item in expired_items:
                item["executor_result"] = executor(dict(item))

        return expired_items

    def record_failed_run(
        self,
        run_record: Mapping[str, Any],
        *,
        reason: str = "failed_execution",
    ) -> dict[str, Any]:
        """Route a sanitized failed run into QuarantineQueue (rejects raw/PII)."""
        return self.quarantine_queue.enqueue(
            run_record,
            category="failed_run",
            reason=reason,
        )
