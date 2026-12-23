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
import re
import secrets
import sqlite3
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gateway.rev_c_controls import AnalystQueue, ControlPlaneError, QuarantineQueue

STRICT_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_VALID_MODES: frozenset[str] = frozenset({"auto", "approved"})
_EVIDENCE_ID_KEYS: tuple[str, ...] = ("target", "target_id", "entity_id", "tenant_id")
_SECONDS_PER_HOUR = 3600
_MAX_JSON_DEPTH = 64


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
) -> str:
    body = {
        "action": action,
        "collector_id": collector_id,
        "evidence_sha256": evidence_sha256,
        "mode": mode,
        "order_id": order_id,
        "required_approvals": required_approvals,
        "target_id": target_id,
        "tenant_id": tenant_id,
    }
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
        auto_cap_per_hour: int = 5,
        approved_cap_per_hour: int = 3,
        lease_seconds: int = 60,
    ) -> None:
        self.auto_cap_per_hour = require_strict_int(
            auto_cap_per_hour, "auto_cap_per_hour", minimum=1
        )
        self.approved_cap_per_hour = require_strict_int(
            approved_cap_per_hour, "approved_cap_per_hour", minimum=1
        )
        self.lease_seconds = require_strict_int(
            lease_seconds, "lease_seconds", minimum=1
        )
        self.db_path = str(db_path)
        self.kill_switch_file = kill_switch_file
        self.analyst_queue = (
            analyst_queue if analyst_queue is not None else AnalystQueue()
        )
        self.quarantine_queue = (
            quarantine_queue if quarantine_queue is not None else QuarantineQueue()
        )

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path, timeout=30.0, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=10000")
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
        deadline = time.monotonic() + 10.0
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
                    lease_expires_at INTEGER
                )
                """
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
                    lease_nonce TEXT UNIQUE
                )
                """
            )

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
        """Durably engage the kill switch in SQLite (and optional lockfile)."""
        ts = self._now(now_ts)
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO gateway_state (key, value, updated_at, reason)
                VALUES ('kill_switch', '1', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value='1', updated_at=excluded.updated_at, reason=excluded.reason
                """,
                (ts, reason.strip() or "operator_kill_switch"),
            )
        if self.kill_switch_file is not None:
            self.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
            self.kill_switch_file.write_text(
                reason.strip() or "operator_kill_switch", encoding="utf-8"
            )

    def clear_kill_switch(self, *, now_ts: int | None = None) -> None:
        """Clear the SQLite kill switch flag and optional lockfile."""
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
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
            self.kill_switch_file.unlink()

    def is_kill_switch_engaged(self) -> bool:
        """Return True if either the SQLite flag or out-of-band lockfile is active."""
        if self.kill_switch_file is not None and self.kill_switch_file.exists():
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
        """Durably revoke a collector key across intake, approval, and execution."""
        cid = validate_ascii_identifier(collector_id, "collector_id")
        ts = self._now(now_ts)
        with self._write_tx():
            cur = self._conn.execute(
                """
                UPDATE collector_keys
                SET revoked = 1, revoked_at = ?, revoke_reason = ?
                WHERE collector_id = ?
                """,
                (ts, reason.strip() or "revoked", cid),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown collector_id: {cid!r}")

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
        """Durably revoke an approver public key."""
        pub_norm = _validate_hex_bytes(pubkey_hex, 32, "approver public key").hex()
        ts = self._now(now_ts)
        with self._write_tx():
            cur = self._conn.execute(
                """
                UPDATE approver_keys
                SET revoked = 1, revoked_at = ?, revoke_reason = ?
                WHERE pubkey_hex = ?
                """,
                (ts, reason.strip() or "revoked", pub_norm),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown approver pubkey_hex: {pub_norm!r}")

    def _get_active_collector(
        self,
        collector_id: str,
        proposal: Mapping[str, Any],
        stage: str,
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> sqlite3.Row:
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
            WHERE mode = ? AND executed_at > ?
            """,
            (mode, window_start),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _assert_blast_radius_available(
        self,
        mode: str,
        now_ts: int,
        proposal: Mapping[str, Any],
        *,
        defer_queue: list[tuple[Mapping[str, Any], str]] | None = None,
    ) -> None:
        cap = (
            self.auto_cap_per_hour if mode == "auto" else self.approved_cap_per_hour
        )
        used = self._executions_in_last_hour(mode, now_ts)
        if used >= cap:
            reason = (
                f"Blast-radius cap exhausted for mode={mode!r}: "
                f"{used}/{cap} executions in trailing 1h"
            )
            self._emit_or_defer_rejection(proposal, reason, defer_queue)
            raise BlastRadiusExceededError(reason)

    def _count_valid_approvals(self, order_id: str) -> int:
        row = self._conn.execute(
            """
            SELECT COUNT(DISTINCT oa.approver_pubkey_hex) AS cnt
            FROM order_approvals oa
            JOIN approver_keys ak ON ak.pubkey_hex = oa.approver_pubkey_hex
            WHERE oa.order_id = ? AND ak.revoked = 0
            """,
            (order_id,),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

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
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Verify collector signature, IDs, and canonical dedup, then store order."""
        ts = self._now(now_ts)
        req_approvals = require_strict_int(
            required_approvals, "required_approvals", minimum=0
        )
        if not isinstance(raw_evidence, bytes):
            raise TypeError(
                f"Expected bytes raw_evidence, got {type(raw_evidence).__name__}"
            )
        if mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")

        summary = {
            "stage": "intake",
            "order_id": str(order_id),
            "collector_id": str(collector_id),
            "target_id": str(target_id),
            "tenant_id": str(tenant_id),
            "action": str(action),
            "mode": mode,
        }
        oid = self._validate_identifier_or_reject(order_id, "order_id", summary)
        cid = self._validate_identifier_or_reject(collector_id, "collector_id", summary)
        tid = self._validate_identifier_or_reject(target_id, "target_id", summary)
        ten = self._validate_identifier_or_reject(tenant_id, "tenant_id", summary)
        act = self._validate_identifier_or_reject(action, "action", summary)
        self._assert_kill_switch_open(summary)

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
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            "required_approvals": req_approvals,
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
                if approver["revoked"] == 1:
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

                    self._assert_blast_radius_available(
                        order["mode"], ts, summary, defer_queue=deferred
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

                self._assert_blast_radius_available(
                    order["mode"], ts, summary, defer_queue=deferred
                )

                try:
                    self._conn.execute(
                        """
                        INSERT INTO execution_ledger
                            (order_id, mode, target_id, executed_at, lease_nonce)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (oid, order["mode"], order["target_id"], ts, stored_token),
                    )
                except sqlite3.IntegrityError as exc:
                    reason = f"Execution lease replay blocked for order {oid!r}"
                    self._emit_or_defer_rejection(summary, reason, deferred)
                    raise LeaseExpiredError(reason) from exc

                self._conn.execute(
                    """
                    UPDATE orders
                    SET status = 'executed', lease_token = NULL, lease_expires_at = NULL
                    WHERE order_id = ?
                    """,
                    (oid,),
                )
        finally:
            self._flush_deferred_rejections(deferred)

        receipt: dict[str, Any] = {
            "order_id": oid,
            "mode": order["mode"],
            "target_id": order["target_id"],
            "executed_at": ts,
            "lease_nonce": stored_token,
            "status": "executed",
        }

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
