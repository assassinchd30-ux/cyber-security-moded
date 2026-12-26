"""M16b Chameleon Stealth Layer and DriftAutoTightener.

PROTOTYPE / LAB — strictly defensive, pure stdlib (+ already-installed
`cryptography` Ed25519 verification):
- `DarkPlaneSPAGate`: Single Packet Authorization gate with tight replay window
  (default ±30s), bounded nonce cache, `ed25519` / `hmac-sha256` verification,
  and identical silent-drop envelopes on all failures (zero error-oracle leak).
- `IllusionistEngine`: Strictly isolated deception zone enforcing Z3 Theorem T7
  (`zone="DECEPTION_ZONE"`, `production_access=False`, `egress_blocked=True`,
  `zero_real_data=True`), handling both `DECEPTION_REDIRECT` and
  `SILENT_DURESS_REDIRECT` with deterministic RFC 5737 / `.invalid` decoys and
  watermarked canary tokens.
- `PhantomMorphingShield`: Constant generic error envelopes (no state/model
  enumeration) plus deterministic per-epoch header/watermark rotation without
  altering underlying JSON schema contracts.
- `DriftAutoTightener`: Sliding-window drift monitor over L1/L2 disagreement
  rate, invalid-JSON rate, and ECE that strictly tightens (never loosens below
  baseline), pauses auto-containment with hysteresis cooldown, and never
  overrides Kill Switch (T1), OT/ICS Safe-Stop (T2), or Cap-Free Rollback (T5).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from gateway.policy_check import DECEPTION_ACTION, DEFAULT_SIG_ALG

SPA_ACTION_ALLOW = "ALLOW"
SPA_ACTION_DROP_SILENT = "DROP_SILENT"
SPA_DEFAULT_WINDOW_SECONDS = 30
SPA_DEFAULT_MAX_NONCES = 4096
SPA_SUPPORTED_SIG_ALGS: frozenset[str] = frozenset({"ed25519", "hmac-sha256"})

DEFAULT_EXTERNAL_ERROR_CODE = "E_REQUEST_UNAVAILABLE"
DEFAULT_EXTERNAL_ERROR_MESSAGE = "Request could not be completed"

DECEPTION_ZONE = "DECEPTION_ZONE"
DECEPTION_TRIGGER_REDIRECT = DECEPTION_ACTION
DECEPTION_TRIGGER_DURESS = "SILENT_DURESS_REDIRECT"
DECEPTION_VALID_TRIGGERS: frozenset[str] = frozenset(
    {DECEPTION_TRIGGER_REDIRECT, DECEPTION_TRIGGER_DURESS}
)

_SILENT_DROP_ENVELOPE: dict[str, Any] = {
    "status": SPA_ACTION_DROP_SILENT,
    "authorized": False,
    "response": "",
}
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_128_RE = re.compile(r"^[0-9a-f]{128}$")
_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_SUPPORTED_PROFILES: tuple[str, ...] = ("alpha-01", "bravo-02", "charlie-03", "delta-04")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_strict_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if not _is_strict_int(value):
        raise TypeError(f"{name} must be a strict int (bool rejected)")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _require_unit_threshold(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite float in (0.0, 1.0] (bool rejected)")
    num = float(value)
    if not math.isfinite(num) or not 0.0 < num <= 1.0:
        raise ValueError(f"{name} must be finite in (0.0, 1.0], got {value!r}")
    return num


def _require_ascii_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ASCII_ID_RE.fullmatch(value):
        raise ValueError(f"{name} must match strict ASCII identifier policy")
    return value


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _silent_drop() -> dict[str, Any]:
    return dict(_SILENT_DROP_ENVELOPE)


# ---------------------------------------------------------------------------
# 1. DarkPlaneSPAGate (Single Packet Authorization, zero error-oracle leak)
# ---------------------------------------------------------------------------


def spa_knock_signing_bytes(
    *,
    timestamp: int,
    nonce: str,
    client_id: str,
    target_service: str,
    sig_alg: str,
) -> bytes:
    """Return canonical ASCII bytes signed/MACed for a SPA knock token."""
    ts = _require_strict_int(timestamp, "timestamp", minimum=0)
    non = _require_ascii_id(nonce, "nonce")
    cid = _require_ascii_id(client_id, "client_id")
    svc = _require_ascii_id(target_service, "target_service")
    alg = sig_alg.strip().lower() if isinstance(sig_alg, str) else ""
    if alg not in SPA_SUPPORTED_SIG_ALGS:
        raise ValueError(
            f"Unsupported sig_alg {sig_alg!r}; expected one of "
            f"{sorted(SPA_SUPPORTED_SIG_ALGS)}"
        )
    return f"spa_v1:{alg}:{ts}:{non}:{cid}:{svc}".encode("ascii")


def build_spa_knock_token(
    *,
    client_id: str,
    target_service: str,
    timestamp: int,
    nonce: str,
    sig_alg: str,
    signing_key: ed25519.Ed25519PrivateKey | bytes,
) -> dict[str, Any]:
    """Construct a signed SPA knock token using ed25519 or hmac-sha256."""
    alg = sig_alg.strip().lower()
    msg = spa_knock_signing_bytes(
        timestamp=timestamp,
        nonce=nonce,
        client_id=client_id,
        target_service=target_service,
        sig_alg=alg,
    )
    if alg == DEFAULT_SIG_ALG:
        if not isinstance(signing_key, ed25519.Ed25519PrivateKey):
            raise TypeError("ed25519 signing_key must be Ed25519PrivateKey")
        sig_hex = signing_key.sign(msg).hex()
    else:
        if not isinstance(signing_key, bytes) or len(signing_key) < 16:
            raise ValueError("hmac-sha256 signing_key must be bytes of length >= 16")
        sig_hex = hmac.new(signing_key, msg, hashlib.sha256).hexdigest()

    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "client_id": client_id,
        "target_service": target_service,
        "sig_alg": alg,
        "signature": sig_hex,
    }


class DarkPlaneSPAGate:
    """Single Packet Authorization gate failing silently with zero oracle leakage."""

    def __init__(
        self,
        *,
        window_seconds: int = SPA_DEFAULT_WINDOW_SECONDS,
        max_tracked_nonces: int = SPA_DEFAULT_MAX_NONCES,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.window_seconds = _require_strict_int(
            window_seconds, "window_seconds", minimum=1, maximum=300
        )
        self.max_tracked_nonces = _require_strict_int(
            max_tracked_nonces, "max_tracked_nonces", minimum=1
        )
        self._clock = clock
        self._clients: dict[str, dict[str, Any]] = {}
        self._seen_nonces: OrderedDict[tuple[str, str], int] = OrderedDict()

    def _now(self, now_ts: int | None) -> int:
        if now_ts is not None:
            return _require_strict_int(now_ts, "now_ts", minimum=0)
        if self._clock is not None:
            return _require_strict_int(self._clock(), "clock()", minimum=0)
        return int(time.time())

    def register_ed25519_client(
        self,
        client_id: str,
        pubkey_hex: str,
        *,
        allowed_services: Sequence[str] | None = None,
    ) -> None:
        """Register an authorized Ed25519 SPA client."""
        cid = _require_ascii_id(client_id, "client_id")
        if not isinstance(pubkey_hex, str):
            raise TypeError("pubkey_hex must be a 64-char hex str")
        pub_norm = pubkey_hex.strip().lower()
        if not _HEX_64_RE.fullmatch(pub_norm):
            raise ValueError("pubkey_hex must be a 64-char hex Ed25519 public key")
        pub_obj = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_norm))
        services = (
            frozenset(_require_ascii_id(s, "service") for s in allowed_services)
            if allowed_services is not None
            else None
        )
        self._clients[cid] = {
            "sig_alg": "ed25519",
            "key": pub_obj,
            "allowed_services": services,
        }

    def register_hmac_client(
        self,
        client_id: str,
        secret_key: bytes,
        *,
        allowed_services: Sequence[str] | None = None,
    ) -> None:
        """Register an authorized HMAC-SHA256 SPA client."""
        cid = _require_ascii_id(client_id, "client_id")
        if not isinstance(secret_key, bytes) or len(secret_key) < 16:
            raise ValueError("secret_key must be bytes of length >= 16")
        services = (
            frozenset(_require_ascii_id(s, "service") for s in allowed_services)
            if allowed_services is not None
            else None
        )
        self._clients[cid] = {
            "sig_alg": "hmac-sha256",
            "key": secret_key,
            "allowed_services": services,
        }

    def _prune_nonces(self, now_val: int) -> None:
        cutoff = now_val - self.window_seconds
        expired_keys = [
            key for key, seen_ts in self._seen_nonces.items() if seen_ts < cutoff
        ]
        for key in expired_keys:
            self._seen_nonces.pop(key, None)

    def verify_knock(
        self,
        token: Any,
        *,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Validate a knock token; return identical DROP_SILENT on any failure."""
        try:
            now_val = self._now(now_ts)
        except (TypeError, ValueError):
            return _silent_drop()

        if not isinstance(token, Mapping):
            return _silent_drop()

        required_keys = (
            "timestamp",
            "nonce",
            "client_id",
            "target_service",
            "sig_alg",
            "signature",
        )
        if any(k not in token for k in required_keys):
            return _silent_drop()

        raw_ts = token.get("timestamp")
        raw_nonce = token.get("nonce")
        raw_client = token.get("client_id")
        raw_service = token.get("target_service")
        raw_alg = token.get("sig_alg")
        raw_sig = token.get("signature")

        if not _is_strict_int(raw_ts) or raw_ts < 0:
            return _silent_drop()
        if not isinstance(raw_nonce, str) or not _ASCII_ID_RE.fullmatch(raw_nonce):
            return _silent_drop()
        if not isinstance(raw_client, str) or not _ASCII_ID_RE.fullmatch(raw_client):
            return _silent_drop()
        if not isinstance(raw_service, str) or not _ASCII_ID_RE.fullmatch(raw_service):
            return _silent_drop()
        if not isinstance(raw_alg, str) or not isinstance(raw_sig, str):
            return _silent_drop()

        alg = raw_alg.strip().lower()
        sig_norm = raw_sig.strip().lower()
        if alg not in SPA_SUPPORTED_SIG_ALGS:
            return _silent_drop()

        # Tight symmetric replay window catches both expired and future-skewed knocks.
        if abs(now_val - raw_ts) > self.window_seconds:
            return _silent_drop()

        client = self._clients.get(raw_client)
        if client is None or client["sig_alg"] != alg:
            return _silent_drop()

        allowed_services = client["allowed_services"]
        if allowed_services is not None and raw_service not in allowed_services:
            return _silent_drop()

        self._prune_nonces(now_val)
        nonce_key = (raw_client, raw_nonce)
        if nonce_key in self._seen_nonces:
            return _silent_drop()

        msg = f"spa_v1:{alg}:{raw_ts}:{raw_nonce}:{raw_client}:{raw_service}".encode(
            "ascii"
        )
        if alg == "ed25519":
            if not _HEX_128_RE.fullmatch(sig_norm):
                return _silent_drop()
            try:
                client["key"].verify(bytes.fromhex(sig_norm), msg)
            except (ValueError, InvalidSignature):
                return _silent_drop()
        else:
            if not _HEX_64_RE.fullmatch(sig_norm):
                return _silent_drop()
            expected_mac = hmac.new(client["key"], msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, sig_norm):
                return _silent_drop()

        # Track replay nonce within bounded capacity (evict oldest entry if full).
        while len(self._seen_nonces) >= self.max_tracked_nonces:
            self._seen_nonces.popitem(last=False)
        self._seen_nonces[nonce_key] = raw_ts

        return {
            "status": SPA_ACTION_ALLOW,
            "authorized": True,
            "client_id": raw_client,
            "target_service": raw_service,
            "sig_alg": alg,
            "nonce": raw_nonce,
            "timestamp": raw_ts,
        }


# ---------------------------------------------------------------------------
# 2. PhantomMorphingShield (constant errors + epoch watermark rotation)
# ---------------------------------------------------------------------------


class PhantomMorphingShield:
    """Control-plane anti-fingerprinting without breaking JSON schema contracts."""

    def __init__(
        self,
        *,
        epoch_salt: bytes | None = None,
        error_code: str = DEFAULT_EXTERNAL_ERROR_CODE,
        error_message: str = DEFAULT_EXTERNAL_ERROR_MESSAGE,
    ) -> None:
        if epoch_salt is not None and (
            not isinstance(epoch_salt, bytes) or len(epoch_salt) < 8
        ):
            raise ValueError("epoch_salt must be bytes of length >= 8")
        if not isinstance(error_code, str) or not error_code.strip():
            raise ValueError("error_code must be a non-empty string")
        if not isinstance(error_message, str) or not error_message.strip():
            raise ValueError("error_message must be a non-empty string")
        self._epoch_salt = (
            epoch_salt if epoch_salt is not None else secrets.token_bytes(32)
        )
        self.error_code = error_code.strip()
        self.error_message = error_message.strip()

    def normalize_error(
        self,
        exc: BaseException | str | None = None,
    ) -> dict[str, Any]:
        """Collapse any internal error into one constant generic external envelope."""
        _ = exc  # Intentionally discarded to prevent error-oracle leakage.
        return {
            "status": "error",
            "code": self.error_code,
            "message": self.error_message,
        }

    def epoch_headers(
        self,
        *,
        epoch: int,
        context_key: str = "default",
    ) -> dict[str, str]:
        """Deterministically rotate non-security-critical decoy headers per epoch."""
        ep = _require_strict_int(epoch, "epoch", minimum=0)
        ctx = str(context_key).strip() or "default"
        digest = hashlib.sha256(
            self._epoch_salt + f":{ep}:{ctx}".encode()
        ).hexdigest()
        profile_idx = int(digest[:2], 16) % len(_SUPPORTED_PROFILES)
        return {
            "X-Trace-Epoch": f"ep-{ep:06d}-{digest[:8]}",
            "X-Canary-Watermark": f"cnr-{digest[8:24]}",
            "X-Control-Profile": _SUPPORTED_PROFILES[profile_idx],
        }

    def wrap_response(
        self,
        payload: Mapping[str, Any],
        *,
        epoch: int,
        context_key: str = "default",
    ) -> dict[str, Any]:
        """Attach rotated phantom headers while keeping original JSON keys intact."""
        if not isinstance(payload, Mapping):
            raise TypeError(f"payload must be a mapping, got {type(payload).__name__}")
        out = dict(payload)
        out["phantom_headers"] = self.epoch_headers(
            epoch=epoch, context_key=context_key
        )
        return out


# ---------------------------------------------------------------------------
# 3. IllusionistEngine (isolated T7 deception zone + canary watermarks)
# ---------------------------------------------------------------------------


class IllusionistEngine:
    """Strictly isolated synthetic deception zone enforcing Z3 Theorem T7.

    Holds zero references to production hosts, databases, or containment state.
    """

    def __init__(
        self,
        *,
        canary_secret: bytes | None = None,
        phantom_shield: PhantomMorphingShield | None = None,
        max_log_entries: int = 1000,
    ) -> None:
        if canary_secret is not None and (
            not isinstance(canary_secret, bytes) or len(canary_secret) < 8
        ):
            raise ValueError("canary_secret must be bytes of length >= 8")
        if phantom_shield is not None and not isinstance(
            phantom_shield, PhantomMorphingShield
        ):
            raise TypeError("phantom_shield must be PhantomMorphingShield or None")
        self._max_log_entries = _require_strict_int(
            max_log_entries, "max_log_entries", minimum=1
        )
        self._canary_secret = (
            canary_secret if canary_secret is not None else secrets.token_bytes(32)
        )
        self._phantom_shield = phantom_shield
        self._forensic_log: deque[dict[str, Any]] = deque(maxlen=self._max_log_entries)
        self._event_counter = 0

        # Immutable Z3 Theorem T7 isolation properties.
        self._zone = DECEPTION_ZONE
        self._production_access = False
        self._egress_blocked = True
        self._zero_real_data = True

    @property
    def zone(self) -> str:
        return self._zone

    @property
    def production_access(self) -> bool:
        return self._production_access

    @property
    def egress_blocked(self) -> bool:
        return self._egress_blocked

    @property
    def zero_real_data(self) -> bool:
        return self._zero_real_data

    def _derive_canary(
        self,
        *,
        trigger: str,
        target_id: str,
        actor_id: str,
        order_id: str | None,
        nonce: str | None,
        epoch: int,
    ) -> tuple[str, str]:
        material = (
            f"{trigger}:{target_id}:{actor_id}:{order_id or ''}:{nonce or ''}:{epoch}"
        ).encode()
        digest = hmac.new(self._canary_secret, material, hashlib.sha256).hexdigest()
        return f"CNRY-{digest[:20].upper()}", digest

    def handle_redirect(
        self,
        *,
        trigger: str,
        target_id: str,
        actor_id: str = "unknown",
        order_id: str | None = None,
        nonce: str | None = None,
        epoch: int = 0,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Emit isolated RFC 5737 / .invalid decoy response and log watermark."""
        if trigger not in DECEPTION_VALID_TRIGGERS:
            raise ValueError(
                f"Unsupported deception trigger {trigger!r}; expected one of "
                f"{sorted(DECEPTION_VALID_TRIGGERS)}"
            )
        ep = _require_strict_int(epoch, "epoch", minimum=0)
        safe_target = str(target_id).strip() or "decoy-target"
        safe_actor = str(actor_id).strip() or "unknown"
        canary_token, digest = self._derive_canary(
            trigger=trigger,
            target_id=safe_target,
            actor_id=safe_actor,
            order_id=order_id,
            nonce=nonce,
            epoch=ep,
        )
        octet = (int(digest[:2], 16) % 200) + 10
        decoy_ip = f"198.51.100.{octet}"
        decoy_host = f"decoy-{digest[2:10]}.sinkhole.invalid"
        covert_alarm = trigger == DECEPTION_TRIGGER_DURESS

        decoy_response: dict[str, Any] = {
            "status": "acknowledged",
            "sinkhole_host": decoy_host,
            "sinkhole_ip": decoy_ip,
            "canary_token": canary_token,
            "synthetic_only": True,
        }
        if self._phantom_shield is not None:
            decoy_response["phantom_headers"] = self._phantom_shield.epoch_headers(
                epoch=ep, context_key=safe_target
            )

        self._event_counter += 1
        entry = {
            "forensic_log_index": self._event_counter,
            "recorded_at": _utc_now_iso(),
            "zone": self.zone,
            "trigger": trigger,
            "target_id": safe_target,
            "actor_id": safe_actor,
            "order_id": order_id,
            "nonce": nonce,
            "epoch": ep,
            "canary_token": canary_token,
            "decoy_host": decoy_host,
            "decoy_ip": decoy_ip,
            "covert_alarm": covert_alarm,
            "production_access": False,
            "egress_blocked": True,
            "zero_real_data": True,
            "context_keys": sorted(str(k) for k in context) if context else [],
        }
        self._forensic_log.append(entry)

        return {
            "schema": "illusionist_deception_receipt_v1",
            "zone": self.zone,
            "trigger": trigger,
            "production_access": False,
            "egress_blocked": True,
            "zero_real_data": True,
            "production_containment_executed": False,
            "covert_alarm": covert_alarm,
            "canary_token": canary_token,
            "decoy_response": decoy_response,
            "forensic_log_index": self._event_counter,
        }

    def handle_duress_result(
        self,
        duress_result: Mapping[str, Any],
        *,
        target_id: str | None = None,
        order_id: str | None = None,
        epoch: int = 0,
    ) -> dict[str, Any]:
        """Accept a MonolithVault SILENT_DURESS_REDIRECT dict and trap silently."""
        if not isinstance(duress_result, Mapping):
            raise TypeError("duress_result must be a mapping")
        if duress_result.get("status") != DECEPTION_TRIGGER_DURESS:
            raise ValueError(
                f"Expected status={DECEPTION_TRIGGER_DURESS!r}, "
                f"got {duress_result.get('status')!r}"
            )
        if duress_result.get("route") != DECEPTION_ZONE:
            raise ValueError(
                f"Expected route={DECEPTION_ZONE!r}, "
                f"got {duress_result.get('route')!r}"
            )
        if duress_result.get("covert_alarm") is not True:
            raise ValueError("duress_result must have covert_alarm=True")
        if duress_result.get("approved") is not False:
            raise ValueError("duress_result must have approved=False")

        receipt = duress_result.get("receipt")
        receipt_payload = (
            receipt.get("payload", {}) if isinstance(receipt, Mapping) else {}
        )
        resolved_target = (
            target_id
            or str(receipt_payload.get("target_id", "")).strip()
            or "duress-target"
        )
        signer_ids = duress_result.get("signer_ids")
        actor_id = (
            str(signer_ids[0])
            if isinstance(signer_ids, Sequence)
            and not isinstance(signer_ids, (str, bytes))
            and signer_ids
            else str(receipt.get("actor_id", "duress-signer"))
            if isinstance(receipt, Mapping)
            else "duress-signer"
        )
        nonce = (
            str(duress_result["nonce"])
            if duress_result.get("nonce") is not None
            else None
        )
        return self.handle_redirect(
            trigger=DECEPTION_TRIGGER_DURESS,
            target_id=resolved_target,
            actor_id=actor_id,
            order_id=order_id,
            nonce=nonce,
            epoch=epoch,
            context=receipt_payload if isinstance(receipt_payload, Mapping) else None,
        )

    def list_forensic_events(self) -> list[dict[str, Any]]:
        """Return isolated deception forensic log entries as detached copies."""
        return [dict(item) for item in self._forensic_log]


# ---------------------------------------------------------------------------
# 4. DriftAutoTightener (monotonic tightening + hysteresis cooldown)
# ---------------------------------------------------------------------------


class DriftAutoTightener:
    """Sliding-window drift guard that strictly tightens and pauses containment."""

    def __init__(
        self,
        *,
        window_size: int = 20,
        min_samples: int = 5,
        disagreement_threshold: float = 0.25,
        invalid_json_threshold: float = 0.10,
        ece_threshold: float = 0.15,
        hysteresis_clean_windows: int = 3,
    ) -> None:
        self.min_samples = _require_strict_int(min_samples, "min_samples", minimum=1)
        self.window_size = _require_strict_int(
            window_size, "window_size", minimum=self.min_samples
        )
        self.hysteresis_clean_windows = _require_strict_int(
            hysteresis_clean_windows, "hysteresis_clean_windows", minimum=1
        )
        self._baseline_disagreement = _require_unit_threshold(
            disagreement_threshold, "disagreement_threshold"
        )
        self._baseline_invalid_json = _require_unit_threshold(
            invalid_json_threshold, "invalid_json_threshold"
        )
        self._baseline_ece = _require_unit_threshold(ece_threshold, "ece_threshold")

        self._active_disagreement = self._baseline_disagreement
        self._active_invalid_json = self._baseline_invalid_json
        self._active_ece = self._baseline_ece

        self._window: deque[tuple[bool, bool, float | None]] = deque(
            maxlen=self.window_size
        )
        self.auto_containment_paused = False
        self.consecutive_clean_checks = 0
        self.last_breached_metrics: list[str] = []

    @property
    def baseline_thresholds(self) -> dict[str, float]:
        return {
            "disagreement_threshold": self._baseline_disagreement,
            "invalid_json_threshold": self._baseline_invalid_json,
            "ece_threshold": self._baseline_ece,
        }

    @property
    def active_thresholds(self) -> dict[str, float]:
        return {
            "disagreement_threshold": self._active_disagreement,
            "invalid_json_threshold": self._active_invalid_json,
            "ece_threshold": self._active_ece,
        }

    def tighten_thresholds(
        self,
        *,
        disagreement_threshold: float | None = None,
        invalid_json_threshold: float | None = None,
        ece_threshold: float | None = None,
    ) -> dict[str, float]:
        """Strictly tighten active thresholds; loosening above baseline/current fails."""
        if disagreement_threshold is not None:
            cand = _require_unit_threshold(
                disagreement_threshold, "disagreement_threshold"
            )
            if cand > self._active_disagreement or cand > self._baseline_disagreement:
                raise ValueError(
                    "Cannot loosen disagreement_threshold above current/baseline "
                    f"({cand} > {self._active_disagreement})"
                )
            self._active_disagreement = cand
        if invalid_json_threshold is not None:
            cand = _require_unit_threshold(
                invalid_json_threshold, "invalid_json_threshold"
            )
            if cand > self._active_invalid_json or cand > self._baseline_invalid_json:
                raise ValueError(
                    "Cannot loosen invalid_json_threshold above current/baseline "
                    f"({cand} > {self._active_invalid_json})"
                )
            self._active_invalid_json = cand
        if ece_threshold is not None:
            cand = _require_unit_threshold(ece_threshold, "ece_threshold")
            if cand > self._active_ece or cand > self._baseline_ece:
                raise ValueError(
                    "Cannot loosen ece_threshold above current/baseline "
                    f"({cand} > {self._active_ece})"
                )
            self._active_ece = cand
        return self.active_thresholds

    def _compute_metrics(self) -> dict[str, Any]:
        n = len(self._window)
        if n == 0:
            return {
                "sample_count": 0,
                "disagreement_rate": 0.0,
                "invalid_json_rate": 0.0,
                "mean_ece": None,
            }
        dis_count = sum(1 for d, _, _ in self._window if d)
        inv_count = sum(1 for _, inv, _ in self._window if inv)
        ece_vals = [e for _, _, e in self._window if e is not None]
        mean_ece = round(sum(ece_vals) / len(ece_vals), 6) if ece_vals else None
        return {
            "sample_count": n,
            "disagreement_rate": round(dis_count / n, 6),
            "invalid_json_rate": round(inv_count / n, 6),
            "mean_ece": mean_ece,
        }

    def record_observation(
        self,
        *,
        disagreed: bool = False,
        invalid_json: bool = False,
        ece: float | None = None,
    ) -> dict[str, Any]:
        """Record one triage observation and update pause/hysteresis state."""
        if not isinstance(disagreed, bool):
            raise TypeError("disagreed must be a bool")
        if not isinstance(invalid_json, bool):
            raise TypeError("invalid_json must be a bool")
        ece_val: float | None = None
        if ece is not None:
            if isinstance(ece, bool) or not isinstance(ece, (int, float)):
                raise TypeError("ece must be a finite float in [0.0, 1.0] or None")
            ece_val = float(ece)
            if not math.isfinite(ece_val) or not 0.0 <= ece_val <= 1.0:
                raise ValueError(f"ece must be finite in [0.0, 1.0], got {ece!r}")

        self._window.append((disagreed, invalid_json, ece_val))
        metrics = self._compute_metrics()
        breached: list[str] = []
        if metrics["sample_count"] >= self.min_samples:
            if metrics["disagreement_rate"] >= self._active_disagreement:
                breached.append("disagreement_rate")
            if metrics["invalid_json_rate"] >= self._active_invalid_json:
                breached.append("invalid_json_rate")
            if (
                metrics["mean_ece"] is not None
                and metrics["mean_ece"] >= self._active_ece
            ):
                breached.append("mean_ece")

        if breached:
            self.auto_containment_paused = True
            self.consecutive_clean_checks = 0
            self.last_breached_metrics = breached
        elif metrics["sample_count"] >= self.min_samples and self.auto_containment_paused:
            self.consecutive_clean_checks += 1
            if self.consecutive_clean_checks >= self.hysteresis_clean_windows:
                self.auto_containment_paused = False
                self.last_breached_metrics = []

        return self.status()

    def status(self) -> dict[str, Any]:
        """Return current sliding-window drift metrics, thresholds, and pause state."""
        metrics = self._compute_metrics()
        return {
            "schema": "drift_auto_tightener_v1",
            "auto_containment_paused": self.auto_containment_paused,
            "window_size": self.window_size,
            "min_samples": self.min_samples,
            "hysteresis_clean_windows": self.hysteresis_clean_windows,
            "consecutive_clean_checks": self.consecutive_clean_checks,
            "breached_metrics": list(self.last_breached_metrics),
            "metrics": metrics,
            "baseline_thresholds": self.baseline_thresholds,
            "active_thresholds": self.active_thresholds,
            "invariants_preserved": {
                "T1_kill_switch": True,
                "T2_ot_ics_safe_stop": True,
                "T5_cap_free_rollback": True,
            },
        }
