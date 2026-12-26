"""M16a MonolithVault: key separation, Shamir KEK, AES-GCM weights, quorum, WAL chain.

PROTOTYPE / LAB — strictly defensive cryptographic control-plane module using
only Python stdlib plus the already-installed `cryptography` package:
- Explicit `VaultMode.FORGE` (ephemeral build key) vs `VaultMode.MONOLITH_STRICT`
  (`2-of-3` GF(256) Shamir KEK unseal) key separation.
- Chunked `AES-256-GCM` weight sealing with per-chunk unique 12-byte nonces and
  canonical AAD binding `(schema, filename, chunk_index, plaintext_sha256, mode)`.
- Role-separated multi-key `Ed25519` quorum (`sig_alg="ed25519"`, `>= 2` distinct
  roles) plus registered silent duress keys returning `SILENT_DURESS_REDIRECT`.
- SQLite WAL (`BEGIN IMMEDIATE`) hash-chained `proof_receipt_v2` ledger with
  `UNIQUE` nonce replay protection and full tamper/delete/reorder verification.
- Shadow-mode `.safetensors` model registry with quorum promotion and cap-free
  signed weight rollback.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, Self, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from gateway.durable_gateway import (
    EvidenceSignatureError,
    GatewayValidationError,
    require_strict_int,
    validate_ascii_identifier,
    verify_ed25519_signature,
)
from pipeline.artifact_guard import (
    FORBIDDEN_WEIGHT_SUFFIXES,
    ArtifactVerificationError,
    sha256_file,
    verify_safetensors_artifact,
)

PROOF_RECEIPT_SCHEMA = "proof_receipt_v2"
PROOF_RECEIPT_SCHEMA_VERSION = "2.0.0"
GENESIS_RECEIPT_HASH = "0" * 64
DEFAULT_SIG_ALG = "ed25519"
SEALED_ARCHIVE_SCHEMA = "monolith_sealed_weights_v1"
SEAL_MANIFEST_FILENAME = "seal_manifest.json"
DEFAULT_CHUNK_SIZE = 65536
MIN_CHUNK_SIZE = 64
KEK_SIZE_BYTES = 32
AES_GCM_NONCE_BYTES = 12
STANDARD_QUORUM_ROLES: frozenset[str] = frozenset(
    {"soc_lead", "sec_ops", "ciso_delegate"}
)

STATUS_APPROVED = "APPROVED"
STATUS_DENIED = "DENIED"
STATUS_SILENT_DURESS_REDIRECT = "SILENT_DURESS_REDIRECT"
ROUTE_ALLOW = "ALLOW"
ROUTE_DECEPTION_ZONE = "DECEPTION_ZONE"

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_GF256_POLY = 0x11B


class MonolithVaultError(RuntimeError):
    """Base error for MonolithVault fail-closed rejections."""


class VaultModeViolationError(MonolithVaultError):
    """Raised when Forge/ephemeral keys or archives are used in strict prod mode."""


class ShamirSecretError(MonolithVaultError):
    """Raised when Shamir share splitting or reconstruction fails validation."""


class WeightSealError(MonolithVaultError):
    """Raised on AES-256-GCM sealing, unsealing, tamper, or ordering failure."""


class QuorumError(MonolithVaultError):
    """Raised when Ed25519 quorum lacks valid distinct-role signers."""


class ReceiptChainError(MonolithVaultError):
    """Raised on proof_receipt_v2 replay, schema, or chain-integrity violation."""


class ModelRegistryError(MonolithVaultError):
    """Raised on invalid shadow/active model registration, promotion, or rollback."""


class VaultMode(str, Enum):
    """Explicit separation between ephemeral build keys and strict prod keys."""

    FORGE = "FORGE"
    MONOLITH_STRICT = "MONOLITH_STRICT"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(dict(obj), sort_keys=True, separators=(",", ":"))


def _validate_sha256_hex(value: Any, label: str = "sha256") -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a 64-char hex str, got {type(value).__name__}")
    norm = value.strip().lower()
    if not _HEX_64_RE.fullmatch(norm):
        raise ValueError(f"{label} must be a 64-char lowercase hex SHA-256 digest")
    return norm


def _validate_id(value: Any, label: str) -> str:
    try:
        return validate_ascii_identifier(value, label)
    except (TypeError, GatewayValidationError) as exc:
        raise MonolithVaultError(str(exc)) from exc


# ---------------------------------------------------------------------------
# GF(256) Shamir Secret Sharing (pure stdlib, Rijndael polynomial 0x11B)
# ---------------------------------------------------------------------------


def _gf256_mul(a: int, b: int) -> int:
    result = 0
    x = a & 0xFF
    y = b & 0xFF
    for _ in range(8):
        if y & 1:
            result ^= x
        carry = x & 0x80
        x = (x << 1) & 0xFF
        if carry:
            x ^= _GF256_POLY & 0xFF
        y >>= 1
    return result


def _gf256_pow(a: int, exp: int) -> int:
    result = 1
    base = a & 0xFF
    e = exp
    for _ in range(8):
        if e & 1:
            result = _gf256_mul(result, base)
        base = _gf256_mul(base, base)
        e >>= 1
    return result


def _gf256_inv(a: int) -> int:
    if (a & 0xFF) == 0:
        raise ShamirSecretError("Cannot invert 0 in GF(256)")
    return _gf256_pow(a, 254)


def _gf256_div(a: int, b: int) -> int:
    return _gf256_mul(a, _gf256_inv(b))


def _gf256_eval_poly(coeffs: Sequence[int], x: int) -> int:
    # Horner evaluation from highest-degree coefficient down to constant term.
    acc = 0
    for coef in reversed(coeffs):
        acc = _gf256_mul(acc, x) ^ (coef & 0xFF)
    return acc


def _gf256_lagrange_at(points: Sequence[tuple[int, int]], target_x: int) -> int:
    total = 0
    k = len(points)
    for i in range(k):
        xi, yi = points[i]
        num = 1
        den = 1
        for j in range(k):
            if i == j:
                continue
            xj = points[j][0]
            num = _gf256_mul(num, target_x ^ xj)
            den = _gf256_mul(den, xi ^ xj)
        basis = _gf256_div(num, den)
        total ^= _gf256_mul(yi, basis)
    return total


@dataclass(frozen=True)
class ShamirShare:
    """One share of a GF(256) Shamir-split secret."""

    index: int
    value: bytes
    threshold: int = 2
    total_shares: int = 3

    def __post_init__(self) -> None:
        try:
            idx = require_strict_int(self.index, "index", minimum=1, maximum=255)
            thr = require_strict_int(self.threshold, "threshold", minimum=2, maximum=255)
            tot = require_strict_int(
                self.total_shares, "total_shares", minimum=thr, maximum=255
            )
        except (TypeError, ValueError) as exc:
            raise ShamirSecretError(str(exc)) from exc
        if idx > tot:
            raise ShamirSecretError(
                f"Share index {idx} exceeds total_shares={tot}"
            )
        if not isinstance(self.value, bytes) or not self.value:
            raise ShamirSecretError("Share value must be non-empty bytes")


def split_secret_shamir(
    secret: bytes,
    threshold: int = 2,
    shares: int = 3,
) -> list[ShamirShare]:
    """Split a secret over GF(256) into `shares` shares with `threshold` quorum."""
    if not isinstance(secret, bytes) or not secret:
        raise ShamirSecretError("secret must be non-empty bytes")
    try:
        thr = require_strict_int(threshold, "threshold", minimum=2, maximum=255)
        tot = require_strict_int(shares, "shares", minimum=thr, maximum=255)
    except (TypeError, ValueError) as exc:
        raise ShamirSecretError(str(exc)) from exc

    share_buffers = [bytearray(len(secret)) for _ in range(tot)]
    for byte_pos, secret_byte in enumerate(secret):
        rand_tail = secrets.token_bytes(thr - 1)
        coeffs = [secret_byte, *rand_tail]
        for s_idx in range(1, tot + 1):
            share_buffers[s_idx - 1][byte_pos] = _gf256_eval_poly(coeffs, s_idx)

    return [
        ShamirShare(
            index=s_idx,
            value=bytes(share_buffers[s_idx - 1]),
            threshold=thr,
            total_shares=tot,
        )
        for s_idx in range(1, tot + 1)
    ]


def reconstruct_secret_shamir(
    shares: Sequence[ShamirShare],
    *,
    threshold: int | None = None,
) -> bytes:
    """Reconstruct a GF(256) Shamir secret and verify any extra shares agree."""
    if not isinstance(shares, Sequence) or isinstance(shares, (str, bytes, bytearray)):
        raise ShamirSecretError("shares must be a sequence of ShamirShare objects")
    if not shares:
        raise ShamirSecretError("At least threshold shares are required")

    seen_indices: set[int] = set()
    secret_len: int | None = None
    inferred_thr: int | None = None
    for idx, share in enumerate(shares):
        if not isinstance(share, ShamirShare):
            raise ShamirSecretError(
                f"shares[{idx}] must be ShamirShare, got {type(share).__name__}"
            )
        if share.index in seen_indices:
            raise ShamirSecretError(f"Duplicate Shamir share index: {share.index}")
        seen_indices.add(share.index)
        if secret_len is None:
            secret_len = len(share.value)
        elif len(share.value) != secret_len:
            raise ShamirSecretError("Mismatched Shamir share byte lengths")
        if inferred_thr is None:
            inferred_thr = share.threshold
        elif share.threshold != inferred_thr:
            raise ShamirSecretError("Mismatched Shamir share thresholds")

    assert secret_len is not None and inferred_thr is not None
    if threshold is not None:
        try:
            eff_thr = require_strict_int(
                threshold, "threshold", minimum=2, maximum=255
            )
        except (TypeError, ValueError) as exc:
            raise ShamirSecretError(str(exc)) from exc
        if eff_thr != inferred_thr:
            raise ShamirSecretError(
                f"Requested threshold={eff_thr} does not match share "
                f"threshold={inferred_thr}"
            )
    else:
        eff_thr = inferred_thr

    if len(shares) < eff_thr:
        raise ShamirSecretError(
            f"Insufficient Shamir shares: got {len(shares)}, need >= {eff_thr}"
        )

    base_shares = shares[:eff_thr]
    extra_shares = shares[eff_thr:]
    recovered = bytearray(secret_len)
    for byte_pos in range(secret_len):
        points = [(s.index, s.value[byte_pos]) for s in base_shares]
        recovered[byte_pos] = _gf256_lagrange_at(points, 0)
        for extra in extra_shares:
            expected_y = _gf256_lagrange_at(points, extra.index)
            if expected_y != extra.value[byte_pos]:
                raise ShamirSecretError(
                    f"Corrupted Shamir share detected at index {extra.index}"
                )
    return bytes(recovered)


# ---------------------------------------------------------------------------
# Key Separation Providers (FORGE vs MONOLITH_STRICT)
# ---------------------------------------------------------------------------


@runtime_checkable
class KeyUnsealProvider(Protocol):
    """Protocol supplying a 32-byte KEK under explicit vault-mode enforcement."""

    @property
    def mode(self) -> VaultMode: ...

    def unseal_kek(
        self, *, required_mode: VaultMode = VaultMode.MONOLITH_STRICT
    ) -> bytes: ...


class ForgeEphemeralKeyProvider:
    """Ephemeral build/dev key provider that refuses MONOLITH_STRICT unseal."""

    def __init__(self, build_key: bytes | None = None) -> None:
        if build_key is None:
            key = secrets.token_bytes(KEK_SIZE_BYTES)
        else:
            if not isinstance(build_key, bytes) or len(build_key) != KEK_SIZE_BYTES:
                raise VaultModeViolationError(
                    f"Forge build key must be exactly {KEK_SIZE_BYTES} bytes"
                )
            key = build_key
        self._key = key

    @property
    def mode(self) -> VaultMode:
        return VaultMode.FORGE

    def unseal_kek(
        self, *, required_mode: VaultMode = VaultMode.MONOLITH_STRICT
    ) -> bytes:
        if required_mode != VaultMode.FORGE:
            raise VaultModeViolationError(
                "FORGE ephemeral key provider cannot unseal under "
                f"{required_mode.value} mode"
            )
        return self._key


class ShamirKeyUnsealProvider:
    """Production unseal provider requiring verified offline Shamir KEK shares."""

    def __init__(
        self,
        shares: Sequence[ShamirShare],
        *,
        threshold: int = 2,
        expected_kek_sha256: str | None = None,
    ) -> None:
        self._shares = tuple(shares)
        self._threshold = threshold
        self._expected_kek_sha256 = (
            _validate_sha256_hex(expected_kek_sha256, "expected_kek_sha256")
            if expected_kek_sha256 is not None
            else None
        )

    @property
    def mode(self) -> VaultMode:
        return VaultMode.MONOLITH_STRICT

    def unseal_kek(
        self, *, required_mode: VaultMode = VaultMode.MONOLITH_STRICT
    ) -> bytes:
        if required_mode not in {VaultMode.MONOLITH_STRICT, VaultMode.FORGE}:
            raise VaultModeViolationError(f"Unsupported VaultMode: {required_mode!r}")
        kek = reconstruct_secret_shamir(self._shares, threshold=self._threshold)
        if len(kek) != KEK_SIZE_BYTES:
            raise VaultModeViolationError(
                f"Unsealed KEK must be {KEK_SIZE_BYTES} bytes, got {len(kek)}"
            )
        if self._expected_kek_sha256 is not None:
            actual = hashlib.sha256(kek).hexdigest()
            if not secrets.compare_digest(actual, self._expected_kek_sha256):
                raise VaultModeViolationError("Unsealed KEK SHA-256 verification failed")
        return kek


# ---------------------------------------------------------------------------
# Chunked AES-256-GCM Weight Sealing & Unsealing
# ---------------------------------------------------------------------------


def _chunk_aad(
    *,
    filename: str,
    chunk_index: int,
    plaintext_sha256: str,
    vault_mode: VaultMode,
) -> bytes:
    return _canonical_json(
        {
            "chunk_index": chunk_index,
            "filename": filename,
            "plaintext_sha256": plaintext_sha256,
            "schema": SEALED_ARCHIVE_SCHEMA,
            "vault_mode": vault_mode.value,
        }
    ).encode("utf-8")


def seal_weights_chunked(
    source_path: Path | str,
    sealed_dir: Path | str,
    *,
    provider: KeyUnsealProvider,
    vault_mode: VaultMode = VaultMode.MONOLITH_STRICT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    require_safetensors: bool = True,
) -> dict[str, Any]:
    """Seal a weight file into chunked AES-256-GCM blobs with unique nonces & AAD."""
    src = Path(source_path)
    out_dir = Path(sealed_dir)
    if not src.is_file():
        raise WeightSealError(f"Source weight file not found: {src}")
    suffix = src.suffix.lower()
    if suffix in FORBIDDEN_WEIGHT_SUFFIXES:
        raise WeightSealError(f"Forbidden legacy/pickle weight file rejected: {src.name}")
    if require_safetensors and suffix != ".safetensors":
        raise WeightSealError(
            f"Expected .safetensors weight file, got {src.name!r}"
        )
    try:
        csize = require_strict_int(chunk_size, "chunk_size", minimum=MIN_CHUNK_SIZE)
    except (TypeError, ValueError) as exc:
        raise WeightSealError(str(exc)) from exc

    plaintext_size = src.stat().st_size
    if plaintext_size == 0:
        raise WeightSealError(f"Refusing to seal empty weight file: {src.name}")

    kek = provider.unseal_kek(required_mode=vault_mode)
    if len(kek) != KEK_SIZE_BYTES:
        raise WeightSealError(f"KEK must be {KEK_SIZE_BYTES} bytes, got {len(kek)}")

    plaintext_sha256 = sha256_file(src)
    aesgcm = AESGCM(kek)
    out_dir.mkdir(parents=True, exist_ok=True)

    chunks_meta: list[dict[str, Any]] = []
    seen_nonces: set[bytes] = set()
    with src.open("rb") as fh:
        chunk_idx = 0
        while True:
            block = fh.read(csize)
            if not block:
                break
            nonce = secrets.token_bytes(AES_GCM_NONCE_BYTES)
            while nonce in seen_nonces:
                nonce = secrets.token_bytes(AES_GCM_NONCE_BYTES)
            seen_nonces.add(nonce)
            aad = _chunk_aad(
                filename=src.name,
                chunk_index=chunk_idx,
                plaintext_sha256=plaintext_sha256,
                vault_mode=vault_mode,
            )
            ciphertext = aesgcm.encrypt(nonce, block, aad)
            chunk_name = f"chunk_{chunk_idx:06d}.bin"
            chunk_path = out_dir / chunk_name
            chunk_path.write_bytes(ciphertext)
            chunks_meta.append(
                {
                    "chunk_file": chunk_name,
                    "chunk_index": chunk_idx,
                    "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
                    "ciphertext_size": len(ciphertext),
                    "nonce_hex": nonce.hex(),
                    "plaintext_size": len(block),
                }
            )
            chunk_idx += 1

    manifest: dict[str, Any] = {
        "schema": SEALED_ARCHIVE_SCHEMA,
        "vault_mode": vault_mode.value,
        "filename": src.name,
        "plaintext_sha256": plaintext_sha256,
        "plaintext_size": plaintext_size,
        "chunk_size": csize,
        "chunk_count": len(chunks_meta),
        "chunks": chunks_meta,
    }
    manifest_path = out_dir / SEAL_MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def unseal_weights_chunked(
    sealed_dir: Path | str,
    output_path: Path | str,
    *,
    provider: KeyUnsealProvider,
    expected_mode: VaultMode = VaultMode.MONOLITH_STRICT,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify mode, chunk order, nonces, AAD tags, and full SHA-256 before writing."""
    in_dir = Path(sealed_dir)
    manifest_path = in_dir / SEAL_MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise WeightSealError(f"Sealed manifest not found: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WeightSealError(f"Failed to parse sealed manifest: {exc}") from exc

    if not isinstance(manifest, dict) or manifest.get("schema") != SEALED_ARCHIVE_SCHEMA:
        raise WeightSealError("Unexpected or invalid sealed archive manifest schema")

    raw_mode = manifest.get("vault_mode")
    try:
        archive_mode = VaultMode(raw_mode)
    except ValueError as exc:
        raise WeightSealError(f"Invalid archive vault_mode: {raw_mode!r}") from exc

    if expected_mode == VaultMode.MONOLITH_STRICT and archive_mode != VaultMode.MONOLITH_STRICT:
        raise VaultModeViolationError(
            f"Refusing to unseal {archive_mode.value} archive in "
            f"{expected_mode.value} mode"
        )
    if archive_mode != expected_mode:
        raise VaultModeViolationError(
            f"Archive mode {archive_mode.value} does not match expected "
            f"{expected_mode.value}"
        )

    kek = provider.unseal_kek(required_mode=expected_mode)
    if len(kek) != KEK_SIZE_BYTES:
        raise WeightSealError(f"KEK must be {KEK_SIZE_BYTES} bytes, got {len(kek)}")

    filename = manifest.get("filename")
    if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
        raise WeightSealError(f"Invalid manifest filename: {filename!r}")
    manifest_sha256 = _validate_sha256_hex(
        manifest.get("plaintext_sha256"), "plaintext_sha256"
    )
    if expected_sha256 is not None:
        exp_sha = _validate_sha256_hex(expected_sha256, "expected_sha256")
        if not secrets.compare_digest(manifest_sha256, exp_sha):
            raise WeightSealError(
                "Sealed manifest plaintext_sha256 does not match expected_sha256"
            )

    chunks = manifest.get("chunks")
    chunk_count = manifest.get("chunk_count")
    if not isinstance(chunks, list) or not chunks or chunk_count != len(chunks):
        raise WeightSealError("Invalid chunk list or chunk_count in sealed manifest")

    aesgcm = AESGCM(kek)
    seen_nonces: set[bytes] = set()
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".monolith_unseal_", dir=str(out_path.parent)
    )
    tmp_path = Path(tmp_name)
    hasher = hashlib.sha256()
    bytes_written = 0

    try:
        with os.fdopen(tmp_fd, "wb") as out_fh:
            for expected_idx, entry in enumerate(chunks):
                if not isinstance(entry, dict):
                    raise WeightSealError(f"Chunk entry {expected_idx} is not a mapping")
                if entry.get("chunk_index") != expected_idx:
                    raise WeightSealError(
                        f"Chunk order violation: expected {expected_idx}, "
                        f"got {entry.get('chunk_index')!r}"
                    )
                chunk_file = entry.get("chunk_file")
                if (
                    not isinstance(chunk_file, str)
                    or not chunk_file
                    or "/" in chunk_file
                    or "\\" in chunk_file
                    or ".." in chunk_file
                ):
                    raise WeightSealError(f"Invalid chunk_file name: {chunk_file!r}")
                chunk_path = in_dir / chunk_file
                if not chunk_path.is_file():
                    raise WeightSealError(f"Missing encrypted chunk file: {chunk_file}")

                nonce_hex = entry.get("nonce_hex")
                if not isinstance(nonce_hex, str) or len(nonce_hex) != AES_GCM_NONCE_BYTES * 2:
                    raise WeightSealError(f"Invalid nonce_hex for chunk {expected_idx}")
                try:
                    nonce = bytes.fromhex(nonce_hex)
                except ValueError as exc:
                    raise WeightSealError(
                        f"Non-hex nonce for chunk {expected_idx}"
                    ) from exc
                if nonce in seen_nonces:
                    raise WeightSealError(
                        f"Duplicate AES-GCM nonce detected at chunk {expected_idx}"
                    )
                seen_nonces.add(nonce)

                ciphertext = chunk_path.read_bytes()
                expected_ct_sha = entry.get("ciphertext_sha256")
                if expected_ct_sha is not None:
                    actual_ct_sha = hashlib.sha256(ciphertext).hexdigest()
                    if not secrets.compare_digest(
                        actual_ct_sha,
                        _validate_sha256_hex(expected_ct_sha, "ciphertext_sha256"),
                    ):
                        raise WeightSealError(
                            f"Ciphertext SHA-256 mismatch at chunk {expected_idx}"
                        )

                aad = _chunk_aad(
                    filename=filename,
                    chunk_index=expected_idx,
                    plaintext_sha256=manifest_sha256,
                    vault_mode=archive_mode,
                )
                try:
                    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                except InvalidTag as exc:
                    raise WeightSealError(
                        f"AES-256-GCM authentication failed at chunk {expected_idx}"
                    ) from exc
                hasher.update(plaintext)
                out_fh.write(plaintext)
                bytes_written += len(plaintext)

        actual_sha256 = hasher.hexdigest()
        if not secrets.compare_digest(actual_sha256, manifest_sha256):
            raise WeightSealError(
                f"Unsealed plaintext SHA-256 mismatch: expected {manifest_sha256}, "
                f"got {actual_sha256}"
            )
        if expected_sha256 is not None:
            exp_sha = _validate_sha256_hex(expected_sha256, "expected_sha256")
            if not secrets.compare_digest(actual_sha256, exp_sha):
                raise WeightSealError(
                    "Unsealed plaintext SHA-256 does not match expected_sha256"
                )
        shutil.move(str(tmp_path), str(out_path))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        "verified": True,
        "vault_mode": archive_mode.value,
        "filename": filename,
        "output_path": str(out_path),
        "plaintext_sha256": actual_sha256,
        "plaintext_size": bytes_written,
        "chunk_count": len(chunks),
    }


# ---------------------------------------------------------------------------
# Checkpoint Digest Helper & Quorum Signing Message
# ---------------------------------------------------------------------------


def checkpoint_safetensors_digest(checkpoint_dir: Path | str) -> dict[str, Any]:
    """Verify safetensors-only policy and compute deterministic checkpoint digest."""
    root = Path(checkpoint_dir)
    try:
        verified = verify_safetensors_artifact(root)
    except ArtifactVerificationError as exc:
        raise ModelRegistryError(str(exc)) from exc

    st_files: list[str] = list(verified["safetensors_files"])
    file_hashes = {rel: sha256_file(root / rel) for rel in sorted(st_files)}
    if len(file_hashes) == 1:
        combined = next(iter(file_hashes.values()))
    else:
        combined = hashlib.sha256(_canonical_json(file_hashes).encode("utf-8")).hexdigest()
    return {
        "checkpoint_dir": str(root.resolve()),
        "safetensors_files": sorted(st_files),
        "file_hashes": file_hashes,
        "safetensors_sha256": combined,
        "manifest_verified": bool(verified["manifest_verified"]),
    }


@dataclass(frozen=True)
class QuorumSignature:
    """One Ed25519 approval signature submitted toward a role-separated quorum."""

    pubkey_hex: str
    signature_hex: str


def quorum_signing_message(
    *,
    action: str,
    target_id: str,
    digest: str,
    nonce: str,
) -> bytes:
    """Return canonical ASCII bytes signed by Ed25519 quorum/rollback keys."""
    act = _validate_id(action, "action")
    tid = _validate_id(target_id, "target_id")
    dig = _validate_sha256_hex(digest, "digest")
    non = _validate_id(nonce, "nonce")
    return f"monolith_v2:{act}:{tid}:{dig}:{non}".encode("ascii")


def _compute_receipt_hash(
    *,
    seq: int,
    schema: str,
    schema_version: str,
    event_type: str,
    vault_mode: str,
    status: str,
    actor_id: str,
    sig_alg: str,
    nonce: str,
    created_at: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    body = _canonical_json(
        {
            "actor_id": actor_id,
            "created_at": created_at,
            "event_type": event_type,
            "nonce": nonce,
            "payload_json": payload_json,
            "prev_hash": prev_hash,
            "schema": schema,
            "schema_version": schema_version,
            "seq": seq,
            "sig_alg": sig_alg,
            "status": status,
            "vault_mode": vault_mode,
        }
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# MonolithVault (SQLite WAL proof_receipt_v2 + Quorum + Duress + Model Registry)
# ---------------------------------------------------------------------------


class MonolithVault:
    """SQLite WAL vault enforcing role-separated Ed25519 quorum & duress routing."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        vault_mode: VaultMode = VaultMode.MONOLITH_STRICT,
        lock_timeout_seconds: float = 10.0,
    ) -> None:
        if not isinstance(vault_mode, VaultMode):
            raise VaultModeViolationError(
                f"vault_mode must be VaultMode enum, got {type(vault_mode).__name__}"
            )
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_mode = vault_mode
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=lock_timeout_seconds,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def journal_mode(self) -> str:
        row = self._conn.execute("PRAGMA journal_mode").fetchone()
        return str(row[0]).lower() if row is not None else ""

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise
        else:
            if self._conn.in_transaction:
                self._conn.execute("COMMIT")

    def _init_schema(self) -> None:
        with self._write_tx():
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault_signers (
                    pubkey_hex TEXT PRIMARY KEY,
                    signer_id TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL,
                    is_duress INTEGER NOT NULL CHECK (is_duress IN (0, 1)),
                    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS proof_receipt_v2 (
                    seq INTEGER PRIMARY KEY,
                    schema TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    vault_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    sig_alg TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS vault_chain_head (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    receipt_count INTEGER NOT NULL,
                    tip_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS model_registry (
                    slot TEXT PRIMARY KEY CHECK (slot IN ('active', 'shadow')),
                    model_id TEXT NOT NULL,
                    checkpoint_dir TEXT NOT NULL,
                    safetensors_sha256 TEXT NOT NULL,
                    safetensors_files_json TEXT NOT NULL,
                    registered_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS model_history (
                    hist_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id TEXT NOT NULL,
                    checkpoint_dir TEXT NOT NULL,
                    safetensors_sha256 TEXT NOT NULL,
                    safetensors_files_json TEXT NOT NULL,
                    archived_at TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO vault_chain_head (singleton, receipt_count, tip_hash)
                VALUES (1, 0, ?)
                """,
                (GENESIS_RECEIPT_HASH,),
            )

    def _append_receipt_in_tx(
        self,
        *,
        event_type: str,
        status: str,
        actor_id: str,
        nonce: str,
        payload: Mapping[str, Any],
        sig_alg: str = DEFAULT_SIG_ALG,
    ) -> dict[str, Any]:
        evt = _validate_id(event_type, "event_type")
        act = _validate_id(actor_id, "actor_id")
        non = _validate_id(nonce, "nonce")
        alg = _validate_id(sig_alg, "sig_alg").lower()
        st = _validate_id(status, "status")
        if not isinstance(payload, Mapping):
            raise ReceiptChainError("Receipt payload must be a mapping")

        head = self._conn.execute(
            "SELECT receipt_count, tip_hash FROM vault_chain_head WHERE singleton = 1"
        ).fetchone()
        if head is None:
            raise ReceiptChainError("Missing vault_chain_head singleton row")

        next_seq = int(head["receipt_count"]) + 1
        prev_hash = str(head["tip_hash"])
        created_at = _utc_now_iso()
        payload_json = _canonical_json(payload)
        receipt_hash = _compute_receipt_hash(
            seq=next_seq,
            schema=PROOF_RECEIPT_SCHEMA,
            schema_version=PROOF_RECEIPT_SCHEMA_VERSION,
            event_type=evt,
            vault_mode=self.vault_mode.value,
            status=st,
            actor_id=act,
            sig_alg=alg,
            nonce=non,
            created_at=created_at,
            payload_json=payload_json,
            prev_hash=prev_hash,
        )
        try:
            self._conn.execute(
                """
                INSERT INTO proof_receipt_v2 (
                    seq, schema, schema_version, event_type, vault_mode,
                    status, actor_id, sig_alg, nonce, created_at,
                    payload_json, prev_hash, receipt_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    PROOF_RECEIPT_SCHEMA,
                    PROOF_RECEIPT_SCHEMA_VERSION,
                    evt,
                    self.vault_mode.value,
                    st,
                    act,
                    alg,
                    non,
                    created_at,
                    payload_json,
                    prev_hash,
                    receipt_hash,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ReceiptChainError(
                f"Receipt replay or uniqueness violation for nonce={non!r}"
            ) from exc

        self._conn.execute(
            """
            UPDATE vault_chain_head
            SET receipt_count = ?, tip_hash = ?
            WHERE singleton = 1
            """,
            (next_seq, receipt_hash),
        )
        return {
            "seq": next_seq,
            "schema": PROOF_RECEIPT_SCHEMA,
            "schema_version": PROOF_RECEIPT_SCHEMA_VERSION,
            "event_type": evt,
            "vault_mode": self.vault_mode.value,
            "status": st,
            "actor_id": act,
            "sig_alg": alg,
            "nonce": non,
            "created_at": created_at,
            "payload": json.loads(payload_json),
            "prev_hash": prev_hash,
            "receipt_hash": receipt_hash,
        }

    def append_receipt(
        self,
        *,
        event_type: str,
        status: str,
        actor_id: str,
        nonce: str,
        payload: Mapping[str, Any],
        sig_alg: str = DEFAULT_SIG_ALG,
    ) -> dict[str, Any]:
        """Append a proof_receipt_v2 entry inside a BEGIN IMMEDIATE WAL transaction."""
        with self._write_tx():
            return self._append_receipt_in_tx(
                event_type=event_type,
                status=status,
                actor_id=actor_id,
                nonce=nonce,
                payload=payload,
                sig_alg=sig_alg,
            )

    def register_signer(
        self,
        *,
        signer_id: str,
        role: str,
        pubkey_hex: str,
        is_duress: bool = False,
    ) -> dict[str, Any]:
        """Register an Ed25519 signer (optionally flagged as a silent duress key)."""
        sid = _validate_id(signer_id, "signer_id")
        role_norm = _validate_id(role, "role").lower()
        if not isinstance(pubkey_hex, str):
            raise QuorumError("pubkey_hex must be a 64-char hex string")
        pub_norm = pubkey_hex.strip().lower()
        if not _HEX_64_RE.fullmatch(pub_norm):
            raise QuorumError("pubkey_hex must be a 64-char hex Ed25519 public key")
        if not isinstance(is_duress, bool):
            raise QuorumError("is_duress must be a bool")

        created_at = _utc_now_iso()
        with self._write_tx():
            try:
                self._conn.execute(
                    """
                    INSERT INTO vault_signers (
                        pubkey_hex, signer_id, role, is_duress, revoked, created_at
                    )
                    VALUES (?, ?, ?, ?, 0, ?)
                    """,
                    (pub_norm, sid, role_norm, 1 if is_duress else 0, created_at),
                )
            except sqlite3.IntegrityError as exc:
                raise QuorumError(
                    f"Signer {sid!r} or public key already registered"
                ) from exc

        return {
            "signer_id": sid,
            "role": role_norm,
            "pubkey_hex": pub_norm,
            "is_duress": is_duress,
            "sig_alg": DEFAULT_SIG_ALG,
            "created_at": created_at,
        }

    def _inspect_signatures_in_tx(
        self,
        *,
        message: bytes,
        signatures: Sequence[QuorumSignature],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if not isinstance(signatures, Sequence) or isinstance(
            signatures, (str, bytes, bytearray)
        ):
            raise QuorumError("signatures must be a sequence of QuorumSignature")
        if not signatures:
            raise QuorumError("At least one Ed25519 signature is required")

        normal_signers: list[dict[str, Any]] = []
        duress_signers: list[dict[str, Any]] = []
        seen_pubkeys: set[str] = set()

        for idx, item in enumerate(signatures):
            if not isinstance(item, QuorumSignature):
                raise QuorumError(f"signatures[{idx}] must be QuorumSignature")
            pub_norm = item.pubkey_hex.strip().lower()
            if pub_norm in seen_pubkeys:
                raise QuorumError(f"Duplicate signer public key submitted: {pub_norm[:12]}...")
            seen_pubkeys.add(pub_norm)

            row = self._conn.execute(
                "SELECT * FROM vault_signers WHERE pubkey_hex = ?",
                (pub_norm,),
            ).fetchone()
            if row is None:
                raise QuorumError(f"Unknown signer public key: {pub_norm[:12]}...")
            if int(row["revoked"]) == 1:
                raise QuorumError(f"Revoked signer rejected: {row['signer_id']}")

            try:
                verify_ed25519_signature(pub_norm, message, item.signature_hex)
            except (TypeError, EvidenceSignatureError) as exc:
                raise QuorumError(
                    f"Invalid Ed25519 signature from signer {row['signer_id']}"
                ) from exc

            info = {
                "signer_id": str(row["signer_id"]),
                "role": str(row["role"]),
                "pubkey_hex": pub_norm,
                "is_duress": int(row["is_duress"]) == 1,
            }
            if info["is_duress"]:
                duress_signers.append(info)
            else:
                normal_signers.append(info)

        return normal_signers, duress_signers

    def _evaluate_quorum_in_tx(
        self,
        *,
        action: str,
        target_id: str,
        digest: str,
        nonce: str,
        signatures: Sequence[QuorumSignature],
        min_distinct_roles: int = 2,
    ) -> dict[str, Any]:
        try:
            min_roles = require_strict_int(
                min_distinct_roles, "min_distinct_roles", minimum=2
            )
        except (TypeError, ValueError) as exc:
            raise QuorumError(str(exc)) from exc

        message = quorum_signing_message(
            action=action, target_id=target_id, digest=digest, nonce=nonce
        )
        normal_signers, duress_signers = self._inspect_signatures_in_tx(
            message=message, signatures=signatures
        )

        # Silent duress handling: never reject loudly; redirect covertly.
        if duress_signers:
            actor = duress_signers[0]["signer_id"]
            receipt = self._append_receipt_in_tx(
                event_type="silent_duress_redirect",
                status=STATUS_SILENT_DURESS_REDIRECT,
                actor_id=actor,
                nonce=nonce,
                payload={
                    "action": action,
                    "covert_alarm": True,
                    "digest": digest,
                    "duress_signer_ids": sorted(s["signer_id"] for s in duress_signers),
                    "route": ROUTE_DECEPTION_ZONE,
                    "target_id": target_id,
                },
                sig_alg=DEFAULT_SIG_ALG,
            )
            return {
                "status": STATUS_SILENT_DURESS_REDIRECT,
                "approved": False,
                "route": ROUTE_DECEPTION_ZONE,
                "covert_alarm": True,
                "sig_alg": DEFAULT_SIG_ALG,
                "nonce": nonce,
                "distinct_roles": [],
                "signer_ids": sorted(s["signer_id"] for s in duress_signers),
                "receipt": receipt,
            }

        distinct_roles = sorted({s["role"] for s in normal_signers})
        if len(distinct_roles) < min_roles:
            raise QuorumError(
                f"Insufficient distinct signer roles: got {len(distinct_roles)} "
                f"({distinct_roles}), need >= {min_roles}"
            )

        signer_ids = sorted(s["signer_id"] for s in normal_signers)
        receipt = self._append_receipt_in_tx(
            event_type="quorum_approved",
            status=STATUS_APPROVED,
            actor_id=signer_ids[0],
            nonce=nonce,
            payload={
                "action": action,
                "digest": digest,
                "distinct_roles": distinct_roles,
                "route": ROUTE_ALLOW,
                "signer_ids": signer_ids,
                "target_id": target_id,
            },
            sig_alg=DEFAULT_SIG_ALG,
        )
        return {
            "status": STATUS_APPROVED,
            "approved": True,
            "route": ROUTE_ALLOW,
            "covert_alarm": False,
            "sig_alg": DEFAULT_SIG_ALG,
            "nonce": nonce,
            "distinct_roles": distinct_roles,
            "signer_ids": signer_ids,
            "receipt": receipt,
        }

    def evaluate_quorum(
        self,
        *,
        action: str,
        target_id: str,
        digest: str,
        nonce: str,
        signatures: Sequence[QuorumSignature],
        min_distinct_roles: int = 2,
    ) -> dict[str, Any]:
        """Verify role-separated Ed25519 quorum with silent duress trap detection."""
        with self._write_tx():
            return self._evaluate_quorum_in_tx(
                action=action,
                target_id=target_id,
                digest=digest,
                nonce=nonce,
                signatures=signatures,
                min_distinct_roles=min_distinct_roles,
            )

    def verify_receipt_chain(self) -> dict[str, Any]:
        """Verify WAL proof_receipt_v2 hash chain against delete/reorder/tamper."""
        head = self._conn.execute(
            "SELECT receipt_count, tip_hash FROM vault_chain_head WHERE singleton = 1"
        ).fetchone()
        if head is None:
            return {
                "valid": False,
                "checked_count": 0,
                "error_seq": None,
                "reason": "Missing vault_chain_head singleton row",
            }
        rows = self._conn.execute(
            "SELECT * FROM proof_receipt_v2 ORDER BY seq ASC"
        ).fetchall()

        expected_prev = GENESIS_RECEIPT_HASH
        for idx, row in enumerate(rows, start=1):
            seq = int(row["seq"])
            if seq != idx:
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "error_seq": seq,
                    "reason": f"Sequence gap/reorder: expected seq={idx}, got seq={seq}",
                }
            if str(row["schema"]) != PROOF_RECEIPT_SCHEMA:
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "error_seq": seq,
                    "reason": f"Unexpected receipt schema: {row['schema']!r}",
                }
            if not secrets.compare_digest(str(row["prev_hash"]), expected_prev):
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "error_seq": seq,
                    "reason": f"Broken prev_hash link at seq={seq}",
                }
            recomputed = _compute_receipt_hash(
                seq=seq,
                schema=str(row["schema"]),
                schema_version=str(row["schema_version"]),
                event_type=str(row["event_type"]),
                vault_mode=str(row["vault_mode"]),
                status=str(row["status"]),
                actor_id=str(row["actor_id"]),
                sig_alg=str(row["sig_alg"]),
                nonce=str(row["nonce"]),
                created_at=str(row["created_at"]),
                payload_json=str(row["payload_json"]),
                prev_hash=str(row["prev_hash"]),
            )
            if not secrets.compare_digest(recomputed, str(row["receipt_hash"])):
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "error_seq": seq,
                    "reason": f"Tampered receipt_hash mismatch at seq={seq}",
                }
            expected_prev = str(row["receipt_hash"])

        head_count = int(head["receipt_count"])
        head_tip = str(head["tip_hash"])
        if len(rows) != head_count:
            return {
                "valid": False,
                "checked_count": len(rows),
                "error_seq": head_count,
                "reason": (
                    f"Receipt count mismatch: head={head_count}, actual={len(rows)}"
                ),
            }
        if not secrets.compare_digest(expected_prev, head_tip):
            return {
                "valid": False,
                "checked_count": len(rows),
                "error_seq": len(rows),
                "reason": "Chain tip_hash does not match vault_chain_head",
            }
        return {
            "valid": True,
            "checked_count": len(rows),
            "tip_hash": expected_prev,
            "error_seq": None,
            "reason": "proof_receipt_v2 chain verified",
        }

    def list_receipts(self) -> list[dict[str, Any]]:
        """Return ordered copy of all proof_receipt_v2 rows."""
        rows = self._conn.execute(
            "SELECT * FROM proof_receipt_v2 ORDER BY seq ASC"
        ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            out.append(
                {
                    "seq": int(row["seq"]),
                    "schema": str(row["schema"]),
                    "schema_version": str(row["schema_version"]),
                    "event_type": str(row["event_type"]),
                    "vault_mode": str(row["vault_mode"]),
                    "status": str(row["status"]),
                    "actor_id": str(row["actor_id"]),
                    "sig_alg": str(row["sig_alg"]),
                    "nonce": str(row["nonce"]),
                    "created_at": str(row["created_at"]),
                    "payload": json.loads(str(row["payload_json"])),
                    "prev_hash": str(row["prev_hash"]),
                    "receipt_hash": str(row["receipt_hash"]),
                }
            )
        return out

    # -----------------------------------------------------------------------
    # Shadow-Mode Model Registry & Signed Cap-Free Weight Rollback
    # -----------------------------------------------------------------------

    def register_active_model(
        self,
        *,
        model_id: str,
        checkpoint_dir: Path | str,
        actor_id: str,
        nonce: str,
    ) -> dict[str, Any]:
        """Bootstrap the initial active .safetensors model (refuses overwrite)."""
        mid = _validate_id(model_id, "model_id")
        info = checkpoint_safetensors_digest(checkpoint_dir)
        ts = _utc_now_iso()
        with self._write_tx():
            existing = self._conn.execute(
                "SELECT model_id FROM model_registry WHERE slot = 'active'"
            ).fetchone()
            if existing is not None:
                raise ModelRegistryError(
                    "Active model already registered; use shadow promotion or rollback"
                )
            self._conn.execute(
                """
                INSERT INTO model_registry (
                    slot, model_id, checkpoint_dir, safetensors_sha256,
                    safetensors_files_json, registered_at
                )
                VALUES ('active', ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    info["checkpoint_dir"],
                    info["safetensors_sha256"],
                    json.dumps(info["safetensors_files"]),
                    ts,
                ),
            )
            receipt = self._append_receipt_in_tx(
                event_type="model_active_bootstrap",
                status=STATUS_APPROVED,
                actor_id=actor_id,
                nonce=nonce,
                payload={
                    "model_id": mid,
                    "safetensors_files": info["safetensors_files"],
                    "safetensors_sha256": info["safetensors_sha256"],
                },
            )
        return {"model_id": mid, **info, "registered_at": ts, "receipt": receipt}

    def register_shadow_model(
        self,
        *,
        model_id: str,
        checkpoint_dir: Path | str,
        actor_id: str,
        nonce: str,
    ) -> dict[str, Any]:
        """Stage a verified .safetensors shadow candidate without replacing active."""
        mid = _validate_id(model_id, "model_id")
        info = checkpoint_safetensors_digest(checkpoint_dir)
        ts = _utc_now_iso()
        with self._write_tx():
            self._conn.execute(
                """
                INSERT INTO model_registry (
                    slot, model_id, checkpoint_dir, safetensors_sha256,
                    safetensors_files_json, registered_at
                )
                VALUES ('shadow', ?, ?, ?, ?, ?)
                ON CONFLICT(slot) DO UPDATE SET
                    model_id = excluded.model_id,
                    checkpoint_dir = excluded.checkpoint_dir,
                    safetensors_sha256 = excluded.safetensors_sha256,
                    safetensors_files_json = excluded.safetensors_files_json,
                    registered_at = excluded.registered_at
                """,
                (
                    mid,
                    info["checkpoint_dir"],
                    info["safetensors_sha256"],
                    json.dumps(info["safetensors_files"]),
                    ts,
                ),
            )
            receipt = self._append_receipt_in_tx(
                event_type="model_shadow_staged",
                status=STATUS_APPROVED,
                actor_id=actor_id,
                nonce=nonce,
                payload={
                    "model_id": mid,
                    "safetensors_files": info["safetensors_files"],
                    "safetensors_sha256": info["safetensors_sha256"],
                },
            )
        return {"model_id": mid, **info, "registered_at": ts, "receipt": receipt}

    def promote_shadow_to_active(
        self,
        *,
        signatures: Sequence[QuorumSignature],
        nonce: str,
        min_distinct_roles: int = 2,
    ) -> dict[str, Any]:
        """Promote verified shadow model to active under role-separated quorum."""
        with self._write_tx():
            shadow = self._conn.execute(
                "SELECT * FROM model_registry WHERE slot = 'shadow'"
            ).fetchone()
            if shadow is None:
                raise ModelRegistryError("No shadow model staged for promotion")

            shadow_id = str(shadow["model_id"])
            shadow_dir = str(shadow["checkpoint_dir"])
            shadow_sha = str(shadow["safetensors_sha256"])

            # Re-verify .safetensors integrity on disk right before promotion.
            disk_info = checkpoint_safetensors_digest(shadow_dir)
            if not secrets.compare_digest(disk_info["safetensors_sha256"], shadow_sha):
                raise ModelRegistryError(
                    f"Shadow checkpoint {shadow_id!r} SHA-256 changed on disk"
                )

            quorum_res = self._evaluate_quorum_in_tx(
                action="promote_shadow_to_active",
                target_id=shadow_id,
                digest=shadow_sha,
                nonce=nonce,
                signatures=signatures,
                min_distinct_roles=min_distinct_roles,
            )
            if quorum_res["status"] == STATUS_SILENT_DURESS_REDIRECT:
                return quorum_res

            active = self._conn.execute(
                "SELECT * FROM model_registry WHERE slot = 'active'"
            ).fetchone()
            ts = _utc_now_iso()
            previous_id: str | None = None
            previous_sha: str | None = None
            if active is not None:
                previous_id = str(active["model_id"])
                previous_sha = str(active["safetensors_sha256"])
                self._conn.execute(
                    """
                    INSERT INTO model_history (
                        model_id, checkpoint_dir, safetensors_sha256,
                        safetensors_files_json, archived_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        previous_id,
                        str(active["checkpoint_dir"]),
                        previous_sha,
                        str(active["safetensors_files_json"]),
                        ts,
                    ),
                )

            self._conn.execute(
                """
                INSERT INTO model_registry (
                    slot, model_id, checkpoint_dir, safetensors_sha256,
                    safetensors_files_json, registered_at
                )
                VALUES ('active', ?, ?, ?, ?, ?)
                ON CONFLICT(slot) DO UPDATE SET
                    model_id = excluded.model_id,
                    checkpoint_dir = excluded.checkpoint_dir,
                    safetensors_sha256 = excluded.safetensors_sha256,
                    safetensors_files_json = excluded.safetensors_files_json,
                    registered_at = excluded.registered_at
                """,
                (
                    shadow_id,
                    shadow_dir,
                    shadow_sha,
                    str(shadow["safetensors_files_json"]),
                    ts,
                ),
            )
            self._conn.execute("DELETE FROM model_registry WHERE slot = 'shadow'")
            promo_receipt = self._append_receipt_in_tx(
                event_type="model_shadow_promoted",
                status=STATUS_APPROVED,
                actor_id=quorum_res["signer_ids"][0],
                nonce=f"{nonce}:promoted",
                payload={
                    "active_model_id": shadow_id,
                    "active_sha256": shadow_sha,
                    "distinct_roles": quorum_res["distinct_roles"],
                    "previous_model_id": previous_id,
                    "previous_sha256": previous_sha,
                    "signer_ids": quorum_res["signer_ids"],
                },
            )
            return {
                "status": STATUS_APPROVED,
                "approved": True,
                "route": ROUTE_ALLOW,
                "covert_alarm": False,
                "active_model_id": shadow_id,
                "active_sha256": shadow_sha,
                "previous_model_id": previous_id,
                "previous_sha256": previous_sha,
                "distinct_roles": quorum_res["distinct_roles"],
                "receipt": promo_receipt,
            }

    def rollback_active_model(
        self,
        *,
        signer_pubkey_hex: str,
        signature_hex: str,
        nonce: str,
        reason: str = "operator_weight_rollback",
    ) -> dict[str, Any]:
        """Cap-free signed rollback restoring the prior verified .safetensors model."""
        with self._write_tx():
            active = self._conn.execute(
                "SELECT * FROM model_registry WHERE slot = 'active'"
            ).fetchone()
            prior = self._conn.execute(
                "SELECT * FROM model_history ORDER BY hist_id DESC LIMIT 1"
            ).fetchone()
            if active is None or prior is None:
                raise ModelRegistryError("No prior active model available for rollback")

            active_id = str(active["model_id"])
            prior_id = str(prior["model_id"])
            prior_dir = str(prior["checkpoint_dir"])
            prior_sha = str(prior["safetensors_sha256"])

            message = quorum_signing_message(
                action="rollback_active_model",
                target_id=active_id,
                digest=prior_sha,
                nonce=nonce,
            )
            normal_signers, duress_signers = self._inspect_signatures_in_tx(
                message=message,
                signatures=[
                    QuorumSignature(
                        pubkey_hex=signer_pubkey_hex,
                        signature_hex=signature_hex,
                    )
                ],
            )
            if duress_signers:
                actor = duress_signers[0]["signer_id"]
                receipt = self._append_receipt_in_tx(
                    event_type="silent_duress_redirect",
                    status=STATUS_SILENT_DURESS_REDIRECT,
                    actor_id=actor,
                    nonce=nonce,
                    payload={
                        "action": "rollback_active_model",
                        "covert_alarm": True,
                        "digest": prior_sha,
                        "route": ROUTE_DECEPTION_ZONE,
                        "target_id": active_id,
                    },
                )
                return {
                    "status": STATUS_SILENT_DURESS_REDIRECT,
                    "approved": False,
                    "route": ROUTE_DECEPTION_ZONE,
                    "covert_alarm": True,
                    "sig_alg": DEFAULT_SIG_ALG,
                    "nonce": nonce,
                    "receipt": receipt,
                }

            disk_info = checkpoint_safetensors_digest(prior_dir)
            if not secrets.compare_digest(disk_info["safetensors_sha256"], prior_sha):
                raise ModelRegistryError(
                    f"Prior checkpoint {prior_id!r} SHA-256 verification failed"
                )

            ts = _utc_now_iso()
            self._conn.execute(
                """
                UPDATE model_registry
                SET model_id = ?, checkpoint_dir = ?, safetensors_sha256 = ?,
                    safetensors_files_json = ?, registered_at = ?
                WHERE slot = 'active'
                """,
                (
                    prior_id,
                    prior_dir,
                    prior_sha,
                    str(prior["safetensors_files_json"]),
                    ts,
                ),
            )
            self._conn.execute(
                "DELETE FROM model_history WHERE hist_id = ?",
                (int(prior["hist_id"]),),
            )
            actor = normal_signers[0]["signer_id"]
            receipt = self._append_receipt_in_tx(
                event_type="model_weight_rollback",
                status=STATUS_APPROVED,
                actor_id=actor,
                nonce=nonce,
                payload={
                    "cap_free": True,
                    "previous_active_model_id": active_id,
                    "reason": str(reason).strip() or "operator_weight_rollback",
                    "restored_model_id": prior_id,
                    "restored_sha256": prior_sha,
                    "signer_role": normal_signers[0]["role"],
                },
            )
            return {
                "status": STATUS_APPROVED,
                "approved": True,
                "cap_free": True,
                "previous_active_model_id": active_id,
                "restored_model_id": prior_id,
                "restored_sha256": prior_sha,
                "receipt": receipt,
            }

    def get_model_state(self) -> dict[str, Any]:
        """Return current active model, shadow candidate, and rollback history."""
        rows = self._conn.execute("SELECT * FROM model_registry").fetchall()
        slots: dict[str, dict[str, Any] | None] = {"active": None, "shadow": None}
        for row in rows:
            slots[str(row["slot"])] = {
                "model_id": str(row["model_id"]),
                "checkpoint_dir": str(row["checkpoint_dir"]),
                "safetensors_sha256": str(row["safetensors_sha256"]),
                "safetensors_files": json.loads(str(row["safetensors_files_json"])),
                "registered_at": str(row["registered_at"]),
            }
        hist_rows = self._conn.execute(
            "SELECT * FROM model_history ORDER BY hist_id DESC"
        ).fetchall()
        history = [
            {
                "hist_id": int(r["hist_id"]),
                "model_id": str(r["model_id"]),
                "checkpoint_dir": str(r["checkpoint_dir"]),
                "safetensors_sha256": str(r["safetensors_sha256"]),
                "safetensors_files": json.loads(str(r["safetensors_files_json"])),
                "archived_at": str(r["archived_at"]),
            }
            for r in hist_rows
        ]
        return {
            "active_model": slots["active"],
            "shadow_model": slots["shadow"],
            "history": history,
        }
