"""Safetensors-only model artifact guard with SHA-256 manifest verification.

PROTOTYPE / LAB — Python stdlib only (`hashlib`, `json`, `secrets`).
Rejects pickle-capable or legacy weight files (`.bin`, `.pt`, `.pth`, `.pkl`),
requires at least one `.safetensors` file, and verifies SHA-256 digests when a
manifest is present or explicitly supplied.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

FORBIDDEN_WEIGHT_SUFFIXES: frozenset[str] = frozenset(
    {".bin", ".pt", ".pth", ".pkl"}
)
DEFAULT_MANIFEST_NAME = "sha256_manifest.json"
MANIFEST_SCHEMA = "safetensors_sha256_manifest_v1"
_CHUNK_SIZE = 65536


class ArtifactVerificationError(ValueError):
    """Raised when an artifact violates safetensors-only or SHA-256 policy."""


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest for a regular file."""
    target = Path(path)
    if not target.is_file():
        raise ArtifactVerificationError(f"File not found for hashing: {target}")
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_rel_posix(rel_path: str) -> str:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ArtifactVerificationError("Manifest contains blank or non-str path")
    if rel_path.startswith(("/", "\\")):
        raise ArtifactVerificationError(
            f"Manifest path must be relative, got {rel_path!r}"
        )
    parts = Path(rel_path).parts
    if ".." in parts or "\\" in rel_path:
        raise ArtifactVerificationError(
            f"Manifest path traversal rejected: {rel_path!r}"
        )
    return rel_path


def _scan_artifact_dir(
    artifact_dir: Path,
    *,
    exclude_path: Path | None = None,
) -> tuple[list[Path], list[str]]:
    root = Path(artifact_dir)
    if not root.is_dir():
        raise ArtifactVerificationError(f"Artifact directory not found: {root}")
    excluded_resolved = exclude_path.resolve() if exclude_path is not None else None

    files: list[Path] = []
    forbidden: list[str] = []
    safetensors_files: list[str] = []

    for child in sorted(root.rglob("*")):
        if not child.is_file():
            continue
        if excluded_resolved is not None and child.resolve() == excluded_resolved:
            continue
        rel = child.relative_to(root).as_posix()
        suffix = child.suffix.lower()
        if suffix in FORBIDDEN_WEIGHT_SUFFIXES:
            forbidden.append(rel)
            continue
        if suffix == ".safetensors":
            safetensors_files.append(rel)
        files.append(child)

    if forbidden:
        joined = ", ".join(forbidden)
        raise ArtifactVerificationError(
            f"Forbidden legacy/pickle weight file(s) rejected in {root}: {joined}"
        )
    if not safetensors_files:
        raise ArtifactVerificationError(
            f"No .safetensors weight file found in {root}"
        )
    return files, safetensors_files


def write_sha256_manifest(
    artifact_dir: Path,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Scan artifact_dir, enforce safetensors-only policy, and write SHA-256 manifest."""
    root = Path(artifact_dir)
    target_manifest = (
        Path(manifest_path)
        if manifest_path is not None
        else root / DEFAULT_MANIFEST_NAME
    )
    files, safetensors_files = _scan_artifact_dir(root, exclude_path=target_manifest)
    digests: dict[str, str] = {}
    for file_path in files:
        rel = file_path.relative_to(root).as_posix()
        digests[rel] = sha256_file(file_path)

    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "safetensors_files": sorted(safetensors_files),
        "file_count": len(digests),
        "files": dict(sorted(digests.items())),
    }
    target_manifest.parent.mkdir(parents=True, exist_ok=True)
    target_manifest.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def verify_safetensors_artifact(
    artifact_dir: Path,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify safetensors-only files and validate SHA-256 manifest when present."""
    root = Path(artifact_dir)
    explicit_manifest = manifest_path is not None
    target_manifest = (
        Path(manifest_path)
        if explicit_manifest
        else root / DEFAULT_MANIFEST_NAME
    )

    if explicit_manifest and not target_manifest.is_file():
        raise ArtifactVerificationError(
            f"Explicit SHA-256 manifest not found: {target_manifest}"
        )

    exclude = target_manifest if target_manifest.is_file() else None
    files, safetensors_files = _scan_artifact_dir(root, exclude_path=exclude)

    manifest_verified = False
    if target_manifest.is_file():
        try:
            raw_manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ArtifactVerificationError(
                f"Failed to read/parse SHA-256 manifest {target_manifest}: {exc}"
            ) from exc
        if not isinstance(raw_manifest, dict):
            raise ArtifactVerificationError("SHA-256 manifest must be a JSON object")
        if raw_manifest.get("schema") != MANIFEST_SCHEMA:
            raise ArtifactVerificationError(
                f"Unexpected manifest schema: {raw_manifest.get('schema')!r}"
            )
        listed = raw_manifest.get("files")
        if not isinstance(listed, dict) or not listed:
            raise ArtifactVerificationError(
                "SHA-256 manifest requires non-empty 'files' mapping"
            )

        manifest_keys: set[str] = set()
        for rel_raw, expected_hex in listed.items():
            rel = _validate_rel_posix(rel_raw)
            if not isinstance(expected_hex, str) or len(expected_hex.strip()) != 64:
                raise ArtifactVerificationError(
                    f"Invalid SHA-256 hex digest for {rel!r}"
                )
            expected = expected_hex.strip().lower()
            candidate = (root / rel).resolve()
            try:
                candidate.relative_to(root.resolve())
            except ValueError as exc:
                raise ArtifactVerificationError(
                    f"Manifest path escapes artifact directory: {rel!r}"
                ) from exc
            if not candidate.is_file():
                raise ArtifactVerificationError(
                    f"Manifest file missing on disk: {rel!r}"
                )
            if candidate.suffix.lower() in FORBIDDEN_WEIGHT_SUFFIXES:
                raise ArtifactVerificationError(
                    f"Forbidden weight file listed in manifest: {rel!r}"
                )
            actual = sha256_file(candidate)
            if not secrets.compare_digest(actual, expected):
                raise ArtifactVerificationError(
                    f"SHA-256 mismatch for {rel!r}: expected {expected}, got {actual}"
                )
            manifest_keys.add(rel)

        uncovered = sorted(set(safetensors_files) - manifest_keys)
        if uncovered:
            raise ArtifactVerificationError(
                "Safetensors file(s) not covered by manifest: "
                + ", ".join(uncovered)
            )
        manifest_verified = True

    return {
        "verified": True,
        "artifact_dir": str(root),
        "safetensors_files": sorted(safetensors_files),
        "manifest_verified": manifest_verified,
        "file_count": len(files),
    }
