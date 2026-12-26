"""Step 7a/7b security core: MonolithVault, Chameleon layer, DriftAutoTightener."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    # Step 7a: MonolithVault
    "AES_GCM_NONCE_BYTES": "security_core.monolith_vault",
    "DEFAULT_CHUNK_SIZE": "security_core.monolith_vault",
    "DEFAULT_SIG_ALG": "security_core.monolith_vault",
    "GENESIS_RECEIPT_HASH": "security_core.monolith_vault",
    "KEK_SIZE_BYTES": "security_core.monolith_vault",
    "MIN_CHUNK_SIZE": "security_core.monolith_vault",
    "PROOF_RECEIPT_SCHEMA": "security_core.monolith_vault",
    "PROOF_RECEIPT_SCHEMA_VERSION": "security_core.monolith_vault",
    "ROUTE_ALLOW": "security_core.monolith_vault",
    "ROUTE_DECEPTION_ZONE": "security_core.monolith_vault",
    "SEALED_ARCHIVE_SCHEMA": "security_core.monolith_vault",
    "SEAL_MANIFEST_FILENAME": "security_core.monolith_vault",
    "STANDARD_QUORUM_ROLES": "security_core.monolith_vault",
    "STATUS_APPROVED": "security_core.monolith_vault",
    "STATUS_DENIED": "security_core.monolith_vault",
    "STATUS_SILENT_DURESS_REDIRECT": "security_core.monolith_vault",
    "ForgeEphemeralKeyProvider": "security_core.monolith_vault",
    "KeyUnsealProvider": "security_core.monolith_vault",
    "ModelRegistryError": "security_core.monolith_vault",
    "MonolithVault": "security_core.monolith_vault",
    "MonolithVaultError": "security_core.monolith_vault",
    "QuorumError": "security_core.monolith_vault",
    "QuorumSignature": "security_core.monolith_vault",
    "ReceiptChainError": "security_core.monolith_vault",
    "ShamirKeyUnsealProvider": "security_core.monolith_vault",
    "ShamirSecretError": "security_core.monolith_vault",
    "ShamirShare": "security_core.monolith_vault",
    "VaultMode": "security_core.monolith_vault",
    "VaultModeViolationError": "security_core.monolith_vault",
    "WeightSealError": "security_core.monolith_vault",
    "checkpoint_safetensors_digest": "security_core.monolith_vault",
    "quorum_signing_message": "security_core.monolith_vault",
    "reconstruct_secret_shamir": "security_core.monolith_vault",
    "seal_weights_chunked": "security_core.monolith_vault",
    "split_secret_shamir": "security_core.monolith_vault",
    "unseal_weights_chunked": "security_core.monolith_vault",
    # Step 7b: Chameleon Stealth Layer & DriftAutoTightener
    "DECEPTION_TRIGGER_DURESS": "security_core.chameleon_layer",
    "DECEPTION_TRIGGER_REDIRECT": "security_core.chameleon_layer",
    "DECEPTION_VALID_TRIGGERS": "security_core.chameleon_layer",
    "DECEPTION_ZONE": "security_core.chameleon_layer",
    "DEFAULT_EXTERNAL_ERROR_CODE": "security_core.chameleon_layer",
    "DEFAULT_EXTERNAL_ERROR_MESSAGE": "security_core.chameleon_layer",
    "SPA_ACTION_ALLOW": "security_core.chameleon_layer",
    "SPA_ACTION_DROP_SILENT": "security_core.chameleon_layer",
    "SPA_DEFAULT_MAX_NONCES": "security_core.chameleon_layer",
    "SPA_DEFAULT_WINDOW_SECONDS": "security_core.chameleon_layer",
    "SPA_SUPPORTED_SIG_ALGS": "security_core.chameleon_layer",
    "DarkPlaneSPAGate": "security_core.chameleon_layer",
    "DriftAutoTightener": "security_core.chameleon_layer",
    "IllusionistEngine": "security_core.chameleon_layer",
    "PhantomMorphingShield": "security_core.chameleon_layer",
    "build_spa_knock_token": "security_core.chameleon_layer",
    "spa_knock_signing_bytes": "security_core.chameleon_layer",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        module = importlib.import_module(_EXPORTS[name])
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
