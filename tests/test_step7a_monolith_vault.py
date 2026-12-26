"""Offline 0-CU tests for Step 7a MonolithVault (M16a).

Covers:
1. GF(256) 2-of-3 (and 3-of-5) Shamir KEK split/reconstruct + corruption checks.
2. Chunked AES-256-GCM seal/unseal round-trip, tamper & swap detection, and
   FORGE vs MONOLITH_STRICT key separation.
3. Role-separated Ed25519 quorum (distinct roles required).
4. Silent duress key redirect (`SILENT_DURESS_REDIRECT`, `DECEPTION_ZONE`).
5. `proof_receipt_v2` SQLite WAL chain, nonce replay guard, and tamper/delete checks.
6. Shadow-mode `.safetensors` promotion and signed cap-free weight rollback.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import secrets
import sqlite3
from pathlib import Path

import pytest

from gateway.durable_gateway import generate_ed25519_keypair, sign_bytes
from pipeline.artifact_guard import sha256_file, write_sha256_manifest
from security_core import (
    DEFAULT_SIG_ALG,
    PROOF_RECEIPT_SCHEMA,
    ROUTE_ALLOW,
    ROUTE_DECEPTION_ZONE,
    SEAL_MANIFEST_FILENAME,
    STATUS_APPROVED,
    STATUS_SILENT_DURESS_REDIRECT,
    ForgeEphemeralKeyProvider,
    ModelRegistryError,
    MonolithVault,
    QuorumError,
    QuorumSignature,
    ReceiptChainError,
    ShamirKeyUnsealProvider,
    ShamirSecretError,
    ShamirShare,
    VaultMode,
    VaultModeViolationError,
    WeightSealError,
    quorum_signing_message,
    reconstruct_secret_shamir,
    seal_weights_chunked,
    split_secret_shamir,
    unseal_weights_chunked,
)


def _make_safetensors_dir(root: Path, payload: bytes) -> tuple[Path, str]:
    root.mkdir(parents=True, exist_ok=True)
    weights = root / "model.safetensors"
    weights.write_bytes(payload)
    write_sha256_manifest(root)
    return root, sha256_file(weights)


# ---------------------------------------------------------------------------
# 1. GF(256) Shamir Secret Sharing
# ---------------------------------------------------------------------------


def test_shamir_2_of_3_all_pairs_and_3_of_5_reconstruct() -> None:
    kek = secrets.token_bytes(32)
    shares = split_secret_shamir(kek, threshold=2, shares=3)
    assert len(shares) == 3

    for pair in itertools.combinations(shares, 2):
        assert reconstruct_secret_shamir(pair) == kek
    assert reconstruct_secret_shamir(shares) == kek

    # Also verify 3-of-5 reconstruction.
    shares5 = split_secret_shamir(kek, threshold=3, shares=5)
    for combo in itertools.combinations(shares5, 3):
        assert reconstruct_secret_shamir(combo, threshold=3) == kek


def test_shamir_fail_closed_on_insufficient_duplicate_or_corrupted_shares() -> None:
    kek = secrets.token_bytes(32)
    shares = split_secret_shamir(kek, threshold=2, shares=3)

    # 1 share fails closed.
    with pytest.raises(ShamirSecretError, match="Insufficient"):
        reconstruct_secret_shamir([shares[0]])

    # Duplicate share index fails closed.
    with pytest.raises(ShamirSecretError, match="Duplicate"):
        reconstruct_secret_shamir([shares[0], shares[0]])

    # Index 0 rejected.
    with pytest.raises(ShamirSecretError):
        ShamirShare(index=0, value=kek, threshold=2, total_shares=3)

    # Mismatched share lengths rejected.
    bad_len = ShamirShare(
        index=2, value=shares[1].value[:-1], threshold=2, total_shares=3
    )
    with pytest.raises(ShamirSecretError, match="Mismatched"):
        reconstruct_secret_shamir([shares[0], bad_len])

    # Corrupted 3rd share caught via polynomial consistency check.
    flipped = bytearray(shares[2].value)
    flipped[5] ^= 0x01
    corrupted = ShamirShare(
        index=shares[2].index,
        value=bytes(flipped),
        threshold=shares[2].threshold,
        total_shares=shares[2].total_shares,
    )
    with pytest.raises(ShamirSecretError, match="Corrupted"):
        reconstruct_secret_shamir([shares[0], shares[1], corrupted])


# ---------------------------------------------------------------------------
# 2. Chunked AES-256-GCM Weight Sealing & Forge vs. Prod Separation
# ---------------------------------------------------------------------------


def test_chunked_aes_gcm_roundtrip_tamper_swap_and_mode_separation(
    tmp_path: Path,
) -> None:
    kek = secrets.token_bytes(32)
    kek_sha = hashlib.sha256(kek).hexdigest()
    shares = split_secret_shamir(kek, threshold=2, shares=3)
    prod_provider = ShamirKeyUnsealProvider(
        [shares[0], shares[2]], threshold=2, expected_kek_sha256=kek_sha
    )
    forge_provider = ForgeEphemeralKeyProvider()

    src_dir, orig_sha = _make_safetensors_dir(
        tmp_path / "src", b"SYNTH_SAFETENSORS_" * 400
    )
    src_file = src_dir / "model.safetensors"
    sealed_strict = tmp_path / "sealed_strict"

    # FORGE provider cannot seal in MONOLITH_STRICT mode.
    with pytest.raises(VaultModeViolationError):
        seal_weights_chunked(
            src_file,
            tmp_path / "bad_seal",
            provider=forge_provider,
            vault_mode=VaultMode.MONOLITH_STRICT,
            chunk_size=1024,
        )

    # Reject forbidden .pkl / .bin weight files.
    pkl_file = tmp_path / "bad.pkl"
    pkl_file.write_bytes(b"not allowed")
    with pytest.raises(WeightSealError, match="Forbidden"):
        seal_weights_chunked(
            pkl_file,
            tmp_path / "sealed_pkl",
            provider=prod_provider,
            vault_mode=VaultMode.MONOLITH_STRICT,
            chunk_size=1024,
        )

    manifest = seal_weights_chunked(
        src_file,
        sealed_strict,
        provider=prod_provider,
        vault_mode=VaultMode.MONOLITH_STRICT,
        chunk_size=1024,
    )
    assert manifest["chunk_count"] >= 3
    nonces = [c["nonce_hex"] for c in manifest["chunks"]]
    assert len(set(nonces)) == len(nonces)

    # Round-trip unseal succeeds with another valid 2-of-3 share pair.
    prod_provider_alt = ShamirKeyUnsealProvider([shares[1], shares[2]], threshold=2)
    restored = tmp_path / "restored.safetensors"
    res = unseal_weights_chunked(
        sealed_strict,
        restored,
        provider=prod_provider_alt,
        expected_mode=VaultMode.MONOLITH_STRICT,
        expected_sha256=orig_sha,
    )
    assert res["verified"] is True
    assert sha256_file(restored) == orig_sha

    # FORGE provider refused when unsealing MONOLITH_STRICT archive.
    with pytest.raises(VaultModeViolationError):
        unseal_weights_chunked(
            sealed_strict,
            tmp_path / "refused1.safetensors",
            provider=forge_provider,
            expected_mode=VaultMode.MONOLITH_STRICT,
        )

    # FORGE-sealed archive works in FORGE mode, refused in MONOLITH_STRICT mode.
    sealed_forge = tmp_path / "sealed_forge"
    seal_weights_chunked(
        src_file,
        sealed_forge,
        provider=forge_provider,
        vault_mode=VaultMode.FORGE,
        chunk_size=1024,
    )
    forge_out = tmp_path / "forge_out.safetensors"
    assert (
        unseal_weights_chunked(
            sealed_forge,
            forge_out,
            provider=forge_provider,
            expected_mode=VaultMode.FORGE,
        )["verified"]
        is True
    )
    with pytest.raises(VaultModeViolationError):
        unseal_weights_chunked(
            sealed_forge,
            tmp_path / "refused2.safetensors",
            provider=prod_provider,
            expected_mode=VaultMode.MONOLITH_STRICT,
        )

    # Flip 1 ciphertext byte -> fail closed, no partial file emitted.
    tampered_dir = tmp_path / "sealed_tampered"
    tampered_dir.mkdir()
    for item in sealed_strict.iterdir():
        (tampered_dir / item.name).write_bytes(item.read_bytes())
    c0 = tampered_dir / "chunk_000000.bin"
    raw0 = bytearray(c0.read_bytes())
    raw0[10] ^= 0xFF
    c0.write_bytes(bytes(raw0))
    tamper_out = tmp_path / "tamper_out.safetensors"
    with pytest.raises(WeightSealError):
        unseal_weights_chunked(
            tampered_dir,
            tamper_out,
            provider=prod_provider,
            expected_mode=VaultMode.MONOLITH_STRICT,
        )
    assert not tamper_out.exists()

    # Swap chunk order -> fail closed, no partial file emitted.
    swapped_dir = tmp_path / "sealed_swapped"
    swapped_dir.mkdir()
    for item in sealed_strict.iterdir():
        (swapped_dir / item.name).write_bytes(item.read_bytes())
    b0 = (swapped_dir / "chunk_000000.bin").read_bytes()
    b1 = (swapped_dir / "chunk_000001.bin").read_bytes()
    (swapped_dir / "chunk_000000.bin").write_bytes(b1)
    (swapped_dir / "chunk_000001.bin").write_bytes(b0)
    # Even if someone forged ciphertext_sha256 in the manifest, GCM AAD rejects swap.
    m_data = json.loads((swapped_dir / SEAL_MANIFEST_FILENAME).read_text())
    m_data["chunks"][0]["ciphertext_sha256"], m_data["chunks"][1]["ciphertext_sha256"] = (
        m_data["chunks"][1]["ciphertext_sha256"],
        m_data["chunks"][0]["ciphertext_sha256"],
    )
    (swapped_dir / SEAL_MANIFEST_FILENAME).write_text(json.dumps(m_data))
    swap_out = tmp_path / "swap_out.safetensors"
    with pytest.raises(WeightSealError, match="authentication failed"):
        unseal_weights_chunked(
            swapped_dir,
            swap_out,
            provider=prod_provider,
            expected_mode=VaultMode.MONOLITH_STRICT,
        )
    assert not swap_out.exists()


# ---------------------------------------------------------------------------
# 3 & 4. Role-Separated Ed25519 Quorum & Silent Duress Keys
# ---------------------------------------------------------------------------


def test_role_separated_quorum_and_silent_duress_redirect(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.sqlite"
    sk_lead1, pk_lead1 = generate_ed25519_keypair()
    sk_lead2, pk_lead2 = generate_ed25519_keypair()
    sk_ops, pk_ops = generate_ed25519_keypair()
    sk_duress, pk_duress = generate_ed25519_keypair()
    sk_unknown, pk_unknown = generate_ed25519_keypair()

    digest = hashlib.sha256(b"artifact-v1").hexdigest()

    with MonolithVault(db_path, vault_mode=VaultMode.MONOLITH_STRICT) as vault:
        assert vault.journal_mode == "wal"
        vault.register_signer(signer_id="alice", role="soc_lead", pubkey_hex=pk_lead1)
        vault.register_signer(signer_id="bob", role="soc_lead", pubkey_hex=pk_lead2)
        vault.register_signer(signer_id="carol", role="sec_ops", pubkey_hex=pk_ops)
        vault.register_signer(
            signer_id="dave_duress",
            role="ciso_delegate",
            pubkey_hex=pk_duress,
            is_duress=True,
        )

        # Valid 2 distinct roles pass.
        msg_ok = quorum_signing_message(
            action="approve_release", target_id="rel-1", digest=digest, nonce="n-ok"
        )
        res = vault.evaluate_quorum(
            action="approve_release",
            target_id="rel-1",
            digest=digest,
            nonce="n-ok",
            signatures=[
                QuorumSignature(pk_lead1, sign_bytes(sk_lead1, msg_ok)),
                QuorumSignature(pk_ops, sign_bytes(sk_ops, msg_ok)),
            ],
        )
        assert res["status"] == STATUS_APPROVED
        assert res["approved"] is True
        assert res["route"] == ROUTE_ALLOW
        assert res["covert_alarm"] is False
        assert res["sig_alg"] == DEFAULT_SIG_ALG
        assert res["distinct_roles"] == ["sec_ops", "soc_lead"]

        # 1 signer fails.
        msg_one = quorum_signing_message(
            action="approve_release", target_id="rel-1", digest=digest, nonce="n-one"
        )
        with pytest.raises(QuorumError, match="Insufficient distinct"):
            vault.evaluate_quorum(
                action="approve_release",
                target_id="rel-1",
                digest=digest,
                nonce="n-one",
                signatures=[QuorumSignature(pk_lead1, sign_bytes(sk_lead1, msg_one))],
            )

        # 2 distinct keys with the SAME role fail.
        msg_same = quorum_signing_message(
            action="approve_release", target_id="rel-1", digest=digest, nonce="n-same"
        )
        with pytest.raises(QuorumError, match="Insufficient distinct"):
            vault.evaluate_quorum(
                action="approve_release",
                target_id="rel-1",
                digest=digest,
                nonce="n-same",
                signatures=[
                    QuorumSignature(pk_lead1, sign_bytes(sk_lead1, msg_same)),
                    QuorumSignature(pk_lead2, sign_bytes(sk_lead2, msg_same)),
                ],
            )

        # Unknown key fails.
        msg_unk = quorum_signing_message(
            action="approve_release", target_id="rel-1", digest=digest, nonce="n-unk"
        )
        with pytest.raises(QuorumError, match="Unknown signer"):
            vault.evaluate_quorum(
                action="approve_release",
                target_id="rel-1",
                digest=digest,
                nonce="n-unk",
                signatures=[
                    QuorumSignature(pk_lead1, sign_bytes(sk_lead1, msg_unk)),
                    QuorumSignature(pk_unknown, sign_bytes(sk_unknown, msg_unk)),
                ],
            )

        # Silent duress key triggers covert deception redirect (NO exception).
        msg_dur = quorum_signing_message(
            action="approve_release", target_id="rel-1", digest=digest, nonce="n-dur"
        )
        dur_res = vault.evaluate_quorum(
            action="approve_release",
            target_id="rel-1",
            digest=digest,
            nonce="n-dur",
            signatures=[
                QuorumSignature(pk_lead1, sign_bytes(sk_lead1, msg_dur)),
                QuorumSignature(pk_duress, sign_bytes(sk_duress, msg_dur)),
            ],
        )
        assert dur_res["status"] == STATUS_SILENT_DURESS_REDIRECT
        assert dur_res["approved"] is False
        assert dur_res["route"] == ROUTE_DECEPTION_ZONE
        assert dur_res["covert_alarm"] is True
        assert dur_res["receipt"]["schema"] == PROOF_RECEIPT_SCHEMA
        assert dur_res["receipt"]["payload"]["route"] == ROUTE_DECEPTION_ZONE
        assert dur_res["receipt"]["payload"]["covert_alarm"] is True

        assert vault.verify_receipt_chain()["valid"] is True


# ---------------------------------------------------------------------------
# 5. proof_receipt_v2 SQLite WAL Chain Integrity & Replay Guard
# ---------------------------------------------------------------------------


def test_receipt_chain_replay_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "chain.sqlite"
    with MonolithVault(db_path) as vault:
        assert vault.journal_mode == "wal"
        for i in range(1, 4):
            vault.append_receipt(
                event_type="vault_check",
                status=STATUS_APPROVED,
                actor_id="soc_lead",
                nonce=f"rcpt-{i}",
                payload={"step": i},
            )
        assert vault.verify_receipt_chain()["valid"] is True
        assert vault.verify_receipt_chain()["checked_count"] == 3

        # Duplicate nonce rejected cleanly.
        with pytest.raises(ReceiptChainError, match="replay"):
            vault.append_receipt(
                event_type="vault_check",
                status=STATUS_APPROVED,
                actor_id="soc_lead",
                nonce="rcpt-2",
                payload={"step": 99},
            )

    # Test 1: Tamper payload in seq=2.
    tamper_db = tmp_path / "tamper.sqlite"
    tamper_db.write_bytes(db_path.read_bytes())
    conn = sqlite3.connect(str(tamper_db))
    conn.execute(
        "UPDATE proof_receipt_v2 SET payload_json = ? WHERE seq = 2",
        ('{"step":999}',),
    )
    conn.commit()
    conn.close()
    with MonolithVault(tamper_db) as v:
        check = v.verify_receipt_chain()
        assert check["valid"] is False
        assert check["error_seq"] == 2

    # Test 2: Delete middle row (seq=2).
    del_mid_db = tmp_path / "del_mid.sqlite"
    del_mid_db.write_bytes(db_path.read_bytes())
    conn = sqlite3.connect(str(del_mid_db))
    conn.execute("DELETE FROM proof_receipt_v2 WHERE seq = 2")
    conn.commit()
    conn.close()
    with MonolithVault(del_mid_db) as v:
        check = v.verify_receipt_chain()
        assert check["valid"] is False

    # Test 3: Delete tail row (seq=3) -> caught by vault_chain_head.
    del_tail_db = tmp_path / "del_tail.sqlite"
    del_tail_db.write_bytes(db_path.read_bytes())
    conn = sqlite3.connect(str(del_tail_db))
    conn.execute("DELETE FROM proof_receipt_v2 WHERE seq = 3")
    conn.commit()
    conn.close()
    with MonolithVault(del_tail_db) as v:
        check = v.verify_receipt_chain()
        assert check["valid"] is False


# ---------------------------------------------------------------------------
# 6. Shadow-Mode Model Registry & Signed Weight Rollback
# ---------------------------------------------------------------------------


def test_shadow_mode_promotion_duress_and_cap_free_rollback(tmp_path: Path) -> None:
    v1_dir, v1_sha = _make_safetensors_dir(tmp_path / "model_v1", b"V1_WEIGHTS" * 100)
    v2_dir, v2_sha = _make_safetensors_dir(tmp_path / "model_v2", b"V2_WEIGHTS" * 100)
    bad_dir = tmp_path / "model_bad"
    bad_dir.mkdir()
    (bad_dir / "model.bin").write_bytes(b"pickle weights")

    sk_lead, pk_lead = generate_ed25519_keypair()
    sk_ops, pk_ops = generate_ed25519_keypair()
    sk_duress, pk_duress = generate_ed25519_keypair()

    with MonolithVault(tmp_path / "registry.sqlite") as vault:
        vault.register_signer(signer_id="lead", role="soc_lead", pubkey_hex=pk_lead)
        vault.register_signer(signer_id="ops", role="sec_ops", pubkey_hex=pk_ops)
        vault.register_signer(
            signer_id="ops_duress",
            role="ciso_delegate",
            pubkey_hex=pk_duress,
            is_duress=True,
        )

        # Reject non-safetensors shadow candidate.
        with pytest.raises(ModelRegistryError, match="Forbidden"):
            vault.register_shadow_model(
                model_id="l2-bad",
                checkpoint_dir=bad_dir,
                actor_id="lead",
                nonce="n-bad",
            )

        vault.register_active_model(
            model_id="l2-v1", checkpoint_dir=v1_dir, actor_id="lead", nonce="n-v1"
        )
        vault.register_shadow_model(
            model_id="l2-v2", checkpoint_dir=v2_dir, actor_id="ops", nonce="n-v2"
        )

        # Duress signature during promotion leaves v1 active untouched.
        msg_dur = quorum_signing_message(
            action="promote_shadow_to_active",
            target_id="l2-v2",
            digest=v2_sha,
            nonce="n-promo-duress",
        )
        dur = vault.promote_shadow_to_active(
            nonce="n-promo-duress",
            signatures=[
                QuorumSignature(pk_lead, sign_bytes(sk_lead, msg_dur)),
                QuorumSignature(pk_duress, sign_bytes(sk_duress, msg_dur)),
            ],
        )
        assert dur["status"] == STATUS_SILENT_DURESS_REDIRECT
        assert vault.get_model_state()["active_model"]["model_id"] == "l2-v1"

        # Valid 2-role quorum promotes v2 -> active.
        msg_promo = quorum_signing_message(
            action="promote_shadow_to_active",
            target_id="l2-v2",
            digest=v2_sha,
            nonce="n-promo-ok",
        )
        promo = vault.promote_shadow_to_active(
            nonce="n-promo-ok",
            signatures=[
                QuorumSignature(pk_lead, sign_bytes(sk_lead, msg_promo)),
                QuorumSignature(pk_ops, sign_bytes(sk_ops, msg_promo)),
            ],
        )
        assert promo["status"] == STATUS_APPROVED
        assert promo["active_model_id"] == "l2-v2"
        assert promo["active_sha256"] == v2_sha
        state = vault.get_model_state()
        assert state["active_model"]["model_id"] == "l2-v2"
        assert state["shadow_model"] is None
        assert len(state["history"]) == 1

        # Signed cap-free rollback restores v1 and its verified SHA-256 digest.
        msg_rb = quorum_signing_message(
            action="rollback_active_model",
            target_id="l2-v2",
            digest=v1_sha,
            nonce="n-rb-1",
        )
        rb = vault.rollback_active_model(
            signer_pubkey_hex=pk_lead,
            signature_hex=sign_bytes(sk_lead, msg_rb),
            nonce="n-rb-1",
            reason="regression_detected",
        )
        assert rb["status"] == STATUS_APPROVED
        assert rb["cap_free"] is True
        assert rb["restored_model_id"] == "l2-v1"
        assert rb["restored_sha256"] == v1_sha
        assert vault.get_model_state()["active_model"]["safetensors_sha256"] == v1_sha
        assert vault.verify_receipt_chain()["valid"] is True
