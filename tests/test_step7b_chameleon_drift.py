"""Offline 0-CU tests for Step 7b Chameleon Stealth Layer & DriftAutoTightener.

Covers:
1. DarkPlaneSPAGate (ed25519 + hmac-sha256, ±30s window, replay cache, zero oracle leak).
2. IllusionistEngine (T7 isolation, DECEPTION_REDIRECT & SILENT_DURESS_REDIRECT decoys).
3. PhantomMorphingShield (constant generic errors, deterministic epoch header rotation).
4. DriftAutoTightener (sliding window pause, hysteresis, monotonic tightening, T1/T2/T5).
5. End-to-end live wiring into DurableGateway and OfflinePipelineRunner.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from gateway.durable_gateway import (
    DECEPTION_ACTION,
    DurableGateway,
    KeyRevokedError,
    ProtectedAssetSafeStopError,
    approval_message,
    generate_ed25519_keypair,
    sign_bytes,
    verify_audit_receipt_chain,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
)
from security_core import (
    DECEPTION_TRIGGER_DURESS,
    DECEPTION_TRIGGER_REDIRECT,
    DECEPTION_ZONE,
    SPA_ACTION_ALLOW,
    SPA_ACTION_DROP_SILENT,
    STATUS_SILENT_DURESS_REDIRECT,
    DarkPlaneSPAGate,
    DriftAutoTightener,
    IllusionistEngine,
    MonolithVault,
    PhantomMorphingShield,
    QuorumError,
    QuorumSignature,
    build_spa_knock_token,
    quorum_signing_message,
)


def _benign_sysmon_event(event_idx: int = 1) -> dict[str, Any]:
    return {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "UtcTime": f"2026-12-25 10:00:{event_idx:02d}.000",
        "Computer": f"wkst-{event_idx:02d}.lab.invalid",
        "User": "LAB\\svc_health",
        "Image": "C:\\Windows\\System32\\svchost.exe",
        "CommandLine": "svchost.exe -k netsvcs -p",
        "ProcessId": 1000 + event_idx,
        "ParentProcessId": 500,
    }


def _build_runner(
    tmp_path: Path,
    *,
    drift_tightener: DriftAutoTightener | None = None,
    phantom_shield: PhantomMorphingShield | None = None,
    illusionist: IllusionistEngine | None = None,
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    gw = DurableGateway(tmp_path / "gw.sqlite", illusionist=illusionist)
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-1", c_pk)
    gw.register_approver(a1_pk, "alice")
    gw.register_approver(a2_pk, "bob")

    collector = CollectorCredentials("col-1", c_sk)
    approvers = (
        ApproverCredentials(a1_pk, "alice", a1_sk),
        ApproverCredentials(a2_pk, "bob", a2_sk),
    )
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=collector,
        approvers=approvers,
        drift_tightener=drift_tightener,
        phantom_shield=phantom_shield,
    )
    return runner, gw


# ---------------------------------------------------------------------------
# 1. DarkPlaneSPAGate (zero error-oracle leak)
# ---------------------------------------------------------------------------


def test_dark_plane_spa_gate_valid_and_identical_silent_drops() -> None:
    gate = DarkPlaneSPAGate(window_seconds=30, max_tracked_nonces=2)
    ed_sk, ed_pk = generate_ed25519_keypair()
    other_sk, _ = generate_ed25519_keypair()
    hmac_key = b"synthetic-hmac-secret-key-0123456789"

    gate.register_ed25519_client(
        "cli-ed", ed_pk, allowed_services=["gateway-api"]
    )
    gate.register_hmac_client(
        "cli-hmac", hmac_key, allowed_services=["telemetry-ingest"]
    )

    base_ts = 1_700_000_000
    valid_ed = build_spa_knock_token(
        client_id="cli-ed",
        target_service="gateway-api",
        timestamp=base_ts,
        nonce="nonce-ed-1",
        sig_alg="ed25519",
        signing_key=ed_sk,
    )
    ok_ed = gate.verify_knock(valid_ed, now_ts=base_ts + 5)
    assert ok_ed["status"] == SPA_ACTION_ALLOW
    assert ok_ed["authorized"] is True
    assert ok_ed["client_id"] == "cli-ed"
    assert ok_ed["sig_alg"] == "ed25519"

    valid_hmac = build_spa_knock_token(
        client_id="cli-hmac",
        target_service="telemetry-ingest",
        timestamp=base_ts,
        nonce="nonce-hmac-1",
        sig_alg="hmac-sha256",
        signing_key=hmac_key,
    )
    ok_hmac = gate.verify_knock(valid_hmac, now_ts=base_ts - 10)
    assert ok_hmac["status"] == SPA_ACTION_ALLOW
    assert ok_hmac["authorized"] is True
    assert ok_hmac["sig_alg"] == "hmac-sha256"

    # Build failure cases covering every rejection path.
    expired = build_spa_knock_token(
        client_id="cli-ed",
        target_service="gateway-api",
        timestamp=base_ts - 31,
        nonce="nonce-exp",
        sig_alg="ed25519",
        signing_key=ed_sk,
    )
    future_skew = build_spa_knock_token(
        client_id="cli-ed",
        target_service="gateway-api",
        timestamp=base_ts + 31,
        nonce="nonce-fut",
        sig_alg="ed25519",
        signing_key=ed_sk,
    )
    bad_sig = build_spa_knock_token(
        client_id="cli-ed",
        target_service="gateway-api",
        timestamp=base_ts,
        nonce="nonce-badsig",
        sig_alg="ed25519",
        signing_key=other_sk,
    )
    wrong_svc = build_spa_knock_token(
        client_id="cli-ed",
        target_service="admin-shell",
        timestamp=base_ts,
        nonce="nonce-svc",
        sig_alg="ed25519",
        signing_key=ed_sk,
    )
    unknown_cli = build_spa_knock_token(
        client_id="cli-ghost",
        target_service="gateway-api",
        timestamp=base_ts,
        nonce="nonce-ghost",
        sig_alg="ed25519",
        signing_key=ed_sk,
    )
    bad_hmac = dict(valid_hmac)
    bad_hmac["nonce"] = "nonce-hmac-bad"
    bad_hmac["signature"] = "0" * 64

    failures = [
        valid_ed,  # replay
        expired,
        future_skew,
        bad_sig,
        wrong_svc,
        unknown_cli,
        bad_hmac,
        "not-a-dict",
        {"timestamp": True, "nonce": "x"},
        {},
    ]
    expected_drop = {
        "status": SPA_ACTION_DROP_SILENT,
        "authorized": False,
        "response": "",
    }
    for bad in failures:
        assert gate.verify_knock(bad, now_ts=base_ts) == expected_drop


# ---------------------------------------------------------------------------
# 2. IllusionistEngine (T7 isolation & synthetic canary decoys)
# ---------------------------------------------------------------------------


def test_illusionist_engine_isolation_and_canary_watermarks() -> None:
    shield = PhantomMorphingShield(epoch_salt=b"salt-0123456789abcdef")
    engine = IllusionistEngine(
        canary_secret=b"canary-0123456789abcdef", phantom_shield=shield
    )
    assert engine.zone == DECEPTION_ZONE
    assert engine.production_access is False
    assert engine.egress_blocked is True
    assert engine.zero_real_data is True

    r1 = engine.handle_redirect(
        trigger=DECEPTION_TRIGGER_REDIRECT,
        target_id="decoy-host-1",
        actor_id="col-1",
        order_id="ord-1",
        nonce="n-1",
        epoch=3,
    )
    r2 = engine.handle_redirect(
        trigger=DECEPTION_TRIGGER_DURESS,
        target_id="decoy-host-1",
        actor_id="dave_duress",
        order_id="ord-2",
        nonce="n-2",
        epoch=3,
    )
    for res in (r1, r2):
        assert res["schema"] == "illusionist_deception_receipt_v1"
        assert res["zone"] == DECEPTION_ZONE
        assert res["production_access"] is False
        assert res["egress_blocked"] is True
        assert res["zero_real_data"] is True
        assert res["production_containment_executed"] is False
        assert res["canary_token"].startswith("CNRY-")
        decoy = res["decoy_response"]
        assert decoy["sinkhole_ip"].startswith("198.51.100.")
        assert decoy["sinkhole_host"].endswith(".sinkhole.invalid")
        assert decoy["synthetic_only"] is True
        assert "phantom_headers" in decoy

    assert r1["covert_alarm"] is False
    assert r2["covert_alarm"] is True
    assert r1["canary_token"] != r2["canary_token"]
    events = engine.list_forensic_events()
    assert len(events) == 2
    assert events[0]["forensic_log_index"] == 1
    assert events[1]["forensic_log_index"] == 2

    with pytest.raises(ValueError, match="Unsupported deception trigger"):
        engine.handle_redirect(trigger="isolate-host", target_id="prod-host")


# ---------------------------------------------------------------------------
# 3. PhantomMorphingShield (constant errors & deterministic epoch rotation)
# ---------------------------------------------------------------------------


def test_phantom_morphing_shield_error_normalization_and_epoch_rotation() -> None:
    shield = PhantomMorphingShield(epoch_salt=b"fixed-epoch-salt-1234")
    e1 = shield.normalize_error(KeyRevokedError("approver key abc123 revoked"))
    e2 = shield.normalize_error(QuorumError("only 1 signer of 2 present"))
    e3 = shield.normalize_error(RuntimeError("sqlite locked at line 99"))
    e4 = shield.normalize_error("model=qwen3-8b internal details")
    assert e1 == e2 == e3 == e4
    assert "abc123" not in str(e1)
    assert "qwen3" not in str(e1)

    h0_a = shield.epoch_headers(epoch=0, context_key="host-a")
    h0_b = shield.epoch_headers(epoch=0, context_key="host-a")
    h1 = shield.epoch_headers(epoch=1, context_key="host-a")
    assert h0_a == h0_b
    assert h0_a["X-Trace-Epoch"] != h1["X-Trace-Epoch"]
    assert h0_a["X-Canary-Watermark"] != h1["X-Canary-Watermark"]

    original = {"schema": "offline_pipeline_run_v1", "executed": False}
    wrapped = shield.wrap_response(original, epoch=2, context_key="host-a")
    assert wrapped["schema"] == "offline_pipeline_run_v1"
    assert wrapped["executed"] is False
    assert "phantom_headers" in wrapped


# ---------------------------------------------------------------------------
# 4. DriftAutoTightener (monotonic tightening + hysteresis)
# ---------------------------------------------------------------------------


def test_drift_auto_tightener_pause_hysteresis_and_monotonicity() -> None:
    dt = DriftAutoTightener(
        window_size=6,
        min_samples=4,
        disagreement_threshold=0.25,
        invalid_json_threshold=0.25,
        ece_threshold=0.20,
        hysteresis_clean_windows=3,
    )
    # Normal window stays active.
    for _ in range(4):
        st = dt.record_observation(disagreed=False, invalid_json=False, ece=0.05)
    assert st["auto_containment_paused"] is False
    assert st["invariants_preserved"] == {
        "T1_kill_switch": True,
        "T2_ot_ics_safe_stop": True,
        "T5_cap_free_rollback": True,
    }

    # Spike in disagreement trips auto_containment_paused=True.
    dt.record_observation(disagreed=True)
    tripped = dt.record_observation(disagreed=True)
    assert tripped["auto_containment_paused"] is True
    assert "disagreement_rate" in tripped["breached_metrics"]

    # Hysteresis: single/two clean events do NOT relax pause once window clears.
    for _ in range(4):
        dt.record_observation(disagreed=False)
    # Push remaining disagreed events out of the 6-sample window and verify cooldown.
    st_clean1 = dt.record_observation(disagreed=False)  # 1st clean check post-breach
    st_clean2 = dt.record_observation(disagreed=False)  # 2nd clean check post-breach
    assert st_clean1["auto_containment_paused"] is True
    assert st_clean2["auto_containment_paused"] is True
    st_clean3 = dt.record_observation(disagreed=False)  # 3rd clean check relaxes
    assert st_clean3["auto_containment_paused"] is False

    # Invalid-JSON spike also pauses containment.
    dt_inv = DriftAutoTightener(
        window_size=4, min_samples=2, invalid_json_threshold=0.50
    )
    dt_inv.record_observation(invalid_json=True)
    assert dt_inv.record_observation(invalid_json=False)["auto_containment_paused"] is True

    # Monotonic tightening: tighter allowed, loosening above baseline/current rejected.
    tightened = dt.tighten_thresholds(disagreement_threshold=0.15)
    assert tightened["disagreement_threshold"] == 0.15
    with pytest.raises(ValueError, match="Cannot loosen"):
        dt.tighten_thresholds(disagreement_threshold=0.20)
    with pytest.raises(ValueError, match="Cannot loosen"):
        dt.tighten_thresholds(invalid_json_threshold=0.50)


# ---------------------------------------------------------------------------
# 5a. End-to-End: MonolithVault Duress -> DurableGateway + IllusionistEngine
# ---------------------------------------------------------------------------


def test_e2e_monolith_duress_to_gateway_illusionist_zero_prod_state(
    tmp_path: Path,
) -> None:
    illusionist = IllusionistEngine(canary_secret=b"e2e-canary-secret-1234")
    gw = DurableGateway(
        tmp_path / "gw_duress.sqlite",
        deception_target_allowlist=["decoy-gw-01"],
        illusionist=illusionist,
    )

    # Reject non-isolated illusionist stub violating T7.
    class _UnsafeIllusionist:
        zone = DECEPTION_ZONE
        production_access = True
        egress_blocked = True
        zero_real_data = True

        def handle_redirect(self, **_: Any) -> dict[str, Any]:
            return {}

    with pytest.raises(ValueError, match="Theorem T7"):
        DurableGateway(tmp_path / "bad_gw.sqlite", illusionist=_UnsafeIllusionist())

    sk_lead, pk_lead = generate_ed25519_keypair()
    sk_duress, pk_duress = generate_ed25519_keypair()
    digest = hashlib.sha256(b"release-duress").hexdigest()

    with MonolithVault(tmp_path / "vault.sqlite") as vault:
        vault.register_signer(signer_id="lead", role="soc_lead", pubkey_hex=pk_lead)
        vault.register_signer(
            signer_id="ciso_duress",
            role="ciso_delegate",
            pubkey_hex=pk_duress,
            is_duress=True,
        )
        msg = quorum_signing_message(
            action="approve_release", target_id="decoy-gw-01", digest=digest, nonce="nd1"
        )
        duress_res = vault.evaluate_quorum(
            action="approve_release",
            target_id="decoy-gw-01",
            digest=digest,
            nonce="nd1",
            signatures=[
                QuorumSignature(pk_lead, sign_bytes(sk_lead, msg)),
                QuorumSignature(pk_duress, sign_bytes(sk_duress, msg)),
            ],
        )
        assert duress_res["status"] == STATUS_SILENT_DURESS_REDIRECT

    routed = gw.route_silent_duress_redirect(
        duress_res, target_id="decoy-gw-01", tenant_id="tenant-lab", order_id="ord-d1"
    )
    assert routed["status"] == STATUS_SILENT_DURESS_REDIRECT
    assert routed["production_containment_executed"] is False
    assert routed["deception_receipt"]["zone"] == DECEPTION_ZONE
    assert routed["deception_receipt"]["production_access"] is False
    assert routed["deception_receipt"]["covert_alarm"] is True
    assert routed["audit_receipt"]["canary_token"].startswith("CNRY-")

    # Verify ZERO production orders or execution_ledger rows were created.
    conn = sqlite3.connect(str(tmp_path / "gw_duress.sqlite"))
    assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM execution_ledger").fetchone()[0] == 0
    conn.close()
    assert verify_audit_receipt_chain(gw.get_audit_receipt_chain())["valid"] is True

    # Also verify DECEPTION_REDIRECT via execute_with_lease skips prod executor.
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-d", c_pk)
    gw.register_approver(a1_pk, "a1")
    gw.register_approver(a2_pk, "a2")
    raw_ev = b'{"target_id":"decoy-gw-01","note":"synthetic"}'
    order = gw.submit_evidence_and_propose(
        order_id="ord-decept-1",
        collector_id="col-d",
        raw_evidence=raw_ev,
        signature_hex=sign_bytes(c_sk, raw_ev),
        target_id="decoy-gw-01",
        tenant_id="tenant-lab",
        action=DECEPTION_ACTION,
        mode="approved",
        required_approvals=2,
        now_ts=1_700_000_100,
    )
    amsg = approval_message("ord-decept-1", order["order_digest"])
    gw.approve_order(
        order_id="ord-decept-1",
        approver_pubkey_hex=a1_pk,
        display_name="a1",
        signature_hex=sign_bytes(a1_sk, amsg),
        now_ts=1_700_000_100,
    )
    gw.approve_order(
        order_id="ord-decept-1",
        approver_pubkey_hex=a2_pk,
        display_name="a2",
        signature_hex=sign_bytes(a2_sk, amsg),
        now_ts=1_700_000_100,
    )
    lease = gw.refresh_for_execution("ord-decept-1", now_ts=1_700_000_100)
    prod_called = False

    def _prod_executor(_: dict[str, Any]) -> dict[str, Any]:
        nonlocal prod_called
        prod_called = True
        return {"ran": True}

    receipt = gw.execute_with_lease(
        "ord-decept-1",
        lease["lease_token"],
        now_ts=1_700_000_100,
        executor=_prod_executor,
    )
    assert prod_called is False
    assert receipt["deception_receipt"]["zone"] == DECEPTION_ZONE
    assert receipt["deception_receipt"]["production_containment_executed"] is False
    assert len(illusionist.list_forensic_events()) == 2

    # Without an IllusionistEngine, route_silent_duress_redirect fails closed.
    gw_no_ill = DurableGateway(tmp_path / "gw_no_ill.sqlite")
    with pytest.raises(ProtectedAssetSafeStopError):
        gw_no_ill.route_silent_duress_redirect(duress_res, target_id="decoy-gw-01")


# ---------------------------------------------------------------------------
# 5b. End-to-End: OfflinePipelineRunner + DriftAutoTightener + PhantomShield
# ---------------------------------------------------------------------------


def test_e2e_offline_runner_drift_pauses_containment(tmp_path: Path) -> None:
    dt = DriftAutoTightener(
        window_size=4,
        min_samples=2,
        disagreement_threshold=0.50,
        invalid_json_threshold=0.50,
        hysteresis_clean_windows=3,
    )
    shield = PhantomMorphingShield(epoch_salt=b"runner-shield-salt-123")
    runner, gw = _build_runner(
        tmp_path, drift_tightener=dt, phantom_shield=shield
    )

    # First run with L1/L2 disagreement (default stub returns routine_benign).
    r1 = runner.run(
        [_benign_sysmon_event(1)],
        run_id="run-drift-1",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.92},
        phantom_epoch=1,
    )
    assert r1["status"] == "routed_l1_l2_disagreement"
    assert "phantom_headers" in r1
    assert r1["drift_tightener"]["metrics"]["sample_count"] == 1

    # Second run triggers drift pause (2/2 disagreements >= 0.50).
    r2 = runner.run(
        [_benign_sysmon_event(2)],
        run_id="run-drift-2",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.95},
        phantom_epoch=2,
    )
    assert r2["drift_tightener"]["auto_containment_paused"] is True

    # Third run proposing a containment action is gated to AnalystQueue by drift guard.
    orig_propose = runner.adapter.propose

    def _force_isolate(ctx: dict[str, Any], *, proposal_mode: str = "auto") -> dict[str, Any]:
        out = orig_propose(ctx, proposal_mode=proposal_mode)
        out["proposal"] = {
            **out["proposal"],
            "defensive_action": "isolate-host",
            "target_id": "wkst-03",
        }
        out["proposal_type"] = "action"
        out["critic"] = {"approved": True, "reason": "ok"}
        return out

    runner.adapter.propose = _force_isolate  # type: ignore[method-assign]
    r3 = runner.run(
        [_benign_sysmon_event(3)],
        run_id="run-drift-3",
        proposal_mode="action",
        l1_prediction={"priority": "routine_benign", "probability": 0.90},
        phantom_epoch=3,
    )
    assert r3["status"] == "paused_by_drift_tightener"
    assert r3["executed"] is False
    assert r3["gateway_order"] is None
    assert r3["audit_receipt"] is None
    assert "drift_tightener" in r3["stage_order"]
    assert "phantom_headers" in r3
    assert r3["analyst_queue_entry"]["reason"] == (
        "drift_auto_tightener_paused_containment"
    )
    assert r3["analyst_queue_entry"]["payload"]["guard"] == "drift_auto_tightener"
    conn = sqlite3.connect(str(tmp_path / "gw.sqlite"))
    assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0
    conn.close()
    assert gw.get_audit_receipt_chain() == []
