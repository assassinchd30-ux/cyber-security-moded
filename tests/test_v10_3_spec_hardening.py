"""TDD hardening tests for v10.3 master dev spec gaps (Steps 1-6 + eval_manifest).

Strictly 0 CU, offline-only, synthetic RFC 5737 IPs & `.invalid` domains only,
zero new third-party dependencies.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agents.tier3_roles import DeterministicOfflineStubBackend, Tier3RoleSuite
from colab.eval_hard_soc_l4 import run_hard_soc_eval, write_eval_manifest
from defense_ops.common import EXIT_PROBLEM, OpsError
from defense_ops.heartbeat import (
    SensorHeartbeatMonitor,
    sign_sensor_heartbeat,
    verify_sensor_heartbeat,
)
from gateway.durable_gateway import (
    AUDIT_RECEIPT_SCHEMA_VERSION,
    BlastRadiusExceededError,
    DurableGateway,
    EvidenceReplayError,
    EvidenceSignatureError,
    GatewayValidationError,
    KeyRevokedError,
    KillSwitchEngagedError,
    approval_message,
    asset_tag_edit_message,
    bound_rollback_message,
    generate_ed25519_keypair,
    sign_bytes,
    verify_audit_receipt_chain,
)
from gateway.policy_check import (
    POLICY_VERSION,
    evaluate_gateway_policy_pure,
    evaluate_tiered_budget,
)
from gateway.rev_c_controls import (
    AnalystQueue,
    QuarantineQueue,
    QuarantineRejectedError,
)
from pipeline.claim_verifier import verify_claim_grounding
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
    enforce_severity_floor,
)
from pipeline.storm_dedup import PerCanaryTokenBucket, StormDeduplicator
from telemetry.ocsf_normalizer import normalize_record, normalize_stream_reconciled


def _make_runner_env(
    tmp_path: Path,
    *,
    stub_priority: str = "routine_benign",
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    col_priv, col_pub = generate_ed25519_keypair()
    a1_priv, a1_pub = generate_ed25519_keypair()
    a2_priv, a2_pub = generate_ed25519_keypair()
    aq = AnalystQueue(storage_path=tmp_path / "aq.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "qq.jsonl")
    gw = DurableGateway(
        tmp_path / "gw.db",
        analyst_queue=aq,
        quarantine_queue=qq,
        kill_switch_file=tmp_path / "kill.lock",
    )
    gw.register_collector("collector-01", col_pub)
    gw.register_approver(a1_pub, "alice")
    gw.register_approver(a2_pub, "bob")

    class _FixedPriorityBackend(DeterministicOfflineStubBackend):
        def run_tracer(self, context: Any) -> dict[str, Any]:
            out = super().run_tracer(context)
            out["priority"] = stub_priority
            return out

    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=CollectorCredentials("collector-01", col_priv),
        approvers=(
            ApproverCredentials(a1_pub, "alice", a1_priv),
            ApproverCredentials(a2_pub, "bob", a2_priv),
        ),
        role_suite=Tier3RoleSuite(backend=_FixedPriorityBackend()),
    )
    return runner, gw


def _low_suricata(seq: int, *, sev: int = 3, src_ip: str = "192.0.2.10") -> dict[str, Any]:
    # Suricata severity map: 3 -> OCSF 2 (low), 2 -> OCSF 3 (medium), 1 -> OCSF 5?
    return {
        "timestamp": f"2026-12-24T05:{(seq // 60) % 60:02d}:{seq % 60:02d}Z",
        "event_type": "alert",
        "host": "srv-storm-01.lab.invalid",
        "src_ip": src_ip,
        "dest_ip": "198.51.100.10",
        "dest_port": 443,
        "proto": "TCP",
        "flow_id": 100000 + seq,
        "alert": {
            "signature_id": 900100,
            "signature": "Synthetic storm rule",
            "category": "Misc activity",
            "severity": sev,
        },
    }


def _crit_wazuh(seq: int) -> dict[str, Any]:
    return {
        "timestamp": f"2026-12-24T05:{(seq // 60) % 60:02d}:{seq % 60:02d}Z",
        "agent": {"id": "007", "name": "srv-storm-01.lab.invalid", "ip": "192.0.2.10"},
        "rule": {
            "id": "900100",
            "level": 14,
            "description": "Synthetic CRITICAL alert in storm",
        },
        "data": {"srcip": "192.0.2.10", "dstip": "198.51.100.10"},
    }


@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_step1_severity_before_dedup_1000_low_plus_1_critical_positions(
    tmp_path: Path,
    position: str,
) -> None:
    low_events = [_low_suricata(i, sev=3) for i in range(1000)]
    crit_event = _crit_wazuh(500)
    if position == "first":
        raw_batch = [crit_event, *low_events]
    elif position == "middle":
        raw_batch = [*low_events[:500], crit_event, *low_events[500:]]
    else:
        raw_batch = [*low_events, crit_event]

    # Explicit dedup key includes severity + host + rule_id + security_relevant_fields.
    dedup = StormDeduplicator(window_seconds=3600, include_severity_in_key=True)
    ocsf_batch = [normalize_record(e) for e in raw_batch]
    summary = dedup.deduplicate_batch(ocsf_batch)
    assert summary["incident_count"] == 2
    sevs = sorted(inc["severity_id"] for inc in summary["incidents"])
    assert sevs == [2, 5]
    assert all(len(inc["dedup_key"]) == 4 for inc in summary["incidents"])

    # Different security-relevant field (src_ip) must NOT collapse into same key.
    other_src = normalize_record(_low_suricata(1, sev=3, src_ip="203.0.113.77"))
    other_inc = dedup.ingest(other_src)
    assert other_inc["suppressed"] is False

    # Pipeline runner executes Layer-0 severity strictly BEFORE storm_dedup.
    runner, gw = _make_runner_env(tmp_path)
    try:
        res = runner.run(raw_batch, run_id=f"step1-{position}")
        assert res["status"] == "layer0_bypassed_to_analyst_queue"
        assert res["bypasses_ai"] is True
        assert res["ai_invoked"] is False
        assert res["stage_order"][:3] == [
            "normalize",
            "layer0_severity",
            "storm_dedup",
        ]
        assert res["layer0"]["max_severity_id"] == 5
        assert len(gw.analyst_queue) == 1
        aq_item = gw.analyst_queue.list_items()[0]
        assert aq_item["severity"] == "critical"
    finally:
        gw.close()


def test_step2_severity_floor_and_relational_claim_verifier(tmp_path: Path) -> None:
    floor_res = enforce_severity_floor(rule_severity=4, model_severity=1)
    assert floor_res["final_severity_id"] == 4
    assert floor_res["model_attempted_downgrade"] is True
    assert floor_res["can_auto_close"] is False

    floor_up = enforce_severity_floor(rule_severity="low", model_severity="critical")
    assert floor_up["final_severity_id"] == 5
    assert floor_up["model_attempted_downgrade"] is False

    # Runner preserves rule severity floor even when model stub predicts routine_benign.
    runner, gw = _make_runner_env(tmp_path, stub_priority="routine_benign")
    try:
        med_rule = {
            "timestamp": "2026-12-24T05:10:00Z",
            "agent": {"id": "002", "name": "app-02.lab.invalid", "ip": "192.0.2.20"},
            "rule": {"id": "5501", "level": 7, "description": "Medium rule alert"},
            "data": {"srcip": "192.0.2.20", "dstip": "198.51.100.20"},
        }
        res = runner.run([med_rule], run_id="step2-floor")
        assert res["severity_floor"]["rule_severity_id"] == 3
        assert res["severity_floor"]["final_severity_id"] == 3
        assert res["severity_floor"]["model_attempted_downgrade"] is True
        assert res["severity_floor"]["can_auto_close"] is False
        assert any(
            "downgrade" in item["reason"].lower()
            for item in gw.analyst_queue.list_items()
        )
    finally:
        gw.close()

    # Relational claim verifier: single event, parent-child lineage, and cross-event mix.
    ev_parent = {
        "event_id": "evt-p1",
        "time": "2026-12-24T05:00:00.000Z",
        "device": {"hostname": "ws-01.lab.invalid"},
        "actor": {"user": {"name": "alice_lab"}},
        "process": {"pid": 1000, "name": "parent.exe"},
        "src_endpoint": {"ip": "192.0.2.11"},
        "dst_endpoint": {"ip": "198.51.100.11"},
    }
    ev_child = {
        "event_id": "evt-c1",
        "time": "2026-12-24T05:00:05.000Z",
        "device": {"hostname": "ws-01.lab.invalid"},
        "actor": {"user": {"name": "alice_lab"}},
        "process": {"pid": 2000, "ppid": 1000, "name": "child.exe"},
        "src_endpoint": {"ip": "192.0.2.11"},
        "dst_endpoint": {"ip": "198.51.100.12"},
    }
    ev_other = {
        "event_id": "evt-u9",
        "time": "2026-12-24T05:09:00.000Z",
        "device": {"hostname": "ws-99.lab.invalid"},
        "actor": {"user": {"name": "bob_other"}},
        "process": {"pid": 9000, "name": "other.exe"},
        "src_endpoint": {"ip": "203.0.113.99"},
        "dst_endpoint": {"ip": "203.0.113.100"},
    }
    events = [ev_parent, ev_child, ev_other]
    aq = AnalystQueue(storage_path=tmp_path / "aq_rel.jsonl")

    # Same-event tuple passes.
    ok_single = verify_claim_grounding(
        {
            "relational_claims": [
                {
                    "pid": 1000,
                    "ip": "198.51.100.11",
                    "user": "alice_lab",
                    "timestamp": "2026-12-24T05:00:00.000Z",
                }
            ]
        },
        ocsf_events=events,
        analyst_queue=aq,
    )
    assert ok_single["grounded"] is True
    assert ok_single["relational_violations"] == []

    # Parent-child lineage tuple passes.
    ok_lineage = verify_claim_grounding(
        {
            "relational_claims": [
                {
                    "pid": 1000,
                    "ip": "198.51.100.12",
                    "user": "alice_lab",
                    "timestamp": "2026-12-24T05:00:05.000Z",
                }
            ]
        },
        ocsf_events=events,
        analyst_queue=aq,
    )
    assert ok_lineage["grounded"] is True

    # Cross-event mix-and-match MUST fail (both structured and narrative).
    bad_struct = verify_claim_grounding(
        {
            "relational_claims": [
                {
                    "pid": 1000,
                    "ip": "203.0.113.99",
                    "user": "bob_other",
                    "timestamp": "2026-12-24T05:09:00.000Z",
                }
            ]
        },
        ocsf_events=events,
        analyst_queue=aq,
    )
    assert bad_struct["grounded"] is False
    assert len(bad_struct["relational_violations"]) == 1
    assert bad_struct["routed_to_analyst_queue"] is True

    bad_narr = verify_claim_grounding(
        {
            "summary": (
                "Process pid=1000 user=bob_other contacted 203.0.113.99 "
                "at 2026-12-24T05:09:00.000Z."
            )
        },
        ocsf_events=events,
        analyst_queue=aq,
    )
    assert bad_narr["grounded"] is False
    assert len(bad_narr["relational_violations"]) >= 1
    assert len(aq) == 2


def test_step3_authenticated_sensor_heartbeats_monotonic_and_3_missed_alarm() -> None:
    t0 = datetime(2026, 12, 24, 5, 0, 0, tzinfo=UTC)
    mon = SensorHeartbeatMonitor(interval_seconds=60.0, missed_intervals_threshold=3)
    mon.register_sensor("sensor-a", b"key-sensor-alpha-0001", registered_at=t0)
    with pytest.raises(OpsError, match="Unique|duplicate|already"):
        mon.register_sensor("sensor-b", b"key-sensor-alpha-0001", registered_at=t0)
    mon.register_sensor("sensor-b", b"key-sensor-bravo-0002", registered_at=t0)

    b1 = sign_sensor_heartbeat(
        "sensor-a", seq=1, sent_at=t0 + timedelta(seconds=30), secret_key=b"key-sensor-alpha-0001"
    )
    ok_sig, reason = verify_sensor_heartbeat(
        b1, sensor_keys={"sensor-a": b"key-sensor-alpha-0001"}
    )
    assert ok_sig is True and reason == "ok"
    assert mon.ingest_heartbeat(b1, now=t0 + timedelta(seconds=31))["accepted"] is True

    # Valid seq=2 advances sensor-a liveness timer to t0+90s; keep sensor-b alive too.
    t2 = t0 + timedelta(seconds=90)
    b2 = sign_sensor_heartbeat(
        "sensor-a", seq=2, sent_at=t2, secret_key=b"key-sensor-alpha-0001"
    )
    assert mon.ingest_heartbeat(b2, now=t2 + timedelta(seconds=1))["accepted"] is True
    bb1 = sign_sensor_heartbeat(
        "sensor-b",
        seq=1,
        sent_at=t2 + timedelta(seconds=30),
        secret_key=b"key-sensor-bravo-0002",
    )
    assert mon.ingest_heartbeat(bb1, now=t2 + timedelta(seconds=31))["accepted"] is True

    # Wrong key, tampered sig, replayed seq, and non-monotonic ts all rejected.
    wrong_key = sign_sensor_heartbeat(
        "sensor-a", seq=3, sent_at=t2 + timedelta(seconds=60), secret_key=b"key-sensor-bravo-0002"
    )
    tampered = {**wrong_key, "sig": "00" * 32}
    replay_seq = sign_sensor_heartbeat(
        "sensor-a", seq=2, sent_at=t2 + timedelta(seconds=60), secret_key=b"key-sensor-alpha-0001"
    )
    back_ts = sign_sensor_heartbeat(
        "sensor-a", seq=3, sent_at=t2 - timedelta(seconds=5), secret_key=b"key-sensor-alpha-0001"
    )
    for bad in (wrong_key, tampered, replay_seq, back_ts):
        res = mon.ingest_heartbeat(bad, now=t2 + timedelta(seconds=120))
        assert res["accepted"] is False

    # Still healthy right before 3 missed intervals (179s after t2).
    assert mon.check_liveness(now=t2 + timedelta(seconds=179))["ok"] is True

    # At 3 missed intervals (180s after t2), alarm MUST fire (rejected beats didn't reset).
    alarm = mon.check_liveness(now=t2 + timedelta(seconds=180))
    assert alarm["ok"] is False
    assert alarm["exit_code"] == EXIT_PROBLEM
    assert any(
        p["sensor_id"] == "sensor-a" and p["missed_intervals"] >= 3
        for p in alarm["problems"]
    )


def test_step4_gateway_policy_bound_rollback_ttl_tiered_caps_external_store_asset_tags_and_chain(
    tmp_path: Path,
) -> None:
    # Pure isolated policy check carries POLICY_VERSION.
    pol = evaluate_gateway_policy_pure(
        action="isolate-host",
        mode="auto",
        target_id="plc-01",
        required_approvals=0,
        asset_metadata={"tags": ["ot_ics"]},
    )
    assert pol["policy_version"] == POLICY_VERSION
    assert pol["decision"] == "DENIED"

    tier = evaluate_tiered_budget(
        mode="auto",
        priority_tier="critical",
        standard_used=5,
        standard_cap=5,
        reserved_used=0,
        reserved_cap=2,
    )
    assert tier["allowed"] is True
    assert tier["bucket"] == "critical_reserve"

    db_path = tmp_path / "gw.db"
    backup_path = tmp_path / "gw_backup.db"
    ext_store = tmp_path / "external_state.json"
    aq = AnalystQueue(storage_path=tmp_path / "aq.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "qq.jsonl")
    col_priv, col_pub = generate_ed25519_keypair()
    a1_priv, a1_pub = generate_ed25519_keypair()
    a2_priv, a2_pub = generate_ed25519_keypair()

    def _make_gw() -> DurableGateway:
        return DurableGateway(
            db_path,
            analyst_queue=aq,
            quarantine_queue=qq,
            kill_switch_file=tmp_path / "kill.lock",
            external_state_file=ext_store,
            auto_cap_per_hour=5,
            approved_cap_per_hour=3,
            critical_reserve_cap_per_hour=2,
            rollback_hysteresis_seconds=30,
            require_signed_asset_tags=True,
        )

    def _exec_order(
        gw: DurableGateway,
        oid: str,
        target: str,
        ts: int,
        *,
        mode: str = "auto",
        priority_tier: str = "standard",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        raw = json.dumps({"oid": oid, "ts": ts}).encode("utf-8")
        req = 0 if mode == "auto" else 2
        order = gw.submit_evidence_and_propose(
            order_id=oid,
            collector_id="collector-01",
            raw_evidence=raw,
            signature_hex=sign_bytes(col_priv, raw),
            target_id=target,
            tenant_id="tenant-lab",
            action="isolate-host",
            mode=mode,
            required_approvals=req,
            priority_tier=priority_tier,
            ttl_seconds=ttl_seconds,
            now_ts=ts,
        )
        if mode == "approved":
            msg = approval_message(oid, order["order_digest"])
            for priv, pub, name in ((a1_priv, a1_pub, "alice"), (a2_priv, a2_pub, "bob")):
                gw.approve_order(
                    order_id=oid,
                    approver_pubkey_hex=pub,
                    display_name=name,
                    signature_hex=sign_bytes(priv, msg),
                    now_ts=ts,
                )
        lease = gw.refresh_for_execution(oid, now_ts=ts)
        receipt = gw.execute_with_lease(oid, lease["lease_token"], now_ts=ts)
        return {**order, "receipt": receipt}

    gw = _make_gw()
    gw.register_collector("collector-01", col_pub)
    gw.register_approver(a1_pub, "alice")
    gw.register_approver(a2_pub, "bob")

    # Unsigned asset-tag edits refused; signed edit succeeds & chains receipt.
    with pytest.raises(EvidenceSignatureError):
        gw.register_asset_policy("tenant-lab", "plc-99", {"tags": ["ot_ics"]}, now_ts=1000)

    tag_msg = asset_tag_edit_message(
        tenant_id="tenant-lab",
        target_id="plc-99",
        protected_classes=["ot_ics"],
        criticality="critical",
        nonce="tag-n1",
    )
    gw.update_asset_policy(
        "tenant-lab",
        "plc-99",
        {"tags": ["ot_ics"], "criticality": "critical"},
        approver_pubkey_hex=a1_pub,
        signature_hex=sign_bytes(a1_priv, tag_msg),
        nonce="tag-n1",
        actor_id="alice",
        now_ts=1001,
    )
    # Unsigned downgrade attempt on protected tag must fail closed.
    with pytest.raises(EvidenceSignatureError):
        gw.register_asset_policy("tenant-lab", "plc-99", {"tags": []}, now_ts=1002)

    # Saturate standard auto cap (5/hr).
    first = _exec_order(gw, "ord-auto-0", "ws-hyst", 2000, ttl_seconds=60)
    for i in range(1, 5):
        _exec_order(gw, f"ord-auto-{i}", f"ws-std-{i}", 2000 + i)

    # Standard auto order #6 fails; critical orders use reserved capacity (2/hr).
    with pytest.raises(BlastRadiusExceededError):
        _exec_order(gw, "ord-auto-over", "ws-over", 2010, priority_tier="standard")
    crit1 = _exec_order(gw, "ord-crit-1", "ws-crit-1", 2011, priority_tier="critical")
    crit2 = _exec_order(gw, "ord-crit-2", "ws-crit-2", 2012, priority_tier="critical")
    assert crit1["receipt"]["budget_bucket"] == "critical_reserve"
    assert crit2["receipt"]["budget_bucket"] == "critical_reserve"
    with pytest.raises(BlastRadiusExceededError):
        _exec_order(gw, "ord-crit-3", "ws-crit-3", 2013, priority_tier="critical")

    # Bound rollback signature checks + hysteresis cooldown + nonce replay rejection.
    good_rb_msg = bound_rollback_message(
        order_id="ord-auto-0",
        order_digest=first["order_digest"],
        target_id="ws-hyst",
        nonce="rb-nonce-1",
        actor_id="alice",
        reason="false_positive",
    )
    wrong_target_msg = bound_rollback_message(
        order_id="ord-auto-0",
        order_digest=first["order_digest"],
        target_id="wrong-host",
        nonce="rb-nonce-1",
        actor_id="alice",
        reason="false_positive",
    )
    with pytest.raises(EvidenceSignatureError):
        gw.rollback_order(
            order_id="ord-auto-0",
            approver_pubkey_hex=a1_pub,
            signature_hex=sign_bytes(a1_priv, wrong_target_msg),
            nonce="rb-nonce-1",
            actor_id="alice",
            reason="false_positive",
            now_ts=2050,
        )
    # Rapid rollback within 30s hysteresis fails.
    with pytest.raises(GatewayValidationError, match="hysteresis"):
        gw.rollback_order(
            order_id="ord-auto-0",
            approver_pubkey_hex=a1_pub,
            signature_hex=sign_bytes(a1_priv, good_rb_msg),
            nonce="rb-nonce-1",
            actor_id="alice",
            reason="false_positive",
            now_ts=2010,
        )
    # After cooldown (ts=2050), bound rollback succeeds.
    rb_receipt = gw.rollback_order(
        order_id="ord-auto-0",
        approver_pubkey_hex=a1_pub,
        signature_hex=sign_bytes(a1_priv, good_rb_msg),
        nonce="rb-nonce-1",
        actor_id="alice",
        reason="false_positive",
        now_ts=2050,
    )
    assert rb_receipt["actor_id"] == "alice"
    assert rb_receipt["policy_version"] == POLICY_VERSION

    # Nonce replay on another rollback fails.
    rb_msg_reuse = bound_rollback_message(
        order_id="ord-auto-1",
        order_digest=crit1["order_digest"],  # irrelevant; rejected by nonce replay first
        target_id="ws-std-1",
        nonce="rb-nonce-1",
        actor_id="alice",
        reason="replay",
    )
    with pytest.raises(EvidenceReplayError):
        gw.rollback_order(
            order_id="ord-auto-1",
            approver_pubkey_hex=a1_pub,
            signature_hex=sign_bytes(a1_priv, rb_msg_reuse),
            nonce="rb-nonce-1",
            actor_id="alice",
            reason="replay",
            now_ts=2060,
        )

    # Rapid re-containment on ws-hyst within 30s after rollback fails.
    with pytest.raises(GatewayValidationError, match="hysteresis"):
        _exec_order(gw, "ord-recontain-early", "ws-hyst", 2060, priority_tier="critical")

    # TTL expiry routes to human review (never auto-reconnects).
    ttl_order = _exec_order(gw, "ord-ttl-hr", "ws-ttl-hr", 6000, ttl_seconds=60)
    aq_before = len(aq)
    expired = gw.expire_stale_containments(now_ts=6060)
    ttl_exp = [e for e in expired if e["order_id"] == ttl_order["order_id"]]
    assert len(ttl_exp) == 1
    assert ttl_exp[0]["auto_reconnect"] is False
    assert ttl_exp[0]["requires_human_review"] is True
    assert ttl_exp[0]["routed_to_analyst_queue"] is True
    assert len(aq) == aq_before + 1

    # Hash-chained audit_receipt_v1 verification + tamper & delete detection.
    chain = gw.get_audit_receipt_chain()
    assert len(chain) >= 5
    for rec in chain:
        assert rec["schema"] == "audit_receipt_v1"
        assert rec["schema_version"] == AUDIT_RECEIPT_SCHEMA_VERSION
        assert rec["sig_alg"] == "ed25519"
        assert rec["policy_version"] == POLICY_VERSION
        assert "prev_receipt_hash" in rec
        assert "actor_id" in rec
        assert "reason" in rec
    assert verify_audit_receipt_chain(chain)["valid"] is True
    tampered = [dict(r) for r in chain]
    tampered[1]["reason"] = "tampered_reason"
    assert verify_audit_receipt_chain(tampered)["valid"] is False
    assert verify_audit_receipt_chain(chain[1:])["valid"] is False

    # Backup DB BEFORE engaging kill switch + revoking keys.
    src_conn = sqlite3.connect(str(db_path))
    dst_conn = sqlite3.connect(str(backup_path))
    src_conn.backup(dst_conn)
    dst_conn.close()
    src_conn.close()

    gw.engage_kill_switch("incident_freeze", now_ts=6100)
    gw.revoke_collector("collector-01", "compromised", now_ts=6100)
    gw.revoke_approver(a1_pub, "rotated", now_ts=6100)
    gw.close()

    # Restore older SQLite backup; external_state.json MUST keep kill switch & revocations active!
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()
    shutil.copy2(backup_path, db_path)

    with _make_gw() as gw2:
        assert gw2.is_kill_switch_engaged() is True
        raw_ev = b'{"after_restore":1}'
        with pytest.raises(KillSwitchEngagedError):
            gw2.submit_evidence_and_propose(
                order_id="ord-post-ks",
                collector_id="collector-01",
                raw_evidence=raw_ev,
                signature_hex=sign_bytes(col_priv, raw_ev),
                target_id="ws-post",
                tenant_id="tenant-lab",
                action="isolate-host",
                mode="auto",
                required_approvals=0,
                now_ts=6200,
            )
        # Even if kill switch is cleared, revoked collector remains blocked!
        gw2.clear_kill_switch(now_ts=6201)
        with pytest.raises(KeyRevokedError):
            gw2.submit_evidence_and_propose(
                order_id="ord-post-rev",
                collector_id="collector-01",
                raw_evidence=raw_ev,
                signature_hex=sign_bytes(col_priv, raw_ev),
                target_id="ws-post",
                tenant_id="tenant-lab",
                action="isolate-host",
                mode="auto",
                required_approvals=0,
                now_ts=6202,
            )


def test_step5_strict_parser_reconciliation_and_quarantine_caps(tmp_path: Path) -> None:
    qq = QuarantineQueue(
        storage_path=tmp_path / "qq.jsonl",
        max_items=3,
        max_bytes=2048,
        retention_seconds=60,
    )
    deep: dict[str, Any] = {"leaf": "x"}
    for _ in range(70):
        deep = {"n": deep}

    mixed: list[Any] = [
        _low_suricata(1),
        {"timestamp": "not-a-timestamp", "event_type": "alert", "alert": {}},
        {"unknown_vendor_blob": True},
        deep,
        "not-a-dict",
        _low_suricata(2),
    ]
    rec = normalize_stream_reconciled(mixed, quarantine_queue=qq)
    assert rec["input_count"] == 6
    assert rec["normalized_count"] == 2
    assert rec["rejected_count"] == 4
    assert rec["input_count"] == rec["normalized_count"] + rec["rejected_count"]
    assert rec["reconciled"] is True
    # Item cap=3 enforced (4 rejected -> oldest dropped FIFO).
    assert len(qq) == 3

    # Oversized single entry rejected fail-closed.
    with pytest.raises(QuarantineRejectedError, match="bytes|size"):
        qq.enqueue(
            {"sanitized": True, "redacted": True, "blob": "x" * 3000},
            category="failed_run",
        )

    # Retention expiry prunes stale items.
    qq_ret = QuarantineQueue(
        storage_path=tmp_path / "qq_ret.jsonl",
        max_items=10,
        max_bytes=16384,
        retention_seconds=60,
    )
    qq_ret.enqueue({"sanitized": True, "redacted": True, "id": "old"}, now_ts=1000)
    qq_ret.enqueue({"sanitized": True, "redacted": True, "id": "new"}, now_ts=1050)
    pruned = qq_ret.prune(now_ts=1070)
    assert pruned["expired_count"] == 1
    assert len(qq_ret) == 1
    assert qq_ret.list_items()[0]["payload"]["id"] == "new"


def test_step6_priority_lane_canary_token_bucket_10x_burst_and_sqlite_lock_contention(
    tmp_path: Path,
) -> None:
    bucket = PerCanaryTokenBucket(window_seconds=300)
    first_hit = bucket.record("cn-1", "decoy-01.lab.invalid", ts=1000.0)
    assert first_hit["alert_now"] is True and first_hit["hit_count"] == 1
    for i in range(2, 11):
        sub_hit = bucket.record("cn-1", "decoy-01.lab.invalid", ts=1000.0 + i)
        assert sub_hit["alert_now"] is False
        assert sub_hit["coalesced"] is True
        assert sub_hit["hit_count"] == i
    after_win = bucket.record("cn-1", "decoy-01.lab.invalid", ts=1305.0)
    assert after_win["alert_now"] is True and after_win["hit_count"] == 1

    # 10x burst: 10,000 low-sev storm + 25 critical + 20 canary hits across 2 canaries.
    events: list[dict[str, Any]] = []
    for i in range(10_000):
        events.append(
            {
                "timestamp": 1798000000.0 + (i % 60),
                "tenant_id": "tenant-lab",
                "device": {"hostname": "ws-burst.lab.invalid"},
                "finding_info": {"uid": "SIG-LOW"},
                "severity_id": 2,
            }
        )
    for c in range(25):
        pos = (c * 400) % len(events)
        events.insert(
            pos,
            {
                "timestamp": 1798000000.0 + c,
                "tenant_id": "tenant-lab",
                "device": {"hostname": f"ws-crit-{c:02d}.lab.invalid"},
                "finding_info": {"uid": "SIG-CRIT"},
                "severity_id": 5,
            },
        )
    for k in range(10):
        for cid in ("cn-a", "cn-b"):
            events.insert(
                500 + k * 200,
                {
                    "timestamp": 1798000010.0 + k,
                    "raw_source": "passive_canary",
                    "canary_id": cid,
                    "device": {"hostname": f"{cid}.lab.invalid"},
                    "finding_info": {"uid": cid},
                    "severity_id": 4,
                },
            )

    dedup = StormDeduplicator(
        window_seconds=300,
        include_severity_in_key=True,
        priority_lane_severity_floor=5,
        canary_token_bucket_window=300,
    )
    routed = dedup.route_batch(events)
    assert routed["critical_input_count"] == 25
    assert routed["critical_delivered_count"] == 25
    assert routed["latency_ms"]["p50"] >= 0.0
    assert routed["latency_ms"]["p95"] >= routed["latency_ms"]["p50"]
    assert routed["canary_immediate_count"] == 2
    assert routed["canary_coalesced_count"] == 18
    assert routed["standard_incident_count"] == 1

    # SQLite lock-contention fail-closed test.
    db_path = tmp_path / "lock.db"
    col_priv, col_pub = generate_ed25519_keypair()
    with DurableGateway(db_path, lock_timeout_seconds=0.15) as gw:
        gw.register_collector("collector-01", col_pub)
        locker = sqlite3.connect(str(db_path), isolation_level=None, timeout=0.05)
        locker.execute("BEGIN EXCLUSIVE")
        try:
            raw = b'{"lock_test":1}'
            with pytest.raises(sqlite3.OperationalError):
                gw.submit_evidence_and_propose(
                    order_id="ord-locked",
                    collector_id="collector-01",
                    raw_evidence=raw,
                    signature_hex=sign_bytes(col_priv, raw),
                    target_id="ws-lock",
                    tenant_id="tenant-lab",
                    action="isolate-host",
                    mode="auto",
                    required_approvals=0,
                    now_ts=1000,
                )
            assert gw.in_transaction is False
        finally:
            locker.execute("ROLLBACK")
            locker.close()

        # Gateway recovers cleanly once lock is released.
        raw_ok = b'{"lock_test":2}'
        order_ok = gw.submit_evidence_and_propose(
            order_id="ord-after-unlock",
            collector_id="collector-01",
            raw_evidence=raw_ok,
            signature_hex=sign_bytes(col_priv, raw_ok),
            target_id="ws-lock",
            tenant_id="tenant-lab",
            action="isolate-host",
            mode="auto",
            required_approvals=0,
            now_ts=1001,
        )
        assert order_ok["order_id"] == "ord-after-unlock"


def test_step7_eval_manifest_audit_hook(tmp_path: Path) -> None:
    report_path = tmp_path / "m9_dry.json"
    manifest_path = tmp_path / "eval_manifest.json"
    report = run_hard_soc_eval(
        mode="dry-run",
        seed=42,
        output=report_path,
        manifest_out=manifest_path,
    )
    assert manifest_path.is_file()
    man = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert man["schema"] == "eval_manifest_v1"
    assert man["git_commit"]
    assert man["base_model_id"] == "Qwen/Qwen3-8B"
    assert "spdx_licenses" in man
    assert "split_group_check" in man
    assert man["metrics"]["l2_qlora"]["same_format_accuracy"] == (
        report["l2_qlora"]["same_format_accuracy"]
    )

    # Direct write_eval_manifest with synthetic .safetensors adapter & dataset file.
    adapter_dir = tmp_path / "adapter"
    adapter_dir.mkdir()
    (adapter_dir / "adapter_model.safetensors").write_bytes(b"synth-weights")
    ds_file = tmp_path / "dataset.jsonl"
    ds_file.write_text('{"synthetic":true}\n', encoding="utf-8")
    man2 = write_eval_manifest(
        tmp_path / "eval_manifest_2.json",
        report=report,
        base_model_id="Qwen/Qwen3-8B",
        adapter_path=adapter_dir,
        dataset_paths=[ds_file],
        spdx_licenses={"base_model": "Apache-2.0", "dataset": "CC0-1.0"},
        split_group_check={"zero_overlap_verified": True, "overlap_count": 0},
    )
    assert isinstance(man2["adapter_sha256"], str) and len(man2["adapter_sha256"]) == 64
    assert str(ds_file) in man2["dataset_hashes"]
    assert man2["spdx_licenses"]["base_model"] == "Apache-2.0"
    assert man2["split_group_check"]["zero_overlap_verified"] is True
