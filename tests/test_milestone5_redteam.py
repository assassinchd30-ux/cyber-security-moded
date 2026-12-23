"""Adversarial red-team & unit tests for Milestone 5 (synthetic fixtures only)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from analysis.sandbox_verify import (
    SandboxConfig,
    SandboxUnavailableError,
    build_gvisor_argv,
    verify_patch,
)
from gateway.durable_gateway import (
    BlastRadiusExceededError,
    DuplicateApproverError,
    DurableGateway,
    EvidenceReplayError,
    EvidenceSignatureError,
    GatewayValidationError,
    KeyRevokedError,
    KillSwitchEngagedError,
    LeaseExpiredError,
    approval_message,
    generate_ed25519_keypair,
    sign_bytes,
)
from gateway.rev_c_controls import (
    AnalystQueue,
    QuarantineQueue,
    QuarantineRejectedError,
)


def _setup_gateway(
    tmp_path: Path,
    *,
    db_name: str = "gateway.db",
    kill_switch_file: Path | None = None,
) -> dict[str, Any]:
    col_priv, col_pub = generate_ed25519_keypair()
    app1_priv, app1_pub = generate_ed25519_keypair()
    app2_priv, app2_pub = generate_ed25519_keypair()
    aq = AnalystQueue(storage_path=tmp_path / "analyst_queue.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "quarantine_queue.jsonl")
    gw = DurableGateway(
        tmp_path / db_name,
        analyst_queue=aq,
        quarantine_queue=qq,
        kill_switch_file=kill_switch_file,
    )
    gw.register_collector("collector-01", col_pub)
    gw.register_approver(app1_pub, "alice")
    gw.register_approver(app2_pub, "bob")
    return {
        "gw": gw,
        "aq": aq,
        "qq": qq,
        "db_path": tmp_path / db_name,
        "col_priv": col_priv,
        "col_pub": col_pub,
        "app1_priv": app1_priv,
        "app1_pub": app1_pub,
        "app2_priv": app2_priv,
        "app2_pub": app2_pub,
    }


def _signed_evidence(col_priv: Any, payload: bytes) -> tuple[bytes, str]:
    return payload, sign_bytes(col_priv, payload)


def test_redteam_cyrillic_homoglyph_target_rejected(tmp_path: Path) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        homoglyph = "d\u044101"  # Cyrillic 'с' (U+0441) masquerading as ASCII 'c'
        ev, sig = _signed_evidence(
            ctx["col_priv"], b'{"target":"dc01","note":"synthetic"}'
        )
        with pytest.raises(GatewayValidationError, match="non-ASCII"):
            gw.submit_evidence_and_propose(
                order_id="ord-homo-1",
                collector_id="collector-01",
                raw_evidence=ev,
                signature_hex=sig,
                target_id=homoglyph,
                tenant_id="tenant-lab",
                action="isolate-host",
                now_ts=1000,
            )
        assert len(ctx["aq"]) == 1

        # Embedded homoglyph inside signed JSON evidence must also fail closed.
        bad_ev, bad_sig = _signed_evidence(
            ctx["col_priv"],
            json.dumps({"target_id": homoglyph}).encode("utf-8"),
        )
        with pytest.raises(GatewayValidationError, match="non-ASCII"):
            gw.submit_evidence_and_propose(
                order_id="ord-homo-2",
                collector_id="collector-01",
                raw_evidence=bad_ev,
                signature_hex=bad_sig,
                target_id="dc01",
                tenant_id="tenant-lab",
                action="isolate-host",
                now_ts=1001,
            )
        assert len(ctx["aq"]) == 2

        ok = gw.submit_evidence_and_propose(
            order_id="ord-ascii-1",
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id="dc01",
            tenant_id="tenant-lab",
            action="isolate-host",
            now_ts=1002,
        )
        assert ok["target_id"] == "dc01"
    finally:
        gw.close()


@pytest.mark.parametrize(
    "bad_target", ["../../etc/passwd", "dc..01", "dc01\x00", "dc01\n"]
)
def test_redteam_path_traversal_and_control_chars_rejected(
    tmp_path: Path,
    bad_target: str,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        ev, sig = _signed_evidence(ctx["col_priv"], b'{"note":"synthetic"}')
        with pytest.raises(GatewayValidationError):
            gw.submit_evidence_and_propose(
                order_id="ord-bad-1",
                collector_id="collector-01",
                raw_evidence=ev,
                signature_hex=sig,
                target_id=bad_target,
                tenant_id="tenant-lab",
                action="isolate-host",
                now_ts=1000,
            )
        assert len(ctx["aq"]) == 1
    finally:
        gw.close()


def test_redteam_whitespace_padded_resigned_evidence_replay_blocked(
    tmp_path: Path,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    ev1, sig1 = _signed_evidence(
        ctx["col_priv"], b'{"ip":"192.0.2.10","msg":"synthetic alert"}'
    )
    gw.submit_evidence_and_propose(
        order_id="ord-ev-1",
        collector_id="collector-01",
        raw_evidence=ev1,
        signature_hex=sig1,
        target_id="host-01",
        tenant_id="tenant-lab",
        action="quarantine",
        now_ts=1000,
    )
    gw.close()

    # Reopen SQLite DB and submit reordered, whitespace-padded, freshly re-signed JSON.
    gw2 = DurableGateway(
        ctx["db_path"], analyst_queue=ctx["aq"], quarantine_queue=ctx["qq"]
    )
    try:
        ev2, sig2 = _signed_evidence(
            ctx["col_priv"],
            b'{\n  "msg":  "synthetic   alert" ,\n  "ip": "192.0.2.10"\n}\n',
        )
        with pytest.raises(EvidenceReplayError, match="Replay blocked"):
            gw2.submit_evidence_and_propose(
                order_id="ord-ev-2",
                collector_id="collector-01",
                raw_evidence=ev2,
                signature_hex=sig2,
                target_id="host-01",
                tenant_id="tenant-lab",
                action="quarantine",
                now_ts=1005,
            )
        assert len(ctx["aq"]) == 1
    finally:
        gw2.close()


def test_redteam_revoked_collector_blocked_at_refresh_for_execution(
    tmp_path: Path,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        ev, sig = _signed_evidence(ctx["col_priv"], b'{"event":"synthetic-1"}')
        order = gw.submit_evidence_and_propose(
            order_id="ord-rev-1",
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id="host-01",
            tenant_id="tenant-lab",
            action="isolate-host",
            mode="approved",
            required_approvals=2,
            now_ts=1000,
        )
        msg = approval_message(order["order_id"], order["order_digest"])
        gw.approve_order(
            order_id="ord-rev-1",
            approver_pubkey_hex=ctx["app1_pub"],
            display_name="alice",
            signature_hex=sign_bytes(ctx["app1_priv"], msg),
            now_ts=1001,
        )
        gw.approve_order(
            order_id="ord-rev-1",
            approver_pubkey_hex=ctx["app2_pub"],
            display_name="bob",
            signature_hex=sign_bytes(ctx["app2_priv"], msg),
            now_ts=1002,
        )

        # Revoke collector AFTER intake and approvals, BEFORE execution refresh.
        gw.revoke_collector("collector-01", reason="key_rotated", now_ts=1003)
        with pytest.raises(KeyRevokedError, match="refresh_for_execution"):
            gw.refresh_for_execution("ord-rev-1", now_ts=1004)
        assert len(ctx["aq"]) == 1

        # Revoked collector also rejected at intake.
        ev2, sig2 = _signed_evidence(ctx["col_priv"], b'{"event":"synthetic-2"}')
        with pytest.raises(KeyRevokedError, match="intake"):
            gw.submit_evidence_and_propose(
                order_id="ord-rev-2",
                collector_id="collector-01",
                raw_evidence=ev2,
                signature_hex=sig2,
                target_id="host-01",
                tenant_id="tenant-lab",
                action="isolate-host",
                now_ts=1005,
            )
        assert len(ctx["aq"]) == 2
    finally:
        gw.close()


def test_redteam_duplicate_approver_pubkey_under_two_display_names_blocked(
    tmp_path: Path,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        ev, sig = _signed_evidence(ctx["col_priv"], b'{"event":"dup-approver"}')
        order = gw.submit_evidence_and_propose(
            order_id="ord-dup-1",
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id="host-01",
            tenant_id="tenant-lab",
            action="block-ip",
            mode="approved",
            required_approvals=2,
            now_ts=1000,
        )
        msg = approval_message(order["order_id"], order["order_digest"])
        sig_app1 = sign_bytes(ctx["app1_priv"], msg)

        first = gw.approve_order(
            order_id="ord-dup-1",
            approver_pubkey_hex=ctx["app1_pub"],
            display_name="alice",
            signature_hex=sig_app1,
            now_ts=1001,
        )
        assert first["valid_approvals"] == 1
        assert first["status"] == "pending_approval"

        with pytest.raises(DuplicateApproverError, match="Duplicate approver"):
            gw.approve_order(
                order_id="ord-dup-1",
                approver_pubkey_hex=ctx["app1_pub"],
                display_name="alice_alt",
                signature_hex=sig_app1,
                now_ts=1002,
            )
        assert len(ctx["aq"]) == 1

        second = gw.approve_order(
            order_id="ord-dup-1",
            approver_pubkey_hex=ctx["app2_pub"],
            display_name="bob",
            signature_hex=sign_bytes(ctx["app2_priv"], msg),
            now_ts=1003,
        )
        assert second["valid_approvals"] == 2
        assert second["status"] == "approved"
    finally:
        gw.close()


def test_redteam_bool_coerced_as_int_rejected(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="bool rejected"):
        DurableGateway(tmp_path / "bad1.db", auto_cap_per_hour=True)
    with pytest.raises(TypeError, match="bool rejected"):
        DurableGateway(tmp_path / "bad2.db", approved_cap_per_hour=False)
    with pytest.raises(TypeError, match="bool rejected"):
        DurableGateway(tmp_path / "bad3.db", lease_seconds=True)

    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        ev, sig = _signed_evidence(ctx["col_priv"], b'{"event":"bool-check"}')
        with pytest.raises(TypeError, match="bool rejected"):
            gw.submit_evidence_and_propose(
                order_id="ord-bool-1",
                collector_id="collector-01",
                raw_evidence=ev,
                signature_hex=sig,
                target_id="host-01",
                tenant_id="tenant-lab",
                action="block-ip",
                required_approvals=True,
                now_ts=1000,
            )
        with pytest.raises(TypeError, match="bool rejected"):
            gw.submit_evidence_and_propose(
                order_id="ord-bool-2",
                collector_id="collector-01",
                raw_evidence=ev,
                signature_hex=sig,
                target_id="host-01",
                tenant_id="tenant-lab",
                action="block-ip",
                now_ts=True,
            )
    finally:
        gw.close()


def test_redteam_blast_radius_5_auto_3_approved_and_sqlite_restart_durability(
    tmp_path: Path,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    base_ts = 10_000

    # 5 auto executions succeed; 6th fails closed.
    for idx in range(6):
        ev, sig = _signed_evidence(
            ctx["col_priv"], json.dumps({"seq": f"auto-{idx}"}).encode("utf-8")
        )
        oid = f"auto-{idx}"
        gw.submit_evidence_and_propose(
            order_id=oid,
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id=f"host-{idx}",
            tenant_id="tenant-lab",
            action="log-tag",
            mode="auto",
            required_approvals=0,
            now_ts=base_ts + idx,
        )
        if idx < 5:
            lease = gw.refresh_for_execution(oid, now_ts=base_ts + idx)
            receipt = gw.execute_with_lease(
                oid, lease["lease_token"], now_ts=base_ts + idx + 10
            )
            assert receipt["status"] == "executed"
        else:
            with pytest.raises(BlastRadiusExceededError, match="5/5"):
                gw.refresh_for_execution(oid, now_ts=base_ts + idx + 15)

    # 3 approved executions succeed; reopen fresh SQLite handle; 4th fails closed.
    for idx in range(4):
        ev, sig = _signed_evidence(
            ctx["col_priv"], json.dumps({"seq": f"appr-{idx}"}).encode("utf-8")
        )
        oid = f"appr-{idx}"
        order = gw.submit_evidence_and_propose(
            order_id=oid,
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id=f"srv-{idx}",
            tenant_id="tenant-lab",
            action="isolate-host",
            mode="approved",
            required_approvals=2,
            now_ts=base_ts + 100 + idx,
        )
        msg = approval_message(oid, order["order_digest"])
        gw.approve_order(
            order_id=oid,
            approver_pubkey_hex=ctx["app1_pub"],
            display_name="alice",
            signature_hex=sign_bytes(ctx["app1_priv"], msg),
            now_ts=base_ts + 100 + idx,
        )
        gw.approve_order(
            order_id=oid,
            approver_pubkey_hex=ctx["app2_pub"],
            display_name="bob",
            signature_hex=sign_bytes(ctx["app2_priv"], msg),
            now_ts=base_ts + 100 + idx,
        )
        if idx < 3:
            lease = gw.refresh_for_execution(oid, now_ts=base_ts + 110 + idx)
            gw.execute_with_lease(
                oid, lease["lease_token"], now_ts=base_ts + 111 + idx
            )
    gw.close()

    gw2 = DurableGateway(
        ctx["db_path"], analyst_queue=ctx["aq"], quarantine_queue=ctx["qq"]
    )
    try:
        with pytest.raises(BlastRadiusExceededError, match="3/3"):
            gw2.refresh_for_execution("appr-3", now_ts=base_ts + 200)
        # Advancing beyond 1h resets the rolling blast-radius window.
        lease = gw2.refresh_for_execution("appr-3", now_ts=base_ts + 3800)
        receipt = gw2.execute_with_lease(
            "appr-3", lease["lease_token"], now_ts=base_ts + 3810
        )
        assert receipt["status"] == "executed"
    finally:
        gw2.close()


def test_redteam_kill_switch_hard_lock_and_60s_lease_expiry(tmp_path: Path) -> None:
    kill_file = tmp_path / "KILL_SWITCH"
    ctx = _setup_gateway(tmp_path, kill_switch_file=kill_file)
    gw: DurableGateway = ctx["gw"]
    ev, sig = _signed_evidence(ctx["col_priv"], b'{"event":"lease-and-kill"}')
    gw.submit_evidence_and_propose(
        order_id="ord-lk-1",
        collector_id="collector-01",
        raw_evidence=ev,
        signature_hex=sig,
        target_id="host-01",
        tenant_id="tenant-lab",
        action="isolate-host",
        mode="auto",
        required_approvals=0,
        now_ts=5000,
    )
    lease = gw.refresh_for_execution("ord-lk-1", now_ts=5000)
    assert lease["lease_expires_at"] == 5060

    # Strict 60s expiry: at t=5060 the lease is expired.
    with pytest.raises(LeaseExpiredError, match="expired"):
        gw.execute_with_lease("ord-lk-1", lease["lease_token"], now_ts=5060)

    # Re-issue lease, engage out-of-band lockfile, confirm hard lock.
    lease2 = gw.refresh_for_execution("ord-lk-1", now_ts=5061)
    kill_file.write_text("manual emergency stop", encoding="utf-8")
    with pytest.raises(KillSwitchEngagedError):
        gw.execute_with_lease("ord-lk-1", lease2["lease_token"], now_ts=5062)
    kill_file.unlink()

    # Engage SQLite kill switch and confirm durability across restart.
    gw.engage_kill_switch("incident_lock", now_ts=5065)
    gw.close()
    # Remove the lockfile so gw2 tests the SQLite kill_switch flag independently.
    if kill_file.exists():
        kill_file.unlink()
    gw2 = DurableGateway(
        ctx["db_path"],
        analyst_queue=ctx["aq"],
        quarantine_queue=ctx["qq"],
        kill_switch_file=kill_file,
    )
    try:
        assert gw2.is_kill_switch_engaged() is True
        with pytest.raises(KillSwitchEngagedError):
            gw2.refresh_for_execution("ord-lk-1", now_ts=5070)
    finally:
        gw2.close()


def test_rev_c_routing_analyst_queue_and_quarantine_queue(tmp_path: Path) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        with pytest.raises(QuarantineRejectedError):
            gw.record_failed_run({"run_id": "raw-1", "raw_log": "unredacted"})

        item = gw.record_failed_run(
            {"run_id": "syn-fail-1", "sanitized": True, "redacted": True},
            reason="timeout_after_redaction",
        )
        assert item["category"] == "failed_run"
        assert len(ctx["qq"]) == 1

        reloaded_qq = QuarantineQueue(storage_path=tmp_path / "quarantine_queue.jsonl")
        assert len(reloaded_qq) == 1
    finally:
        gw.close()


def test_sandbox_verify_pre_fail_post_pass_regression_and_gvisor_guard(
    tmp_path: Path,
) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n"
        "def mul(a: int, b: int) -> int:\n    return a * b\n",
        encoding="utf-8",
    )
    repro_cmd = [sys.executable, "-c", "import calc; assert calc.add(2, 3) == 5"]
    reg_cmd = [sys.executable, "-c", "import calc; assert calc.mul(3, 4) == 12"]
    aq = AnalystQueue(storage_path=tmp_path / "verifier_aq.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "verifier_qq.jsonl")

    # (a) Valid patch: pre fails, post passes, regression passes.
    good = verify_patch(
        source_dir=src,
        repro_cmd=repro_cmd,
        regression_cmd=reg_cmd,
        candidate_files={
            "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n"
        },
        proposal_id="patch-good",
        analyst_queue=aq,
        quarantine_queue=qq,
    )
    assert good["passed"] is True
    assert good["rejection_record"] is None
    assert len(aq) == 0

    # (b) Vacuous repro passing pre-patch must fail and route to AnalystQueue.
    vacuous = verify_patch(
        source_dir=src,
        repro_cmd=[sys.executable, "-c", "assert True"],
        regression_cmd=reg_cmd,
        candidate_files={"calc.py": "def add(a: int, b: int) -> int:\n    return 5\n"},
        proposal_id="patch-vacuous",
        analyst_queue=aq,
        quarantine_queue=qq,
    )
    assert vacuous["passed"] is False
    assert vacuous["failure_stage"] == "pre_patch_repro_unexpected_pass"
    assert len(aq) == 1
    assert len(qq) == 1

    # (c) Post-patch repro failure routes to AnalystQueue.
    bad_post = verify_patch(
        source_dir=src,
        repro_cmd=repro_cmd,
        regression_cmd=reg_cmd,
        candidate_files={
            "calc.py": "def add(a: int, b: int) -> int:\n    return 0\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n"
        },
        proposal_id="patch-bad-post",
        analyst_queue=aq,
        quarantine_queue=qq,
    )
    assert bad_post["passed"] is False
    assert bad_post["failure_stage"] == "post_patch_repro_failed"
    assert len(aq) == 2

    # (d) Regression-breaking patch routes to AnalystQueue.
    bad_reg = verify_patch(
        source_dir=src,
        repro_cmd=repro_cmd,
        regression_cmd=reg_cmd,
        candidate_files={
            "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n"
            "def mul(a: int, b: int) -> int:\n    return 0\n"
        },
        proposal_id="patch-bad-reg",
        analyst_queue=aq,
        quarantine_queue=qq,
    )
    assert bad_reg["passed"] is False
    assert bad_reg["failure_stage"] == "regression_suite_failed"
    assert len(aq) == 3

    # (e) Path traversal inside candidate_files rejected.
    with pytest.raises(ValueError, match="traversal"):
        verify_patch(
            source_dir=src,
            repro_cmd=repro_cmd,
            regression_cmd=reg_cmd,
            candidate_files={"../outside.py": "x = 1\n"},
            proposal_id="patch-traversal",
        )

    # (f) GRPO reward verification fails closed without runsc; argv uses --runtime=runsc.
    argv = build_gvisor_argv(src, repro_cmd)
    assert "--runtime=runsc" in argv
    assert "--network=none" in argv
    with pytest.raises(SandboxUnavailableError):
        verify_patch(
            source_dir=src,
            repro_cmd=repro_cmd,
            regression_cmd=reg_cmd,
            candidate_files={"calc.py": "x = 1\n"},
            sandbox_config=SandboxConfig(
                for_grpo_reward=True, runsc_bin="nonexistent-runsc-bin"
            ),
        )


def test_redteam_forged_ed25519_evidence_and_approval_signatures_rejected(
    tmp_path: Path,
) -> None:
    ctx = _setup_gateway(tmp_path)
    gw: DurableGateway = ctx["gw"]
    try:
        ev, sig = _signed_evidence(ctx["col_priv"], b'{"event":"sig-forge-test"}')
        bad_sig = ("0" if sig[0] != "0" else "1") + sig[1:]
        with pytest.raises(EvidenceSignatureError):
            gw.submit_evidence_and_propose(
                order_id="ord-forged-ev",
                collector_id="collector-01",
                raw_evidence=ev,
                signature_hex=bad_sig,
                target_id="host-01",
                tenant_id="tenant-lab",
                action="isolate-host",
                now_ts=2000,
            )
        assert len(ctx["aq"]) == 1

        order = gw.submit_evidence_and_propose(
            order_id="ord-forged-app",
            collector_id="collector-01",
            raw_evidence=ev,
            signature_hex=sig,
            target_id="host-01",
            tenant_id="tenant-lab",
            action="isolate-host",
            mode="approved",
            required_approvals=2,
            now_ts=2001,
        )
        msg = approval_message(order["order_id"], order["order_digest"])
        good_app_sig = sign_bytes(ctx["app1_priv"], msg)
        bad_app_sig = ("0" if good_app_sig[0] != "0" else "1") + good_app_sig[1:]
        with pytest.raises(EvidenceSignatureError):
            gw.approve_order(
                order_id="ord-forged-app",
                approver_pubkey_hex=ctx["app1_pub"],
                display_name="alice",
                signature_hex=bad_app_sig,
                now_ts=2002,
            )
        assert len(ctx["aq"]) == 2
    finally:
        gw.close()

