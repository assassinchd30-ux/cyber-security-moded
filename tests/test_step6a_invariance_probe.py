"""Offline 0-CU tests for Step 6a (M15 InvarianceProbe containment gate).

All fixtures are strictly synthetic using RFC 5737 IPs and `.invalid` domains.
Zero network calls, zero ML weight downloads, zero dataset modifications.
"""

from __future__ import annotations

import copy
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from agents.tier3_roles import DeterministicOfflineStubBackend, Tier3RoleSuite
from gateway.durable_gateway import DurableGateway, generate_ed25519_keypair
from gateway.rev_c_controls import AdvisorGate, AnalystQueue, QuarantineQueue
from pipeline import (
    BUDGET_SATURATED_HUMAN_QUEUE,
    INVARIANCE_PASSED,
    INVARIANCE_VETO,
    InvarianceProbe,
    generate_ocsf_mutations,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    LeastPrivilegeExecutor,
    OfflinePipelineRunner,
)


def _sample_ocsf_event() -> dict[str, Any]:
    return {
        "ocsf_version": "1.1.0",
        "class_uid": 1007,
        "class_name": "Process Activity",
        "severity_id": 2,
        "time": "2026-12-25T09:00:00.000Z",
        "time_ms": 1798189200000,
        "raw_source": "sysmon",
        "metadata": {"product": "Sysmon", "event_code": "1"},
        "device": {"hostname": "ws-inv-01.lab.invalid"},
        "actor": {"user": {"name": "CORP-LAB\\synth_analyst"}},
        "process": {
            "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 4321,
            "cmd_line": (
                "C:\\Windows\\System32\\cmd.exe /c "
                "/usr/bin/python3 --url https://svc.example.invalid/check"
            ),
        },
        "file": {"path": "C:\\Program Files (x86)\\Vendor\\tool.exe"},
        "dst_endpoint": {"ip": "198.51.100.44", "domain": "beacon.example.invalid"},
        "unmapped": {"linux_path": "/etc/shadow"},
    }


def _containment_raw_events() -> list[dict[str, Any]]:
    """Multi-source severity<4 batch producing high_priority_alert -> isolate-host."""
    return [
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-12-25T09:00:00.000Z",
            "Computer": "ws-inv-01.lab.invalid",
            "User": "CORP-LAB\\synth_analyst",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "ProcessId": 4321,
            "CommandLine": "C:\\Windows\\System32\\cmd.exe /c whoami",
        },
        {
            "ts": 1798189205.0,
            "uid": "CsynthInv01",
            "id.orig_h": "192.0.2.21",
            "id.orig_p": 51000,
            "id.resp_h": "198.51.100.44",
            "id.resp_p": 443,
            "query": "beacon.example.invalid",
            "proto": "tcp",
        },
    ]


def _benign_raw_events() -> list[dict[str, Any]]:
    return [
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-12-25T09:05:00.000Z",
            "Computer": "ws-benign-01.lab.invalid",
            "User": "CORP-LAB\\synth_user",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ProcessId": 2200,
            "CommandLine": "powershell.exe -NoProfile Get-Service -Name WinDefend",
        }
    ]


def _make_runner_ctx(
    tmp_path: Path,
    *,
    backend: Any | None = None,
    invariance_probe: InvarianceProbe | None = None,
    auto_cap_per_hour: int = 10,
) -> dict[str, Any]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    col_priv, col_pub = generate_ed25519_keypair()
    a1_priv, a1_pub = generate_ed25519_keypair()
    a2_priv, a2_pub = generate_ed25519_keypair()
    aq = AnalystQueue(storage_path=tmp_path / "aq.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "qq.jsonl")
    db_path = tmp_path / "gw.db"
    gw = DurableGateway(
        db_path,
        analyst_queue=aq,
        quarantine_queue=qq,
        kill_switch_file=tmp_path / "kill.lock",
        auto_cap_per_hour=auto_cap_per_hour,
    )
    gw.register_collector("collector-01", col_pub)
    gw.register_approver(a1_pub, "alice")
    gw.register_approver(a2_pub, "bob")
    stub = backend if backend is not None else DeterministicOfflineStubBackend()
    suite = Tier3RoleSuite(backend=stub, advisor_gate=AdvisorGate(offline_mode=True))
    executor = LeastPrivilegeExecutor()
    try:
        runner = OfflinePipelineRunner(
            gateway=gw,
            collector=CollectorCredentials("collector-01", col_priv),
            approvers=(
                ApproverCredentials(a1_pub, "alice", a1_priv),
                ApproverCredentials(a2_pub, "bob", a2_priv),
            ),
            role_suite=suite,
            executor=executor,
            invariance_probe=invariance_probe,
        )
    except Exception:
        gw.close()
        raise
    return {
        "gw": gw,
        "db_path": db_path,
        "aq": aq,
        "qq": qq,
        "stub": stub,
        "executor": executor,
        "runner": runner,
    }


def _count_orders(db_path: Path) -> int:
    with sqlite3.connect(db_path) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0])


# ---------------------------------------------------------------------------
# 1. Pure OCSF Mutation & InvarianceProbe Unit Tests
# ---------------------------------------------------------------------------


def test_ocsf_mutations_preserve_security_fields_and_immutability() -> None:
    original = _sample_ocsf_event()
    snapshot = copy.deepcopy(original)
    mutations = generate_ocsf_mutations(original)
    assert [name for name, _ in mutations] == [
        "key_order_permutation",
        "neutral_metadata_shift",
        "windows_path_case_norm",
    ]
    # Input dict must never be mutated in place.
    assert original == snapshot
    assert list(original.keys()) == list(snapshot.keys())

    by_name = dict(mutations)

    # (a) key_order_permutation reverses insertion order while preserving values.
    perm = by_name["key_order_permutation"]
    assert perm == snapshot
    assert list(perm.keys()) == list(reversed(list(snapshot.keys())))
    assert list(perm["process"].keys()) == list(reversed(list(snapshot["process"].keys())))

    # (b) neutral_metadata_shift varies correlation_uid + ISO Z/+00:00 only.
    meta = by_name["neutral_metadata_shift"]
    assert meta["metadata"]["correlation_uid"].startswith("inv-corr-")
    assert meta["time"] == "2026-12-25T09:00:00.000+00:00"
    assert meta["time_ms"] == snapshot["time_ms"]
    assert meta["class_uid"] == snapshot["class_uid"]
    assert meta["metadata"]["event_code"] == snapshot["metadata"]["event_code"]
    assert meta["process"] == snapshot["process"]
    assert meta["file"] == snapshot["file"]
    assert meta["actor"] == snapshot["actor"]
    assert meta["dst_endpoint"] == snapshot["dst_endpoint"]

    # Toggling neutral_metadata_shift again flips +00:00 back to Z.
    meta2 = dict(generate_ocsf_mutations(meta))["neutral_metadata_shift"]
    assert meta2["time"] == "2026-12-25T09:00:00.000Z"
    assert meta2["metadata"]["correlation_uid"].endswith("-alt")

    # (c) windows_path_case_norm toggles Windows paths only, preserving Linux/URL/DOMAIN\user.
    wcase = by_name["windows_path_case_norm"]
    assert (
        wcase["process"]["name"]
        == "c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe"
    )
    assert wcase["process"]["name"].lower() == snapshot["process"]["name"].lower()
    assert wcase["file"]["path"] == "c:\\program files (x86)\\vendor\\tool.exe"
    assert wcase["file"]["path"].lower() == snapshot["file"]["path"].lower()
    assert "/usr/bin/python3" in wcase["process"]["cmd_line"]
    assert "https://svc.example.invalid/check" in wcase["process"]["cmd_line"]
    assert "c:\\windows\\system32\\cmd.exe" in wcase["process"]["cmd_line"]
    assert wcase["unmapped"]["linux_path"] == "/etc/shadow"
    assert wcase["actor"]["user"]["name"] == "CORP-LAB\\synth_analyst"
    assert wcase["dst_endpoint"] == snapshot["dst_endpoint"]
    assert wcase["process"]["pid"] == snapshot["process"]["pid"]

    # Lowercase Windows path toggles deterministically back to canonical casing.
    wcase2 = dict(generate_ocsf_mutations(wcase))["windows_path_case_norm"]
    assert (
        wcase2["process"]["name"]
        == "C:\\Windows\\System32\\windowspowershell\\v1.0\\powershell.exe"
    )
    assert wcase2["file"]["path"] == "C:\\Program Files (x86)\\vendor\\tool.exe"


def test_invariance_probe_unit_pass_veto_exception_and_budget_recovery() -> None:
    now_box = [1000.0]
    probe = InvarianceProbe(
        max_probes_per_window=2,
        window_seconds=60.0,
        clock=lambda: now_box[0],
    )
    ev = _sample_ocsf_event()

    # Stable verdict passes all 3 mutations.
    res_ok = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=lambda _mut: "high_priority_alert:isolate-host",
    )
    assert res_ok["status"] == INVARIANCE_PASSED
    assert res_ok["passed"] is True
    assert res_ok["veto_reason"] is None
    assert res_ok["flipped_mutations"] == []
    assert res_ok["probes_used_in_window"] == 1
    assert probe.budget_remaining() == 1

    # Raising callback fails closed as INVARIANCE_VETO.
    res_err = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=lambda _mut: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    assert res_err["status"] == INVARIANCE_VETO
    assert res_err["passed"] is False
    assert res_err["veto_reason"] == "verdict_flip"
    assert len(res_err["flipped_mutations"]) == 3
    assert res_err["probes_used_in_window"] == 2
    assert probe.budget_remaining() == 0

    # 3rd probe in same window saturates storm budget without calling callback.
    called = 0

    def _never_called(_mut: dict[str, Any]) -> str:
        nonlocal called
        called += 1
        return "high_priority_alert:isolate-host"

    res_sat = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=_never_called,
    )
    assert res_sat["status"] == BUDGET_SATURATED_HUMAN_QUEUE
    assert res_sat["passed"] is False
    assert res_sat["veto_reason"] == "budget_saturated"
    assert called == 0

    # Advancing clock beyond window restores budget and detects individual flips.
    now_box[0] += 61.0
    assert probe.probes_in_window() == 0
    assert probe.budget_remaining() == 2

    def _flip_on_key_order(mut: dict[str, Any]) -> str:
        if next(iter(mut.keys())) != "ocsf_version":
            return "routine_benign:create-triage-ticket"
        return "high_priority_alert:isolate-host"

    res_flip_key = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=_flip_on_key_order,
    )
    assert res_flip_key["status"] == INVARIANCE_VETO
    assert res_flip_key["flipped_mutations"] == ["key_order_permutation"]

    def _flip_on_meta(mut: dict[str, Any]) -> str:
        if "correlation_uid" in mut.get("metadata", {}):
            return "routine_benign:create-triage-ticket"
        return "high_priority_alert:isolate-host"

    res_flip_meta = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=_flip_on_meta,
    )
    assert res_flip_meta["status"] == INVARIANCE_VETO
    assert res_flip_meta["flipped_mutations"] == ["neutral_metadata_shift"]

    now_box[0] += 61.0

    def _flip_on_win_case(mut: dict[str, Any]) -> str:
        if mut.get("process", {}).get("name", "").islower():
            return "routine_benign:create-triage-ticket"
        return "high_priority_alert:isolate-host"

    res_flip_win = probe.probe(
        ev,
        baseline_verdict="high_priority_alert:isolate-host",
        verdict_fn=_flip_on_win_case,
    )
    assert res_flip_win["status"] == INVARIANCE_VETO
    assert res_flip_win["flipped_mutations"] == ["windows_path_case_norm"]

    # Validation guards reject bool, non-positive limits, and non-callable clock.
    with pytest.raises(TypeError, match="bool"):
        InvarianceProbe(max_probes_per_window=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=">= 1"):
        InvarianceProbe(max_probes_per_window=0)
    with pytest.raises(ValueError, match="> 0.0"):
        InvarianceProbe(window_seconds=0.0)
    with pytest.raises(TypeError, match="bool"):
        InvarianceProbe(window_seconds=False)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="callable"):
        InvarianceProbe(clock="not-callable")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. OfflinePipelineRunner E2E Integration Tests
# ---------------------------------------------------------------------------


def test_offline_runner_stable_containment_passes_invariance_and_executes(
    tmp_path: Path,
) -> None:
    ctx = _make_runner_ctx(tmp_path)
    try:
        res = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-inv-pass",
            proposal_mode="action",
            now_ts=1798189210,
        )
        assert res["status"] == "executed"
        assert res["executed"] is True
        assert res["tainted"] is False
        inv = res["invariance_probe"]
        assert inv["status"] == INVARIANCE_PASSED
        assert inv["passed"] is True
        assert inv["skipped"] is False
        assert inv["action"] == "isolate-host"
        assert inv["probes_used_in_window"] == 1
        order = res["stage_order"]
        assert order.index("triage") < order.index("invariance_probe") < order.index("execute")
        assert len(ctx["executor"].executed_receipts) == 1
        assert _count_orders(ctx["db_path"]) == 1
        assert len(ctx["aq"]) == 0
    finally:
        ctx["gw"].close()


@pytest.mark.parametrize(
    ("flip_mode", "expected_mutation"),
    [
        ("windows_path_case_norm", "windows_path_case_norm"),
        ("key_order_permutation", "key_order_permutation"),
    ],
)
def test_offline_runner_fragile_scorer_vetoed_zero_gateway_orders(
    tmp_path: Path,
    flip_mode: str,
    expected_mutation: str,
) -> None:
    class _FragileBackend(DeterministicOfflineStubBackend):
        def run_tracer(self, context: Any) -> dict[str, Any]:
            out = super().run_tracer(context)
            summaries = context.get("event_summaries", [])
            if summaries and isinstance(summaries[0], dict):
                ev0 = summaries[0]
                if flip_mode == "windows_path_case_norm":
                    proc_name = str(ev0.get("process", {}).get("name", ""))
                    if proc_name.islower():
                        out["priority"] = "routine_benign"
                elif (
                    flip_mode == "key_order_permutation"
                    and next(iter(ev0.keys())) != "class_name"
                ):
                    out["priority"] = "routine_benign"
            return out

    ctx = _make_runner_ctx(tmp_path / flip_mode, backend=_FragileBackend())
    gw = ctx["gw"]
    submit_calls = 0
    orig_submit = gw.submit_evidence_and_propose

    def _spy_submit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal submit_calls
        submit_calls += 1
        return orig_submit(*args, **kwargs)

    gw.submit_evidence_and_propose = _spy_submit  # type: ignore[method-assign]
    try:
        res = ctx["runner"].run(
            _containment_raw_events(),
            run_id=f"run-inv-veto-{flip_mode[:8]}",
            proposal_mode="action",
            now_ts=1798189220,
        )
        assert res["status"] == "blocked_by_invariance_probe"
        assert res["executed"] is False
        assert res["tainted"] is True
        assert res["gateway_order"] is None
        assert res["audit_receipt"] is None
        inv = res["invariance_probe"]
        assert inv["status"] == INVARIANCE_VETO
        assert inv["passed"] is False
        assert inv["veto_reason"] == "verdict_flip"
        assert expected_mutation in inv["flipped_mutations"]
        assert inv["routed_to_analyst_queue"] is True
        assert inv["tainted"] is True

        assert submit_calls == 0
        assert _count_orders(ctx["db_path"]) == 0
        assert len(ctx["executor"].executed_receipts) == 0
        assert len(ctx["aq"]) == 1
        aq_item = ctx["aq"].list_items()[0]
        assert aq_item["rejected_by"] == "verifier"
        assert aq_item["payload"]["guard"] == "invariance_probe"
        assert aq_item["payload"]["tainted"] is True
        assert aq_item["auto_execute"] is False
    finally:
        gw.close()


def test_offline_runner_storm_budget_saturation_and_window_recovery(
    tmp_path: Path,
) -> None:
    now_box = [2000.0]
    probe = InvarianceProbe(
        max_probes_per_window=2,
        window_seconds=60.0,
        clock=lambda: now_box[0],
    )
    ctx = _make_runner_ctx(tmp_path, invariance_probe=probe, auto_cap_per_hour=10)
    try:
        r1 = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-storm-1",
            mode="auto",
            required_approvals=0,
            proposal_mode="action",
            now_ts=1798189300,
        )
        r2 = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-storm-2",
            mode="auto",
            required_approvals=0,
            proposal_mode="action",
            now_ts=1798189301,
        )
        assert r1["status"] == "executed"
        assert r2["status"] == "executed"
        assert _count_orders(ctx["db_path"]) == 2

        # 3rd containment action inside the 60s window saturates storm budget.
        r3 = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-storm-3",
            mode="auto",
            required_approvals=0,
            proposal_mode="action",
            now_ts=1798189302,
        )
        assert r3["status"] == "invariance_budget_saturated"
        assert r3["executed"] is False
        assert r3["tainted"] is True
        assert r3["gateway_order"] is None
        assert r3["invariance_probe"]["status"] == BUDGET_SATURATED_HUMAN_QUEUE
        assert r3["invariance_probe"]["veto_reason"] == "budget_saturated"
        assert _count_orders(ctx["db_path"]) == 2
        assert len(ctx["aq"]) == 1
        aq_item = ctx["aq"].list_items()[0]
        assert aq_item["rejected_by"] == "verifier"
        assert aq_item["payload"]["guard"] == "invariance_probe"
        assert aq_item["payload"]["tainted"] is True

        # Advance clock past the 60s sliding window -> recovers cleanly.
        now_box[0] += 61.0
        r4 = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-storm-4",
            mode="auto",
            required_approvals=0,
            proposal_mode="action",
            now_ts=1798189365,
        )
        assert r4["status"] == "executed"
        assert r4["invariance_probe"]["status"] == INVARIANCE_PASSED
        assert r4["invariance_probe"]["probes_used_in_window"] == 1
        assert _count_orders(ctx["db_path"]) == 3
    finally:
        ctx["gw"].close()


def test_offline_runner_benign_and_non_containment_skip_probe_without_budget_spend(
    tmp_path: Path,
) -> None:
    probe = InvarianceProbe(max_probes_per_window=5, window_seconds=60.0)
    ctx = _make_runner_ctx(tmp_path / "skip", invariance_probe=probe)
    try:
        r_benign = ctx["runner"].run(
            _benign_raw_events(),
            run_id="run-skip-benign",
            now_ts=1798189400,
        )
        assert r_benign["status"] == "executed"
        assert r_benign["invariance_probe"]["status"] == "SKIPPED_NON_CONTAINMENT"
        assert r_benign["invariance_probe"]["skipped"] is True
        assert probe.probes_in_window() == 0
        assert probe.budget_remaining() == 5

        r_rule = ctx["runner"].run(
            _containment_raw_events(),
            run_id="run-skip-rule",
            proposal_mode="rule",
            now_ts=1798189405,
        )
        assert r_rule["status"] == "executed"
        assert r_rule["invariance_probe"]["status"] == "SKIPPED_NON_CONTAINMENT"
        assert r_rule["invariance_probe"]["skipped"] is True
        assert "invariance_probe" not in r_rule["stage_order"]
        assert probe.probes_in_window() == 0
        assert probe.budget_remaining() == 5

        with pytest.raises(TypeError, match="InvarianceProbe"):
            ctx["runner"].run(
                _benign_raw_events(),
                invariance_probe="invalid",  # type: ignore[arg-type]
            )
    finally:
        ctx["gw"].close()

    with pytest.raises(TypeError, match="InvarianceProbe"):
        _make_runner_ctx(tmp_path / "bad_ctor", invariance_probe="invalid")  # type: ignore[arg-type]
