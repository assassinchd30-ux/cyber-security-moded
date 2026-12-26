"""Offline 0-CU tests for Step 8d-1 (M17d-1): SplitConformalAbstainer and
time-decayed log-odds IncidentFusionEngine + OfflinePipelineRunner wiring.

Uses strictly synthetic RFC 5737 IPs (192.0.2.x, 198.51.100.x, 203.0.113.x)
and .invalid domains only.
"""

from __future__ import annotations

import math
import random
from pathlib import Path
from typing import Any

import pytest

from gateway.durable_gateway import (
    DurableGateway,
    KillSwitchEngagedError,
    ProtectedAssetSafeStopError,
    generate_ed25519_keypair,
)
from pipeline import (
    ConformalDecision,
    DeterministicRuleEngine,
    FusedIncident,
    FusionSignal,
    IncidentFusionEngine,
    L3AppSecGuard,
    SplitConformalAbstainer,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
)


def _build_runner(
    tmp_path: Path,
    *,
    conformal_abstainer: SplitConformalAbstainer | None = None,
    incident_fusion: IncidentFusionEngine | None = None,
    l3_appsec_guard: L3AppSecGuard | None = None,
    rule_engine: DeterministicRuleEngine | None = None,
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    gw = DurableGateway(tmp_path / "gw.sqlite")
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-8d1", c_pk)
    gw.register_approver(a1_pk, "alice")
    gw.register_approver(a2_pk, "bob")
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=CollectorCredentials("col-8d1", c_sk),
        approvers=(
            ApproverCredentials(a1_pk, "alice", a1_sk),
            ApproverCredentials(a2_pk, "bob", a2_sk),
        ),
        conformal_abstainer=conformal_abstainer,
        incident_fusion=incident_fusion,
        l3_appsec_guard=l3_appsec_guard,
        rule_engine=rule_engine,
    )
    return runner, gw


def _sysmon_low_event(host: str = "srv01.corp.invalid") -> dict[str, Any]:
    return {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "UtcTime": "2026-12-26T08:00:00.000Z",
        "Computer": host,
        "User": "CORP\\svc_app",
        "Image": "C:\\Tools\\curl.exe",
        "ProcessId": 4120,
        "CommandLine": "curl.exe https://api.example.invalid/health",
    }


def _zeek_low_event(
    host: str = "srv01.corp.invalid",
    ts: float = 1798272005.0,
) -> dict[str, Any]:
    return {
        "ts": ts,
        "uid": "Csynth8d1001",
        "id.orig_h": "192.0.2.10",
        "id.orig_p": 51234,
        "id.resp_h": "198.51.100.20",
        "id.resp_p": 443,
        "query": "telemetry.example.invalid",
        "proto": "tcp",
        "host": host,
    }


def _fit_overlapping_abstainer() -> SplitConformalAbstainer:
    """Calibration where mid-range p=0.52 yields ambiguous {'benign', 'hostile'}."""
    hostile_p = [0.99, 0.96, 0.94, 0.91, 0.88, 0.82, 0.76, 0.70, 0.62, 0.45]
    benign_p = [0.01, 0.03, 0.05, 0.08, 0.12, 0.18, 0.24, 0.31, 0.39, 0.56]
    probs = hostile_p + benign_p
    labels = [1] * len(hostile_p) + [0] * len(benign_p)
    abstainer = SplitConformalAbstainer(alpha=0.10)
    abstainer.fit(probs, labels)
    return abstainer


def _fit_well_separated_abstainer() -> SplitConformalAbstainer:
    """Calibration where q_hostile=0.18 and q_benign=0.18 create an OOD empty gap."""
    hostile_p = [0.98, 0.97, 0.96, 0.95, 0.94, 0.92, 0.90, 0.88, 0.85, 0.82]
    benign_p = [0.02, 0.03, 0.04, 0.05, 0.06, 0.08, 0.10, 0.12, 0.15, 0.18]
    probs = hostile_p + benign_p
    labels = [1] * len(hostile_p) + [0] * len(benign_p)
    abstainer = SplitConformalAbstainer(alpha=0.10)
    abstainer.fit(probs, labels)
    return abstainer


# ---------------------------------------------------------------------------
# 1. SplitConformalAbstainer (Mondrian split conformal selective abstention)
# ---------------------------------------------------------------------------


def test_split_conformal_exact_finite_sample_quantiles() -> None:
    # n=10 per class, alpha=0.10 -> ceil(11 * 0.90) = ceil(9.9) = 10 -> max score.
    hostile_p = [0.98, 0.96, 0.95, 0.93, 0.91, 0.90, 0.88, 0.86, 0.84, 0.80]
    benign_p = [0.01, 0.02, 0.03, 0.04, 0.05, 0.07, 0.09, 0.11, 0.13, 0.16]
    abstainer = SplitConformalAbstainer(alpha=0.10)
    q_h, q_b = abstainer.fit(hostile_p + benign_p, [1] * 10 + [0] * 10)
    assert math.isclose(q_h, 0.20, abs_tol=1e-9)
    assert math.isclose(q_b, 0.16, abs_tol=1e-9)

    # n=20 per class, alpha=0.10 -> ceil(21 * 0.90) = ceil(18.9) = 19th smallest.
    h20 = [round(0.99 - i * 0.01, 4) for i in range(20)]  # scores: 0.01 .. 0.20
    b20 = [round(0.01 + i * 0.01, 4) for i in range(20)]  # scores: 0.01 .. 0.20
    abstainer2 = SplitConformalAbstainer(alpha=0.10)
    q_h2, q_b2 = abstainer2.fit(h20 + b20, [1] * 20 + [0] * 20)
    assert math.isclose(q_h2, 0.19, abs_tol=1e-9)
    assert math.isclose(q_b2, 0.19, abs_tol=1e-9)


def test_split_conformal_ambiguous_hostile_benign_and_empty_ood() -> None:
    overlap = _fit_overlapping_abstainer()

    # Ambiguous mid-range -> {'benign', 'hostile'}, abstain=True, no auto-contain.
    amb: ConformalDecision = overlap.predict_set(0.52)
    assert amb.prediction_set == frozenset({"hostile", "benign"})
    assert amb.abstain is True
    assert amb.auto_contain_allowed is False
    assert amb.to_dict()["prediction_set"] == ["benign", "hostile"]

    # High-confidence hostile -> {'hostile'}, abstain=False, auto_contain=True.
    hostile_dec = overlap.predict_set(0.97)
    assert hostile_dec.prediction_set == frozenset({"hostile"})
    assert hostile_dec.abstain is False
    assert hostile_dec.auto_contain_allowed is True

    # High-confidence benign -> {'benign'}, abstain=False, auto_contain=False.
    benign_dec = overlap.predict_set(0.02)
    assert benign_dec.prediction_set == frozenset({"benign"})
    assert benign_dec.abstain is False
    assert benign_dec.auto_contain_allowed is False

    # Empty set OOD on well-separated calibration MUST fail closed.
    sep = _fit_well_separated_abstainer()
    empty_dec = sep.predict_set(0.50)
    assert empty_dec.prediction_set == frozenset()
    assert empty_dec.abstain is True
    assert empty_dec.auto_contain_allowed is False
    assert empty_dec.reason == "empty_prediction_set_ood_fail_closed"


def test_split_conformal_empirical_coverage_and_validation() -> None:
    rng = random.Random(42)
    alpha = 0.05

    def _sample(n_per_class: int) -> tuple[list[float], list[int]]:
        probs: list[float] = []
        labels: list[int] = []
        for _ in range(n_per_class):
            p_h = min(0.999, max(0.001, rng.gauss(0.80, 0.14)))
            probs.append(p_h)
            labels.append(1)
            p_b = min(0.999, max(0.001, rng.gauss(0.20, 0.14)))
            probs.append(p_b)
            labels.append(0)
        return probs, labels

    cal_p, cal_y = _sample(100)  # n=200
    test_p, test_y = _sample(200)  # n=400
    abstainer = SplitConformalAbstainer(alpha=alpha)
    abstainer.fit(cal_p, cal_y)
    cov = abstainer.evaluate_coverage(test_p, test_y)

    assert cov["empirical_coverage"] >= 1.0 - alpha
    assert cov["hostile_coverage"] >= 1.0 - alpha - 0.03
    assert cov["benign_coverage"] >= 1.0 - alpha - 0.03
    assert 0.0 <= cov["abstention_rate"] <= 1.0
    assert 0.0 <= cov["singleton_error_rate"] <= 1.0
    assert cov["n_samples"] == 400

    # Invalid inputs rejected strictly.
    with pytest.raises(RuntimeError, match="must be fitted"):
        SplitConformalAbstainer().predict_set(0.5)
    with pytest.raises(RuntimeError, match="must be fitted"):
        SplitConformalAbstainer().evaluate_coverage([0.5], [1])
    with pytest.raises(ValueError, match="alpha"):
        SplitConformalAbstainer(alpha=0.0)
    with pytest.raises(ValueError, match="alpha"):
        SplitConformalAbstainer(alpha=0.5)
    with pytest.raises(ValueError, match="NaN|finite"):
        abstainer.fit([float("nan")] * 20, [0, 1] * 10)
    with pytest.raises(ValueError, match="finite"):
        abstainer.fit([float("inf")] * 20, [0, 1] * 10)
    with pytest.raises(ValueError, match="20"):
        abstainer.fit([0.9] * 9 + [0.1] * 9, [1] * 9 + [0] * 9)
    with pytest.raises(ValueError, match="hostile"):
        abstainer.fit([0.9] * 5 + [0.1] * 15, [1] * 5 + [0] * 15)
    with pytest.raises(ValueError, match=r"\[0\.0, 1\.0\]"):
        abstainer.predict_set(1.2)
    with pytest.raises(TypeError, match="bool"):
        abstainer.predict_set(True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. IncidentFusionEngine (time-decayed log-odds + burst dampening)
# ---------------------------------------------------------------------------


def test_incident_fusion_single_weak_vs_multimodal_kill_chain() -> None:
    engine = IncidentFusionEngine(window_s=1800.0, half_life_s=600.0)
    t0 = 1_798_272_000.0

    # Single weak alert does NOT escalate.
    weak = engine.ingest(
        FusionSignal(
            entity_key="host:ws-weak.corp.invalid",
            source_type="http_api",
            timestamp=t0,
            confidence=0.65,
            mitre_tactics=("T1190",),
            cited_evidence=({"field": "network.http_uri", "value": "/api?q=1"},),
        )
    )
    assert isinstance(weak, FusedIncident)
    assert weak.escalate is False
    assert weak.distinct_sources == ["http_api"]
    assert weak.event_count == 1

    # Multi-source kill chain compounds cleanly above escalation threshold (0.85).
    chain = [
        FusionSignal(
            entity_key="host:srv01.corp.invalid",
            source_type="http_api",
            timestamp=t0,
            confidence=0.90,
            mitre_tactics=("T1190",),
            cited_evidence=(
                {"field": "network.http_uri", "value": "/api/files?name=%252e%252e"},
            ),
        ),
        FusionSignal(
            entity_key="host:srv01.corp.invalid",
            source_type="linux_auditd",
            timestamp=t0 + 60.0,
            confidence=0.92,
            mitre_tactics=("T1562.001",),
            cited_evidence=({"field": "process.cmd_line", "value": "auditctl -D"},),
        ),
        FusionSignal(
            entity_key="host:srv01.corp.invalid",
            source_type="win_security_evtx",
            timestamp=t0 + 120.0,
            confidence=0.94,
            mitre_tactics=("T1003.006",),
            cited_evidence=(
                {
                    "field": "metadata.properties",
                    "value": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                },
            ),
        ),
    ]
    fused_map = engine.ingest_batch(chain, now_ts=t0 + 120.0)
    inc = fused_map["host:srv01.corp.invalid"]
    assert inc.escalate is True
    assert inc.fused_probability >= 0.85
    assert inc.distinct_sources == ["http_api", "linux_auditd", "win_security_evtx"]
    assert inc.mitre_tactics == ["T1003.006", "T1190", "T1562.001"]
    assert inc.event_count == 3
    cited_values = {c["value"] for c in inc.cited_evidence}
    assert "auditctl -D" in cited_values
    assert "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" in cited_values


def test_incident_fusion_half_life_decay_and_expiry() -> None:
    engine = IncidentFusionEngine(window_s=1800.0, half_life_s=600.0)
    t0 = 1_798_272_000.0
    engine.ingest_batch(
        [
            FusionSignal(
                entity_key="host:srv02.corp.invalid",
                source_type="http_api",
                timestamp=t0,
                confidence=0.90,
                llr=2.0,
            ),
            FusionSignal(
                entity_key="host:srv02.corp.invalid",
                source_type="linux_auditd",
                timestamp=t0,
                confidence=0.90,
                llr=2.0,
            ),
        ],
        now_ts=t0,
    )
    at_0 = engine.fuse_entity("host:srv02.corp.invalid", now_ts=t0)
    at_hl = engine.fuse_entity("host:srv02.corp.invalid", now_ts=t0 + 600.0)
    at_2hl = engine.fuse_entity("host:srv02.corp.invalid", now_ts=t0 + 1200.0)

    assert math.isclose(
        at_hl.per_source_contributions["http_api"],
        0.5 * at_0.per_source_contributions["http_api"],
        rel_tol=1e-5,
    )
    assert math.isclose(
        at_2hl.per_source_contributions["http_api"],
        0.25 * at_0.per_source_contributions["http_api"],
        rel_tol=1e-5,
    )
    assert at_0.fused_probability > at_hl.fused_probability > at_2hl.fused_probability
    assert at_2hl.escalate is False

    # Past sliding window (1800s), stale signals expire completely.
    expired = engine.fuse_entity("host:srv02.corp.invalid", now_ts=t0 + 1900.0)
    assert expired.event_count == 0
    assert expired.distinct_sources == []
    assert expired.escalate is False


def test_incident_fusion_burst_dampening_and_evidence_bounds() -> None:
    engine = IncidentFusionEngine(
        window_s=1800.0,
        half_life_s=600.0,
        per_source_llr_cap=2.6,
        max_evidence_items=5,
    )
    t0 = 1_798_272_000.0
    burst = [
        FusionSignal(
            entity_key="host:noisy.corp.invalid",
            source_type="sysmon",
            timestamp=t0 + float(i),
            confidence=0.90,
            cited_evidence=({"field": "process.cmd_line", "value": f"echo burst-{i}"},),
        )
        for i in range(50)
    ]
    inc = engine.ingest_batch(burst, now_ts=t0 + 50.0)["host:noisy.corp.invalid"]
    assert inc.event_count == 50
    assert inc.distinct_sources == ["sysmon"]
    assert inc.per_source_contributions["sysmon"] <= 2.6 + 1e-9
    assert inc.escalate is False
    assert len(inc.cited_evidence) == 5


# ---------------------------------------------------------------------------
# 3. End-to-End OfflinePipelineRunner Live Wiring
# ---------------------------------------------------------------------------


def test_e2e_runner_conformal_abstainer_pauses_and_preserves_t1_t2(
    tmp_path: Path,
) -> None:
    abstainer = _fit_overlapping_abstainer()

    # Ambiguous probability pauses containment to AnalystQueue.
    runner_amb, _ = _build_runner(tmp_path / "amb", conformal_abstainer=abstainer)
    amb_res = runner_amb.run(
        [_sysmon_low_event(), _zeek_low_event()],
        run_id="run-conf-amb",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.52},
    )
    assert amb_res["status"] == "paused_by_conformal_abstainer"
    assert amb_res["executed"] is False
    assert "conformal_abstainer" in amb_res["stage_order"]
    assert amb_res["conformal_abstainer"]["abstain"] is True
    assert amb_res["conformal_abstainer"]["auto_contain_allowed"] is False
    assert any(
        item["payload"].get("guard") == "conformal_abstainer"
        for item in runner_amb.analyst_queue.list_items()
    )

    # Certified high-confidence hostile progresses cleanly to DurableGateway.
    runner_ok, _ = _build_runner(tmp_path / "ok", conformal_abstainer=abstainer)
    ok_res = runner_ok.run(
        [_sysmon_low_event(), _zeek_low_event()],
        run_id="run-conf-ok",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.98},
    )
    assert ok_res["status"] == "executed"
    assert ok_res["executed"] is True
    assert ok_res["conformal_abstainer"]["auto_contain_allowed"] is True

    # T2 (OT/ICS Safe-Stop) is NEVER overridden even when conformal certifies hostile.
    runner_ot, _ = _build_runner(tmp_path / "ot", conformal_abstainer=abstainer)
    ot_res = runner_ot.run(
        [_sysmon_low_event(), _zeek_low_event()],
        run_id="run-conf-ot",
        mode="auto",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.98},
        asset_metadata={"tags": ["ot_ics"]},
    )
    assert ot_res["status"] == "blocked_by_gateway"
    assert ot_res["error_type"] == ProtectedAssetSafeStopError.__name__
    assert ot_res["executed"] is False

    # T1 (Kill Switch) is NEVER overridden even when conformal certifies hostile.
    runner_ks, gw_ks = _build_runner(tmp_path / "ks", conformal_abstainer=abstainer)
    gw_ks.engage_kill_switch(reason="test_t1_supremacy")
    ks_res = runner_ks.run(
        [_sysmon_low_event(), _zeek_low_event()],
        run_id="run-conf-ks",
        proposal_mode="action",
        l1_prediction={"priority": "high_priority_alert", "probability": 0.98},
    )
    assert ks_res["status"] == "halted_by_kill_switch"
    assert ks_res["error_type"] == KillSwitchEngagedError.__name__
    assert ks_res["executed"] is False


def test_e2e_runner_incident_fusion_and_backward_compat(tmp_path: Path) -> None:
    fusion = IncidentFusionEngine(window_s=1800.0, half_life_s=600.0)
    appsec = L3AppSecGuard()
    rules = DeterministicRuleEngine()
    runner, _ = _build_runner(
        tmp_path / "fusion",
        incident_fusion=fusion,
        l3_appsec_guard=appsec,
        rule_engine=rules,
    )

    events = [
        {
            "timestamp": "2026-12-26T08:00:00Z",
            "method": "GET",
            "url": "/api/files?name=%252e%252e%252fetc%252fpasswd",
            "host": "srv01.corp.invalid",
            "status_code": 200,
            "client_ip": "198.51.100.55",
        },
        {
            "lines": [
                (
                    "node=srv01.corp.invalid type=SYSCALL "
                    "msg=audit(1798272060.000:10): arch=c000003e syscall=59 "
                    'success=yes exit=0 pid=2024 ppid=1010 uid=0 exe="/usr/sbin/auditctl"'
                ),
                (
                    "node=srv01.corp.invalid type=EXECVE "
                    'msg=audit(1798272060.000:10): argc=2 a0="auditctl" a1="-D"'
                ),
            ]
        },
        {
            "Channel": "Security",
            "EventID": 4662,
            "TimeCreated": "2026-12-26T08:02:00Z",
            "Computer": "srv01.corp.invalid",
            "SubjectUserName": "attacker_acct",
            "SubjectDomainName": "CORP",
            "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
        },
    ]
    res = runner.run(events, run_id="run-fusion-e2e", proposal_mode="action")
    assert "incident_fusion" in res["stage_order"]
    assert res["incident_fusion"]["escalated_count"] >= 1
    assert "host:srv01.corp.invalid" in res["incident_fusion"]["escalated_entities"]
    inc = res["incident_fusion"]["incidents"]["host:srv01.corp.invalid"]
    assert "http_api" in inc["distinct_sources"]
    assert "rule_engine" in inc["distinct_sources"]
    assert inc["fused_probability"] >= 0.85

    # Default None omits both keys cleanly.
    def_runner, _ = _build_runner(tmp_path / "default")
    def_res = def_runner.run(
        [_sysmon_low_event(), _zeek_low_event()],
        run_id="run-8d1-default",
        proposal_mode="action",
    )
    assert def_res["status"] == "executed"
    assert "conformal_abstainer" not in def_res
    assert "incident_fusion" not in def_res
    assert "incident_fusion" not in def_res["stage_order"]
    assert "conformal_abstainer" not in def_res["stage_order"]
