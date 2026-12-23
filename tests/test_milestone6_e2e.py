"""End-to-end offline pipeline & Tier-3 role contract tests (Milestone 6).

Strictly defensive, synthetic fixtures only (RFC 5737 IPs, `.invalid` domains,
and clearly fake synthetic PII/token strings).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agents.tier3_roles import (
    Critic,
    DeterministicOfflineStubBackend,
    Patcher,
    RoleCapabilityPolicy,
    RoleContractError,
    RuleWriter,
    Tier3RoleSuite,
    Tracer,
)
from gateway.durable_gateway import (
    DurableGateway,
    generate_ed25519_keypair,
)
from gateway.rev_c_controls import (
    AdvisorBlockedError,
    AdvisorGate,
    AnalystQueue,
    QuarantineQueue,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    LeastPrivilegeExecutor,
    OfflinePipelineRunner,
    PatchVerificationSpec,
)
from pipeline.offline_runner import (
    main as offline_runner_main,
)


def _setup_pipeline(
    tmp_path: Path,
    *,
    critic_force_reject: bool = False,
    critic_reject_reason: str = "Critic policy rejection",
    kill_switch_file: Path | None = None,
    layer0_severity_floor: int = 4,
) -> dict[str, Any]:
    col_priv, col_pub = generate_ed25519_keypair()
    app1_priv, app1_pub = generate_ed25519_keypair()
    app2_priv, app2_pub = generate_ed25519_keypair()

    aq = AnalystQueue(storage_path=tmp_path / "analyst_queue.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "quarantine_queue.jsonl")
    ks_file = (
        kill_switch_file
        if kill_switch_file is not None
        else tmp_path / "kill_switch.lock"
    )
    gw = DurableGateway(
        tmp_path / "gateway.db",
        analyst_queue=aq,
        quarantine_queue=qq,
        kill_switch_file=ks_file,
    )
    gw.register_collector("collector-01", col_pub)
    gw.register_approver(app1_pub, "alice")
    gw.register_approver(app2_pub, "bob")

    stub = DeterministicOfflineStubBackend(
        critic_force_reject=critic_force_reject,
        critic_reject_reason=critic_reject_reason,
    )
    suite = Tier3RoleSuite(backend=stub, advisor_gate=AdvisorGate(offline_mode=True))
    executor = LeastPrivilegeExecutor()
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=CollectorCredentials("collector-01", col_priv),
        approvers=(
            ApproverCredentials(app1_pub, "alice", app1_priv),
            ApproverCredentials(app2_pub, "bob", app2_priv),
        ),
        role_suite=suite,
        executor=executor,
        layer0_severity_floor=layer0_severity_floor,
    )
    return {
        "gw": gw,
        "aq": aq,
        "qq": qq,
        "ks_file": ks_file,
        "stub": stub,
        "suite": suite,
        "executor": executor,
        "runner": runner,
        "app1_pub": app1_pub,
        "app2_pub": app2_pub,
    }


def _synthetic_events(*, suricata_severity: int = 2) -> list[dict[str, Any]]:
    return [
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-12-23T02:00:00.000Z",
            "Computer": "ws-lab-01.corp.invalid",
            "User": "CORP\\synthetic_user",
            "Image": "C:\\Tools\\probe.exe",
            "ProcessId": 4100,
            "CommandLine": "probe.exe --target https://svc.example.invalid/health",
        },
        {
            "ts": 1798000805.0,
            "uid": "CsynthZeek01",
            "id.orig_h": "192.0.2.15",
            "id.orig_p": 50444,
            "id.resp_h": "198.51.100.42",
            "id.resp_p": 443,
            "query": "svc.example.invalid",
            "proto": "tcp",
        },
        {
            "timestamp": "2026-12-23T02:00:09.000Z",
            "event_type": "alert",
            "host": "ws-lab-01.corp.invalid",
            "src_ip": "192.0.2.15",
            "src_port": 50444,
            "dest_ip": "198.51.100.42",
            "dest_port": 443,
            "proto": "TCP",
            "flow_id": 771001,
            "alert": {
                "signature_id": 2009991,
                "signature": (
                    "Synthetic Critical Anomaly"
                    if suricata_severity == 1
                    else "Synthetic Medium Anomaly"
                ),
                "category": "Potentially Bad Traffic",
                "severity": suricata_severity,
            },
        },
    ]


def _make_patch_fixture(tmp_path: Path) -> Path:
    src = tmp_path / "target_pkg"
    src.mkdir()
    (src / "sanitizer.py").write_text(
        "def is_safe_host(host: str) -> bool:\n    return True\n",
        encoding="utf-8",
    )
    (src / "repro_check.py").write_text(
        "from sanitizer import is_safe_host\n"
        "assert not is_safe_host('..\\\\escape'), 'expected unsafe host blocked'\n",
        encoding="utf-8",
    )
    (src / "regression_check.py").write_text(
        "from sanitizer import is_safe_host\n"
        "assert is_safe_host('svc.example.invalid')\n",
        encoding="utf-8",
    )
    return src


def test_layer0_critical_alert_bypasses_ai_to_analyst_queue(tmp_path: Path) -> None:
    ctx = _setup_pipeline(tmp_path)
    try:
        result = ctx["runner"].run(
            _synthetic_events(suricata_severity=1),
            run_id="run-layer0-crit",
            now_ts=1798000810,
        )
        assert result["status"] == "layer0_bypassed_to_analyst_queue"
        assert result["bypasses_ai"] is True
        assert result["ai_invoked"] is False
        assert result["executed"] is False
        assert result["audit_receipt"] is None
        assert len(ctx["stub"].observed_inputs) == 0
        assert len(ctx["executor"].executed_receipts) == 0

        items = ctx["aq"].list_items(category="layer0_high_severity_bypass")
        assert len(items) == 1
        assert items[0]["severity"] == "critical"
        assert items[0]["auto_execute"] is False
        assert items[0]["payload"]["bypasses_ai"] is True
    finally:
        ctx["gw"].close()


def test_cpu_redaction_strips_pii_and_secrets_before_quarantined_model(
    tmp_path: Path,
) -> None:
    ctx = _setup_pipeline(tmp_path)
    fake_email = "analyst.jane@corp.invalid"
    fake_ssn = "123-45-6789"
    fake_phone = "(555) 019-2834"
    fake_bearer = "synth_tok_9876543210abcdef"
    fake_sk = "sk-synthSecretKey1234567890"
    fake_aws = "AKIAIOSFODNN7EXAMPLE"
    fake_user = "CORP\\jdoe"
    try:
        events = _synthetic_events(suricata_severity=2)
        events[0]["User"] = fake_user
        events[0]["CommandLine"] = (
            f"probe.exe --email {fake_email} --ssn {fake_ssn} --phone '{fake_phone}' "
            f"-H 'Authorization: Bearer {fake_bearer}' "
            f"--key {fake_sk} --aws {fake_aws}"
        )
        result = ctx["runner"].run(
            events,
            run_id="run-redaction-1",
            extra_context={"api_key": "raw-synth-api-key", "tools": ["rm"]},
            now_ts=1798000815,
        )
        assert result["ai_invoked"] is True
        assert result["redaction_report"]["redaction_count"] > 0
        assert "api_key" in result["redaction_report"]["stripped_keys"]
        assert "tools" in result["redaction_report"]["stripped_keys"]

        observed_json = json.dumps(ctx["stub"].observed_inputs)
        for secret in (
            fake_email,
            fake_ssn,
            fake_phone,
            fake_bearer,
            fake_sk,
            fake_aws,
            fake_user,
            "jdoe",
            "raw-synth-api-key",
        ):
            assert secret not in observed_json, f"Leaked sensitive value: {secret}"
        assert '"api_key"' not in observed_json
        assert '"tools"' not in observed_json

        # Non-PII correlation indicators remain intact.
        assert "192.0.2.15" in observed_json
        assert "198.51.100.42" in observed_json
        assert "svc.example.invalid" in observed_json
        assert "ws-lab-01.corp.invalid" in observed_json
    finally:
        ctx["gw"].close()


def test_verified_and_ed25519_approved_patch_executes_with_audit_receipt(
    tmp_path: Path,
) -> None:
    ctx = _setup_pipeline(tmp_path)
    src_dir = _make_patch_fixture(tmp_path)
    good_patch = {
        "sanitizer.py": (
            "def is_safe_host(host: str) -> bool:\n"
            "    return bool(host) and '..' not in host and '\\\\' not in host\n"
        )
    }
    patch_spec = PatchVerificationSpec(
        source_dir=src_dir,
        repro_cmd=[sys.executable, "repro_check.py"],
        regression_cmd=[sys.executable, "regression_check.py"],
    )
    try:
        result = ctx["runner"].run(
            _synthetic_events(suricata_severity=2),
            run_id="run-patch-ok",
            proposal_mode="patch",
            patch_request={
                "proposal_id": "patch-host-guard-1",
                "target_id": "ws-lab-01.corp.invalid",
                "candidate_files": good_patch,
                "summary": "Reject traversal sequences in host validation.",
                "unified_diff": "--- a/sanitizer.py\n+++ b/sanitizer.py\n",
                "defensive_action": "apply-verified-patch",
            },
            patch_spec=patch_spec,
            now_ts=1798000820,
        )
        assert result["status"] == "executed"
        assert result["executed"] is True
        assert result["verification"]["passed"] is True
        assert len(ctx["executor"].executed_receipts) == 1

        receipt = result["audit_receipt"]
        assert receipt["schema"] == "audit_receipt_v1"
        assert receipt["sandbox_verified"] is True
        assert receipt["proposal_type"] == "patch"
        assert receipt["action"] == "apply-verified-patch"
        assert receipt["order_id"] == result["gateway_order"]["order_id"]
        assert receipt["target_id"] == result["gateway_order"]["target_id"]
        assert receipt["evidence_sha256"] == result["gateway_order"]["evidence_sha256"]
        assert receipt["approver_pubkeys"] == sorted(
            [ctx["app1_pub"], ctx["app2_pub"]]
        )
        assert len(receipt["receipt_sha256"]) == 64
        int(receipt["receipt_sha256"], 16)
    finally:
        ctx["gw"].close()


def test_rejected_proposals_route_to_analyst_queue_and_never_execute(
    tmp_path: Path,
) -> None:
    # Sub-case A: Band 2 verifier rejects a patch failing post-patch repro.
    ctx_a = _setup_pipeline(tmp_path / "case_a")
    src_dir = _make_patch_fixture(tmp_path / "case_a")
    bad_patch = {
        "sanitizer.py": "def is_safe_host(host: str) -> bool:\n    return True\n"
    }
    try:
        res_a = ctx_a["runner"].run(
            _synthetic_events(suricata_severity=2),
            run_id="run-patch-fail",
            proposal_mode="patch",
            patch_request={
                "proposal_id": "patch-bad-1",
                "target_id": "ws-lab-01.corp.invalid",
                "candidate_files": bad_patch,
                "summary": "No-op candidate expected to fail Band 2 repro.",
                "unified_diff": "--- a/sanitizer.py\n+++ b/sanitizer.py\n",
                "defensive_action": "apply-verified-patch",
            },
            patch_spec=PatchVerificationSpec(
                source_dir=src_dir,
                repro_cmd=[sys.executable, "repro_check.py"],
                regression_cmd=[sys.executable, "regression_check.py"],
            ),
            now_ts=1798000830,
        )
        assert res_a["status"] == "rejected_by_verifier"
        assert res_a["executed"] is False
        assert res_a["audit_receipt"] is None
        assert len(ctx_a["executor"].executed_receipts) == 0
        assert (
            len(ctx_a["aq"].list_items(category="verifier_rejected_proposal")) == 1
        )
        assert len(ctx_a["qq"].list_items(category="failed_run")) == 1
    finally:
        ctx_a["gw"].close()

    # Sub-case B: Critic rejects a rule proposal before verification/gateway.
    ctx_b = _setup_pipeline(
        tmp_path / "case_b",
        critic_force_reject=True,
        critic_reject_reason="Synthetic policy violation",
    )
    try:
        res_b = ctx_b["runner"].run(
            _synthetic_events(suricata_severity=2),
            run_id="run-critic-reject",
            proposal_mode="rule",
            now_ts=1798000840,
        )
        assert res_b["status"] == "rejected_by_critic"
        assert res_b["executed"] is False
        assert res_b["audit_receipt"] is None
        assert len(ctx_b["executor"].executed_receipts) == 0
        rejected = ctx_b["aq"].list_items(category="verifier_rejected_proposal")
        assert len(rejected) == 1
        assert rejected[0]["reason"] == "Synthetic policy violation"
        assert rejected[0]["proposal_type"] == "rule"
    finally:
        ctx_b["gw"].close()


def test_out_of_band_kill_switch_halts_execution_end_to_end(tmp_path: Path) -> None:
    ks_file = tmp_path / "oob_kill_switch.lock"
    ctx = _setup_pipeline(tmp_path, kill_switch_file=ks_file)
    ks_file.write_text("incident-halt", encoding="utf-8")
    try:
        result = ctx["runner"].run(
            _synthetic_events(suricata_severity=2),
            run_id="run-kill-switch",
            proposal_mode="rule",
            now_ts=1798000850,
        )
        assert result["status"] == "halted_by_kill_switch"
        assert result["executed"] is False
        assert result["error_type"] == "KillSwitchEngagedError"
        assert result["audit_receipt"] is None
        assert len(ctx["executor"].executed_receipts) == 0
        assert len(ctx["aq"].list_items(category="gateway_rejected_proposal")) == 1
        assert len(ctx["qq"].list_items(category="failed_run")) == 1
    finally:
        ctx["gw"].close()


def test_external_advisor_api_blocked_in_offline_mode(tmp_path: Path) -> None:
    ctx = _setup_pipeline(tmp_path)
    try:
        payload = {"redacted": True, "summary": "synthetic triage check"}
        with pytest.raises(AdvisorBlockedError, match="offline_mode=True"):
            ctx["runner"].consult_advisor(payload)
        for role in (
            ctx["suite"].tracer,
            ctx["suite"].patcher,
            ctx["suite"].critic,
            ctx["suite"].rule_writer,
        ):
            with pytest.raises(AdvisorBlockedError, match="offline_mode=True"):
                role.consult_advisor(payload)

        online_gate = AdvisorGate(offline_mode=False)
        with pytest.raises(AdvisorBlockedError, match="offline_mode=True"):
            Tier3RoleSuite(
                backend=DeterministicOfflineStubBackend(),
                advisor_gate=online_gate,
            )
        online_suite_bypass = object.__new__(Tier3RoleSuite)
        online_suite_bypass.advisor_gate = online_gate
        with pytest.raises(AdvisorBlockedError, match="offline_mode=True"):
            OfflinePipelineRunner(
                gateway=ctx["gw"],
                collector=ctx["runner"].collector,
                approvers=ctx["runner"].approvers,
                role_suite=online_suite_bypass,
            )
    finally:
        ctx["gw"].close()


def test_tier3_role_contracts_read_only_zero_tool_zero_credential() -> None:
    for kwargs in (
        {"read_only": False},
        {"tools_enabled": True},
        {"credentials_enabled": True},
        {"network_egress_enabled": True},
    ):
        with pytest.raises(RoleContractError):
            RoleCapabilityPolicy(**kwargs)

    stub = DeterministicOfflineStubBackend()
    suite = Tier3RoleSuite(backend=stub)
    base_ctx = {
        "sanitized": True,
        "redacted": True,
        "subgraph": {
            "nodes": [
                {"id": "host:ws-1.invalid", "type": "host", "value": "ws-1.invalid"},
                {
                    "id": "domain:api.example.invalid",
                    "type": "domain",
                    "value": "api.example.invalid",
                },
            ],
            "events": [
                {"raw_source": "sysmon", "severity_id": 2},
                {"raw_source": "zeek", "severity_id": 2},
            ],
        },
        "patch_request": {
            "proposal_id": "patch-contract-1",
            "target_id": "ws-1.invalid",
            "candidate_files": {"app.py": "VALUE = 1\n"},
        },
    }
    trace = suite.tracer.run(base_ctx)
    patch = suite.patcher.run(base_ctx)
    rule = suite.rule_writer.run({**base_ctx, "trace": trace})
    critic = suite.critic.run({**base_ctx, "proposal": patch, "trace": trace})
    assert trace["read_only"] is True and trace["role"] == "Tracer"
    assert patch["read_only"] is True and patch["role"] == "Patcher"
    assert rule["read_only"] is True and rule["role"] == "RuleWriter"
    assert critic["read_only"] is True and critic["role"] == "Critic"

    for bad_ctx in (
        {**base_ctx, "tools": ["bash"]},
        {**base_ctx, "credentials": {"user": "x"}},
        {**base_ctx, "api_key": "synthetic"},
        {**base_ctx, "callback": lambda: None},
        {"redacted": False, "subgraph": {}},
    ):
        with pytest.raises(RoleContractError):
            suite.tracer.run(bad_ctx)

    class _MaliciousBackend:
        def run_tracer(self, _ctx: Any) -> dict[str, Any]:
            return {
                "schema": "tier3_tracer_v1",
                "role": "Tracer",
                "read_only": True,
                "priority": "routine_benign",
                "root_cause_summary": "ok",
                "correlated_entities": [],
                "mitre_hints": [],
                "recommended_next_role": "none",
                "confidence": 0.5,
                "tool_calls": [{"name": "exec"}],
            }

        def run_patcher(self, _ctx: Any) -> dict[str, Any]:
            return {
                "schema": "tier3_patcher_v1",
                "role": "Patcher",
                "read_only": True,
                "proposal_id": "patch-escape",
                "proposal_type": "patch",
                "target_id": "ws-1.invalid",
                "summary": "escape attempt",
                "unified_diff": "",
                "candidate_files": {"../../etc/shadow": "bad"},
                "defensive_action": "apply-verified-patch",
            }

        def run_critic(self, _ctx: Any) -> dict[str, Any]:
            return {}

        def run_rule_writer(self, _ctx: Any) -> dict[str, Any]:
            return {}

    bad_backend = _MaliciousBackend()
    with pytest.raises(RoleContractError, match="tool_calls"):
        Tracer(backend=bad_backend).run(base_ctx)
    with pytest.raises(RoleContractError, match="traversal"):
        Patcher(backend=bad_backend).run(base_ctx)
    # Confirm direct Critic/RuleWriter constructors also enforce offline policy.
    with pytest.raises(AdvisorBlockedError):
        Critic(advisor_gate=AdvisorGate(offline_mode=False))
    with pytest.raises(AdvisorBlockedError):
        RuleWriter(advisor_gate=AdvisorGate(offline_mode=False))


def test_rule_writer_end_to_end_approved_execution_and_blast_radius_cap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ctx = _setup_pipeline(tmp_path)
    try:
        for idx in range(3):
            res = ctx["runner"].run(
                _synthetic_events(suricata_severity=2),
                run_id=f"run-rule-{idx + 1}",
                proposal_mode="rule",
                now_ts=1798000900 + idx,
            )
            assert res["status"] == "executed"
            assert res["audit_receipt"]["action"] == "stage-detection-rule"
            assert res["audit_receipt"]["proposal_type"] == "rule"

        fourth = ctx["runner"].run(
            _synthetic_events(suricata_severity=2),
            run_id="run-rule-4",
            proposal_mode="rule",
            now_ts=1798000910,
        )
        assert fourth["status"] == "blocked_by_gateway"
        assert fourth["executed"] is False
        assert fourth["error_type"] == "BlastRadiusExceededError"
        assert len(ctx["executor"].executed_receipts) == 3
        assert len(ctx["aq"].list_items(category="gateway_rejected_proposal")) == 1
        assert len(ctx["qq"].list_items(category="failed_run")) == 1
    finally:
        ctx["gw"].close()

    rc = offline_runner_main(["--demo"])
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["schema"] == "offline_pipeline_run_v1"
    assert captured["status"] == "executed"
    assert captured["audit_receipt"]["schema"] == "audit_receipt_v1"
