"""Unit, regression, stdlib-only AST, and CLI tests for defense_ops (Milestone 8b).

Strictly synthetic fixtures using RFC 5737 IPs (192.0.2.x, 198.51.100.x,
203.0.113.x) and .invalid domains with zero network calls.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from defense_ops import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    AlertSink,
    OpsError,
    alerts,
    build_alert,
    coverage,
    feedback,
    heartbeat,
    inventory,
    patching,
    replay,
    timeline,
)
from defense_ops import (
    __main__ as defense_ops_main,
)
from gateway.durable_gateway import validate_ascii_identifier

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFENSE_OPS_DIR = REPO_ROOT / "defense_ops"
DEPLOY_DIR = REPO_ROOT / "deploy"


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(json.dumps(row) for row in rows) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def test_defense_ops_imports_stdlib_only() -> None:
    """AST check: every defense_ops module imports only stdlib or defense_ops."""
    py_files = sorted(DEFENSE_OPS_DIR.glob("*.py"))
    assert py_files, "Expected defense_ops/*.py files"
    violations: list[str] = []
    allowed_roots = set(sys.stdlib_module_names) | {"defense_ops"}

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in allowed_roots:
                        violations.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    continue
                if node.module is None:
                    continue
                root = node.module.split(".", 1)[0]
                if root not in allowed_roots:
                    violations.append(f"{py_file.name}: from {node.module} import ...")

    assert violations == [], f"Non-stdlib imports found: {violations}"


@pytest.mark.parametrize(
    "module_name",
    [
        "defense_ops",
        "defense_ops.alerts",
        "defense_ops.heartbeat",
        "defense_ops.coverage",
        "defense_ops.replay",
        "defense_ops.feedback",
        "defense_ops.inventory",
        "defense_ops.patching",
        "defense_ops.timeline",
    ],
)
def test_zero_runpy_runtime_warnings(module_name: str) -> None:
    """Invoking `python3 -m defense_ops.<mod> --help` emits zero RuntimeWarnings."""
    proc = subprocess.run(
        [sys.executable, "-W", "error::RuntimeWarning", "-m", module_name, "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "RuntimeWarning" not in proc.stderr


def test_deploy_templates_hardened_and_synthetic() -> None:
    """Verify deploy/ templates enforce systemd sandboxing and RFC 5737/.invalid."""
    rule_path = DEPLOY_DIR / "heartbeat_rule.yml"
    assert rule_path.is_file()
    rule_text = rule_path.read_text(encoding="utf-8")
    assert "192.0.2.10" in rule_text
    assert "canary-01.lab.invalid" in rule_text

    services = sorted(DEPLOY_DIR.glob("*.service"))
    timers = sorted(DEPLOY_DIR.glob("*.timer"))
    assert len(services) == 2
    assert len(timers) == 2

    for svc in services:
        content = svc.read_text(encoding="utf-8")
        assert "NoNewPrivileges=true" in content
        assert "ProtectSystem=strict" in content
        assert "PrivateTmp=true" in content
        assert "PrivateNetwork=true" in content


def test_alerts_and_cli_dispatcher(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Alerts write JSONL offline and block webhooks unless allow_network=True."""
    out_jsonl = tmp_path / "alerts.jsonl"
    alert = build_alert(
        check="heartbeat",
        severity="high",
        title="Canary delayed",
        summary="Probe delayed on canary-01.lab.invalid (192.0.2.10).",
        details={"source_ip": "192.0.2.10"},
    )
    emitted = AlertSink(jsonl_path=out_jsonl).emit(alert)
    assert emitted["check"] == "heartbeat"
    assert len(out_jsonl.read_text(encoding="utf-8").splitlines()) == 1

    # Offline webhook must fail closed without making network calls.
    with pytest.raises(OpsError, match="offline mode"):
        AlertSink(webhook_url="https://hooks.lab.invalid/alert").emit(alert)

    # Top-level dispatcher routes alerts subcommand cleanly (exit 0) and rejects bad.
    rc_ok = defense_ops_main.main(
        [
            "alerts",
            "--check",
            "coverage",
            "--severity",
            "medium",
            "--title",
            "Blind spot",
            "--summary",
            "Missing sensor on web-01.lab.invalid (198.51.100.12).",
            "--jsonl",
            str(out_jsonl),
        ]
    )
    assert rc_ok == EXIT_OK
    rc_bad = defense_ops_main.main(["nonexistent-subcmd"])
    assert rc_bad == EXIT_ERROR
    rc_bad_alerts = alerts.main(
        [
            "--check",
            "coverage",
            "--severity",
            "low",
            "--title",
            "Bad JSON",
            "--summary",
            "Test",
            "--details-json",
            "[" * 100,
        ]
    )
    assert rc_bad_alerts == EXIT_ERROR
    capsys.readouterr()


def test_heartbeat_exit_codes_and_negative_latency_fix(tmp_path: Path) -> None:
    """Audit Fix 4: reject/flag queued_at < sent even with a valid duplicate."""
    sent_ok = [
        {
            "probe_id": "hb-1",
            "host": "canary-01.lab.invalid",
            "source_ip": "192.0.2.10",
            "sent": "2026-12-23T04:00:00Z",
        }
    ]
    queued_ok = [{"probe_id": "hb-1", "queued_at": "2026-12-23T04:00:25Z"}]
    sent_path = _write_jsonl(tmp_path / "sent_ok.jsonl", sent_ok)
    queued_path = _write_jsonl(tmp_path / "queued_ok.jsonl", queued_ok)

    assert (
        heartbeat.main(
            [
                "--sent",
                str(sent_path),
                "--queued",
                str(queued_path),
                "--now",
                "2026-12-23T04:02:00Z",
            ]
        )
        == EXIT_OK
    )

    # Backdated queued_at before sent must be flagged, even alongside a valid entry.
    queued_backdated = [
        {"probe_id": "hb-1", "queued_at": "2026-12-23T03:59:50Z"},
        {"probe_id": "hb-1", "queued_at": "2026-12-23T04:00:20Z"},
    ]
    res_neg = heartbeat.evaluate_heartbeats(
        sent_ok,
        queued_backdated,
        now="2026-12-23T04:02:00Z",  # type: ignore[arg-type]
    )
    assert res_neg["ok"] is False
    assert res_neg["exit_code"] == EXIT_PROBLEM
    assert res_neg["problems"][0]["reason"] == "negative_latency"
    assert res_neg["problems"][0]["latency_seconds"] == -10.0

    bad_path = _write_jsonl(tmp_path / "queued_neg.jsonl", queued_backdated)
    assert (
        heartbeat.main(
            [
                "--sent",
                str(sent_path),
                "--queued",
                str(bad_path),
                "--now",
                "2026-12-23T04:02:00Z",
            ]
        )
        == EXIT_PROBLEM
    )

    # Empty sent list -> exit 2 (OpsError).
    empty_path = _write_json(tmp_path / "sent_empty.json", [])
    assert (
        heartbeat.main(["--sent", str(empty_path), "--queued", str(queued_path)])
        == EXIT_ERROR
    )


def test_coverage_exit_codes_and_empty_hostname_fix(tmp_path: Path) -> None:
    """Audit Fix 1: blank/dot-only normalized hostnames ('' == '') never match."""
    blank_res = coverage.check_coverage(
        expected_records=[{"hostname": ""}, {"hostname": "   "}, {"hostname": "..."}],
        observed_records=[{"hostname": ""}, {"hostname": "."}, {"hostname": "  "}],
    )
    assert blank_res["ok"] is False
    assert blank_res["exit_code"] == EXIT_PROBLEM
    assert blank_res["matched_count"] == 0
    assert blank_res["coverage_ratio"] == 0.0
    assert "" not in blank_res["matched_hosts"]
    assert blank_res["invalid_expected_count"] == 3
    assert blank_res["invalid_observed_count"] == 3

    expected = [
        {"hostname": "Web-01.Lab.Invalid.", "required_sources": ["sysmon"]},
        {"hostname": "db-01.lab.invalid", "required_sources": ["zeek"]},
    ]
    observed_ok = [
        {
            "hostname": "web-01.lab.invalid",
            "source": "sysmon",
            "timestamp": "2026-12-23T04:00:00Z",
            "src_ip": "192.0.2.20",
        },
        {
            "hostname": "DB-01.LAB.INVALID.",
            "source": "zeek",
            "timestamp": "2026-12-23T04:01:00Z",
            "src_ip": "198.51.100.20",
        },
    ]
    exp_path = _write_json(tmp_path / "expected.json", expected)
    obs_ok_path = _write_jsonl(tmp_path / "observed_ok.jsonl", observed_ok)
    assert (
        coverage.main(
            [
                "--expected",
                str(exp_path),
                "--observed",
                str(obs_ok_path),
                "--window-seconds",
                "300",
                "--now",
                "2026-12-23T04:02:00Z",
            ]
        )
        == EXIT_OK
    )

    obs_partial = [observed_ok[0]]
    obs_partial_path = _write_jsonl(tmp_path / "observed_partial.jsonl", obs_partial)
    assert (
        coverage.main(
            ["--expected", str(exp_path), "--observed", str(obs_partial_path)]
        )
        == EXIT_PROBLEM
    )

    assert (
        coverage.main(
            [
                "--expected",
                str(tmp_path / "missing.json"),
                "--observed",
                str(obs_ok_path),
            ]
        )
        == EXIT_ERROR
    )


def test_replay_exit_codes_uppercase_and_empty_events_fix(tmp_path: Path) -> None:
    """Audit Fix 5: uppercase must_detect and fail with OpsError on empty events/."""
    # Case with lowercase must_detect matching uppercase detector output.
    case_ok = tmp_path / "cases" / "case_ps"
    _write_json(
        case_ok / "case.json",
        {
            "case_id": "case_ps",
            "must_detect": ["t1059.001"],
            "must_not_detect": ["t1003.001"],
        },
    )
    _write_jsonl(
        case_ok / "events" / "sysmon.jsonl",
        [
            {
                "host": "ws-01.lab.invalid",
                "src_ip": "192.0.2.30",
                "command_line": "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
            }
        ],
    )
    assert replay.main(["--cases-dir", str(case_ok)]) == EXIT_OK

    # Problem case (exit 1): missed detection.
    case_miss = tmp_path / "cases" / "case_miss"
    _write_json(
        case_miss / "case.json",
        {"case_id": "case_miss", "must_detect": ["t1003.001"]},
    )
    _write_jsonl(
        case_miss / "events" / "benign.jsonl",
        [{"host": "ws-02.lab.invalid", "command_line": "whoami"}],
    )
    assert replay.main(["--cases-dir", str(case_miss)]) == EXIT_PROBLEM

    # Empty events/ dir -> OpsError (exit 2).
    case_empty = tmp_path / "case_empty"
    _write_json(
        case_empty / "case.json",
        {"case_id": "case_empty", "must_detect": ["t1059.001"]},
    )
    (case_empty / "events").mkdir(parents=True)
    with pytest.raises(OpsError, match="zero valid event files"):
        replay.evaluate_case(case_empty)
    assert replay.main(["--cases-dir", str(case_empty)]) == EXIT_ERROR

    # Non-JSON-only events/ dir -> OpsError (exit 2).
    (case_empty / "events" / "readme.txt").write_text("not json", encoding="utf-8")
    assert replay.main(["--cases-dir", str(case_empty)]) == EXIT_ERROR


def test_feedback_exit_codes_unsure_conflict_and_taint_fix(tmp_path: Path) -> None:
    """Audit Fix 6: block unsure/conflicts and always set tainted=True on promotion."""
    # Unanimous with explicit tainted=False input -> promoted MUST still be tainted=True.
    ok_rows = [
        {
            "item_id": "item-1",
            "analyst_id": "a1",
            "verdict": "true_positive",
            "tainted": False,
        },
        {
            "item_id": "item-1",
            "analyst_id": "a2",
            "verdict": "TRUE_POSITIVE",
        },
    ]
    res_ok = feedback.aggregate_feedback(ok_rows, min_analysts=2)
    assert res_ok["ok"] is True
    assert res_ok["exit_code"] == EXIT_OK
    assert len(res_ok["promoted"]) == 1
    assert res_ok["promoted"][0]["tainted"] is True
    assert res_ok["promoted"][0]["consensus_verdict"] == "true_positive"

    ok_path = _write_jsonl(tmp_path / "fb_ok.jsonl", ok_rows)
    out_path = tmp_path / "promoted.jsonl"
    assert (
        feedback.main(["--input", str(ok_path), "--output", str(out_path)]) == EXIT_OK
    )
    persisted = json.loads(out_path.read_text(encoding="utf-8").strip())
    assert persisted["tainted"] is True

    # ANY unsure blocks promotion even with 2 agreeing analysts.
    mixed_rows = [
        {"item_id": "item-u", "analyst_id": "a1", "verdict": "true_positive"},
        {"item_id": "item-u", "analyst_id": "a2", "verdict": "true_positive"},
        {"item_id": "item-u", "analyst_id": "a3", "verdict": "unsure"},
        {"item_id": "item-c", "analyst_id": "a1", "verdict": "true_positive"},
        {"item_id": "item-c", "analyst_id": "a2", "verdict": "false_positive"},
    ]
    res_blk = feedback.aggregate_feedback(mixed_rows, min_analysts=2)
    assert res_blk["ok"] is False
    assert res_blk["exit_code"] == EXIT_PROBLEM
    assert res_blk["promoted"] == []
    reasons = {row["item_id"]: row["reason"] for row in res_blk["blocked"]}
    assert reasons == {
        "item-u": "contains_unsure",
        "item-c": "conflicting_verdicts",
    }

    blk_path = _write_jsonl(tmp_path / "fb_blk.jsonl", mixed_rows)
    assert feedback.main(["--input", str(blk_path)]) == EXIT_PROBLEM

    # Unknown verdict -> OpsError (exit 2).
    bad_path = _write_jsonl(
        tmp_path / "fb_bad.jsonl",
        [{"item_id": "item-x", "analyst_id": "a1", "verdict": "maybe"}],
    )
    assert feedback.main(["--input", str(bad_path)]) == EXIT_ERROR


def test_inventory_tenant_scoping_trailing_dot_and_ascii_fix(tmp_path: Path) -> None:
    """Audit Fix 2: tenant-scoped seen_hosts, trailing-dot lookup, ASCII guard."""
    inv = inventory.AssetInventory()
    inv.register_asset(
        "tenant-a",
        "App-01.Lab.Invalid.",
        target_id="app-01-a",
        ip="192.0.2.40",
        criticality="high",
    )
    inv.register_asset(
        "tenant-b",
        "app-01.lab.invalid",
        target_id="app-01-b",
        ip="203.0.113.40",
        criticality="low",
    )
    inv.record_seen("tenant-a", "APP-01.LAB.INVALID..", source="sysmon")

    # Tenant isolation on seen_hosts.
    assert inv.is_seen("tenant-a", "app-01.lab.invalid.") is True
    assert inv.is_seen("tenant-b", "app-01.lab.invalid.") is False
    assert ("tenant-a", "app-01.lab.invalid") in inv.seen_hosts
    assert ("tenant-b", "app-01.lab.invalid") not in inv.seen_hosts

    # gateway_lookup strips trailing dots and stays tenant-scoped.
    hit_a = inv.gateway_lookup("tenant-a", "  App-01.Lab.Invalid... ")
    assert hit_a is not None
    assert hit_a["target_id"] == "app-01-a"
    assert hit_a["seen"] is True
    assert validate_ascii_identifier(hit_a["target_id"], "target_id") == "app-01-a"

    hit_b = inv.gateway_lookup("tenant-b", "app-01.lab.invalid.")
    assert hit_b is not None
    assert hit_b["target_id"] == "app-01-b"
    assert hit_b["seen"] is False

    # Homoglyphs, traversal, control chars, URL-encoded traversal -> OpsError.
    for bad_host in (
        "d\u044101.lab.invalid",
        "../../etc/passwd",
        "dc..01.lab.invalid",
        "%2e%2e/host",
        "host\x00.lab.invalid",
        "...",
    ):
        with pytest.raises(OpsError):
            inv.gateway_lookup("tenant-a", bad_host)

    assets = [
        {
            "tenant_id": "tenant-a",
            "hostname": "app-01.lab.invalid",
            "target_id": "app-01-a",
            "ip": "192.0.2.40",
        }
    ]
    obs_clean = [
        {
            "tenant_id": "tenant-a",
            "hostname": "app-01.lab.invalid.",
            "source": "sysmon",
        }
    ]
    obs_shadow = [
        {
            "tenant_id": "tenant-b",
            "hostname": "app-01.lab.invalid",
            "source": "zeek",
        }
    ]
    inv_path = _write_json(tmp_path / "inv.json", assets)
    obs_clean_path = _write_jsonl(tmp_path / "obs_clean.jsonl", obs_clean)
    obs_shadow_path = _write_jsonl(tmp_path / "obs_shadow.jsonl", obs_shadow)

    assert (
        inventory.main(
            ["--inventory", str(inv_path), "--observed", str(obs_clean_path)]
        )
        == EXIT_OK
    )
    assert (
        inventory.main(
            ["--inventory", str(inv_path), "--observed", str(obs_shadow_path)]
        )
        == EXIT_PROBLEM
    )
    assert (
        inventory.main(
            [
                "--inventory",
                str(inv_path),
                "--lookup-tenant",
                "tenant-a",
                "--lookup-host",
                "d\u044101.lab.invalid",
            ]
        )
        == EXIT_ERROR
    )


def test_patching_exact_sla_and_invalid_epss_fix(tmp_path: Path) -> None:
    """Audit Fix 3: exact max_age_days (no +7 grace) and reject bad EPSS with OpsError."""
    # Exact boundary: age_days == 14 ok, age_days == 14.1 and 15 overdue.
    ok_findings = [
        {
            "cve_id": "CVE-2026-0001",
            "host": "app-01.lab.invalid",
            "in_kev": False,
            "epss": 0.55,
            "age_days": 14,
        }
    ]
    ok_path = _write_json(tmp_path / "patch_ok.json", ok_findings)
    assert patching.main(["--input", str(ok_path), "--max-age-days", "14"]) == EXIT_OK

    overdue_findings = [
        {
            "cve_id": "CVE-2026-0002",
            "host": "app-01.lab.invalid",
            "in_kev": False,
            "epss": 0.55,
            "age_days": 14.1,
        }
    ]
    res_ov = patching.evaluate_patch_backlog(overdue_findings, max_age_days=14)
    assert res_ov["ok"] is False
    assert res_ov["exit_code"] == EXIT_PROBLEM
    assert res_ov["overdue_count"] == 1
    assert res_ov["overdue_items"][0]["days_overdue"] == 0.1

    ov_path = _write_json(tmp_path / "patch_ov.json", overdue_findings)
    assert patching.main(["--input", str(ov_path), "--max-age-days", "14"]) == (
        EXIT_PROBLEM
    )

    # Invalid EPSS must raise OpsError (exit 2), NEVER silently demote to P4.
    for bad_epss in (
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.01,
        1.01,
        True,
        "NaN",
        "Infinity",
        None,
    ):
        with pytest.raises(OpsError, match="epss"):
            patching.assign_priority(in_kev=False, epss=bad_epss)

    # JSON literal NaN parsed from disk must return exit 2.
    nan_path = tmp_path / "patch_nan.json"
    nan_path.write_text(
        '[{"cve_id": "CVE-2026-0099", "epss": NaN, "age_days": 1}]\n',
        encoding="utf-8",
    )
    assert patching.main(["--input", str(nan_path)]) == EXIT_ERROR


def test_timeline_merge_filter_and_exit_codes(tmp_path: Path) -> None:
    """Timeline merges multi-source UTC events, filters, renders MD, exits 0/1/2."""
    src_a = _write_jsonl(
        tmp_path / "sysmon.jsonl",
        [
            {
                "timestamp": "2026-12-23T04:05:00Z",
                "source": "sysmon",
                "event_type": "process_create",
                "host": "ws-01.lab.invalid",
                "actor": "192.0.2.50",
                "summary": "Launched defensive collector",
            }
        ],
    )
    src_b = _write_jsonl(
        tmp_path / "zeek.jsonl",
        [
            {
                "timestamp": "2026-12-23T04:01:00Z",
                "source": "zeek",
                "event_type": "dns",
                "host": "ws-01.lab.invalid",
                "target": "203.0.113.53",
                "summary": "Resolved canary-01.lab.invalid",
            }
        ],
    )
    md_out = tmp_path / "timeline.md"
    assert (
        timeline.main(
            [
                "--inputs",
                str(src_a),
                str(src_b),
                "--entity",
                "ws-01.lab.invalid",
                "--format",
                "markdown",
                "--output",
                str(md_out),
            ]
        )
        == EXIT_OK
    )
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.index("2026-12-23T04:01:00.000Z") < md_text.index(
        "2026-12-23T04:05:00.000Z"
    )

    # Filter matching nothing -> exit 1.
    assert (
        timeline.main(
            [
                "--inputs",
                str(src_a),
                "--entity",
                "nonexistent-host.lab.invalid",
            ]
        )
        == EXIT_PROBLEM
    )

    # Missing input -> exit 2.
    assert timeline.main(["--inputs", str(tmp_path / "missing.jsonl")]) == EXIT_ERROR
