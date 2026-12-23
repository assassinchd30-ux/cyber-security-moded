"""Tests for Milestone 8 hardened gateway, stateful red team, races & loop."""

from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from evals.gateway_redteam import (
    DEFAULT_PLANTED_HOLES,
    run_campaigns,
    run_selftest,
    shrink,
)
from evals.self_hardening_loop import (
    DEFAULT_GATEWAY_MUTATIONS,
    _stage_races,
    export_finding_to_quarantine,
    run_self_hardening_loop,
)
from gateway.durable_gateway import (
    DurableGateway,
    GatewayValidationError,
    canonical_evidence_sha256,
    generate_ed25519_keypair,
    sign_bytes,
)
from gateway.rev_c_controls import AnalystQueue, QuarantineQueue


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gateway_deep_json_recursion_error_refused_cleanly(tmp_path: Path) -> None:
    col_priv, col_pub = generate_ed25519_keypair()
    aq = AnalystQueue(storage_path=tmp_path / "aq.jsonl")
    qq = QuarantineQueue(storage_path=tmp_path / "qq.jsonl")
    payloads = [
        ("arr_3000", b"[" * 3000),
        ("obj_3000", b"{" * 3000),
        ("bal_600", b"[" * 600 + b"]" * 600),
    ]
    for _label, payload in payloads:
        with pytest.raises(GatewayValidationError, match="nesting depth"):
            canonical_evidence_sha256(payload)

    with DurableGateway(
        tmp_path / "gw.db", analyst_queue=aq, quarantine_queue=qq
    ) as gw:
        gw.register_collector("collector-01", col_pub)
        for idx, (label, payload) in enumerate(payloads):
            sig = sign_bytes(col_priv, payload)
            with pytest.raises(GatewayValidationError, match="nesting depth"):
                gw.submit_evidence_and_propose(
                    order_id=f"deep-{label}-{idx}",
                    collector_id="collector-01",
                    raw_evidence=payload,
                    signature_hex=sig,
                    target_id="host-01",
                    tenant_id="tenant-lab",
                    action="isolate-host",
                    mode="auto",
                    required_approvals=0,
                    now_ts=1000 + idx,
                )
    assert len(aq) == len(payloads)


def test_gateway_redteam_clean_executes_nonzero_and_catches_planted_hole() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    redteam_src = (repo_root / "evals" / "gateway_redteam.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(redteam_src)
    assert not any(
        isinstance(node, ast.Attribute) and node.attr == "public_bytes_raw"
        for node in ast.walk(tree)
    )

    live_gw = repo_root / "gateway" / "durable_gateway.py"
    sha_before = _sha256(live_gw)

    clean = run_campaigns(num_campaigns=25, seed=42)
    assert clean["passed"] is True
    assert clean["executed"] > 0
    assert clean["refused"] > 0
    assert clean["violations"] == []

    # Verify delta-debugging shrink() minimizes a failing step list.
    trace = [
        {"op": "noop", "i": 0},
        {"op": "noop", "i": 1},
        {"op": "boom", "i": 2},
        {"op": "noop", "i": 3},
        {"op": "noop", "i": 4},
    ]
    shrunk = shrink(trace, lambda steps: any(s.get("op") == "boom" for s in steps))
    assert shrunk == [{"op": "boom", "i": 2}]

    # Verify planted hole is caught on an isolated temp copy without editing live repo.
    bool_hole = next(
        h for h in DEFAULT_PLANTED_HOLES if h.hole_id == "disable_bool_as_int_guard"
    )
    selftest = run_selftest(
        repo_root=repo_root,
        holes=(bool_hole,),
        seed=42,
        num_campaigns=10,
    )
    assert selftest["passed"] is True
    assert selftest["caught_count"] == 1
    assert selftest["missed"] == []
    assert selftest["live_repo_unmodified"] is True
    assert _sha256(live_gw) == sha_before


def test_concurrency_races_stage_enforces_caps_nonces_and_lock_free_executor(
    tmp_path: Path,
) -> None:
    qq = QuarantineQueue(storage_path=tmp_path / "qq_races.jsonl")
    report = _stage_races(qq)
    assert report["passed"] is True, f"Race failures: {report['failures']}"
    assert report["failure_count"] == 0
    assert report["stats"]["same_lease"] == {"ok": 1, "refused": 1}
    assert report["stats"]["auto_cap"] == {"ok": 4, "refused": 3}
    assert report["stats"]["approved_cap"] == {"ok": 3, "refused": 3}
    assert report["stats"]["replay_and_dup_approver"] == {
        "replay_ok": 1,
        "dup_app_ok": 1,
    }
    assert report["stats"]["lock_free_executor_ok"] is True
    assert report["stats"]["integrity_check"] == "ok"
    assert report["stats"]["ledger_rows"] == report["stats"]["distinct_orders"]
    assert report["stats"]["ledger_rows"] == report["stats"]["distinct_nonces"]
    assert len(qq) == 0


def test_self_hardening_loop_quick_passes_and_routes_synthetic_finding_to_quarantine(
    tmp_path: Path,
) -> None:
    qq_clean = QuarantineQueue(storage_path=tmp_path / "qq_clean.jsonl")
    report = run_self_hardening_loop(
        seed=42,
        sequences=20,
        fuzz_cases=30,
        mutations=DEFAULT_GATEWAY_MUTATIONS[:2],
        quarantine_queue=qq_clean,
    )
    assert report["schema"] == "self_hardening_report_v1"
    assert report["passed"] is True
    assert set(report["stages"]) == {
        "unit_tests",
        "sequences",
        "inputs",
        "races",
        "parsers",
        "mutation",
    }
    assert all(st["passed"] for st in report["stages"].values())
    assert report["stages"]["sequences"]["executed"] > 0
    assert report["stages"]["mutation"]["caught_count"] == 2
    assert report["stages"]["mutation"]["live_repo_unmodified"] is True
    assert report["quarantine_queue_count"] == 0
    assert len(qq_clean) == 0

    # Verify synthetic injected finding routes tainted & sanitized into QuarantineQueue.
    qq_path = tmp_path / "qq_tainted.jsonl"
    qq_tainted = QuarantineQueue(storage_path=qq_path)
    export_finding_to_quarantine(
        qq_tainted,
        stage="inputs",
        finding_kind="input_fuzz_bypass",
        target="gateway/durable_gateway.py",
        details={
            "sample": "d\u044101",
            "api_key": "synthetic-secret-must-be-dropped",
        },
        reason="Synthetic injected finding test",
    )
    assert len(qq_tainted) == 1
    reloaded = QuarantineQueue(storage_path=qq_path).list_items(category="failed_run")
    assert len(reloaded) == 1
    payload = reloaded[0]["payload"]
    assert payload["tainted"] is True
    assert payload["sanitized"] is True
    assert payload["redacted"] is True
    assert "api_key" not in payload["details"]
    assert "synthetic-secret-must-be-dropped" not in str(payload)


def test_self_hardening_and_redteam_cli_zero_runpy_warning() -> None:
    for mod in ("evals.self_hardening_loop", "evals.gateway_redteam"):
        proc = subprocess.run(
            [sys.executable, "-m", mod, "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert "RuntimeWarning" not in proc.stderr
