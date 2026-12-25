"""Offline tests for Step 6b formal Z3 control-plane policy verifier.

PROTOTYPE / LAB — verifies constants alignment with `gateway/policy_check.py`
and `DurableGateway`, 5/5 non-vacuity reachability scenarios, 8/8 theorem proofs
(`UNSAT`), 8/8 mutation kills (`SAT` with concrete counterexamples), fine-grained
sub-condition checks, and CLI `--json` execution.
"""

from __future__ import annotations

import inspect
import json
import subprocess
import sys
from pathlib import Path

import pytest
import z3

from gateway.durable_gateway import DurableGateway
from gateway.policy_check import (
    DECEPTION_ACTION,
    DEFAULT_SIG_ALG,
    POLICY_DECISIONS,
    POLICY_VERSION,
    PROTECTED_ASSET_CLASSES,
)
from scripts import verify_policy_z3 as z3v

_REPO_ROOT = Path(__file__).resolve().parents[1]


def test_constants_aligned_with_gateway_policy_and_defaults() -> None:
    sig = inspect.signature(DurableGateway.__init__)
    assert z3v.STANDARD_HOURLY_CAP == sig.parameters["auto_cap_per_hour"].default == 5
    assert (
        z3v.CRITICAL_RESERVE_ADDON
        == sig.parameters["approved_cap_per_hour"].default
        == 3
    )
    assert z3v.CRITICAL_HOURLY_CAP == 8
    assert z3v.MAX_LEASE_AGE_SEC == sig.parameters["lease_seconds"].default == 60
    assert z3v.REQUIRED_QUORUM_SIGNERS == 2
    assert set(z3v.DECISION_NAMES.values()) == POLICY_DECISIONS
    assert "ot_ics" in PROTECTED_ASSET_CLASSES
    assert DECEPTION_ACTION == "DECEPTION_REDIRECT"
    assert DEFAULT_SIG_ALG == "ed25519"
    assert POLICY_VERSION == "v10.3.0"


def test_model_non_vacuous_all_five_operational_scenarios_reachable() -> None:
    nv = z3v.verify_model_non_vacuous()
    assert nv["all_reachable"] is True
    assert nv["reachable_count"] == 5
    assert nv["total_scenarios"] == 5
    names = {s["scenario"] for s in nv["scenarios"]}
    assert names == {
        "auto_approved_exec",
        "ot_ics_quorum_approved_exec",
        "critical_reserve_8th_exec",
        "isolated_deception_exec",
        "cap_free_rollback_above_8_exec",
    }
    assert all(s["z3_status"] == "sat" and s["reachable"] for s in nv["scenarios"])


@pytest.mark.parametrize(
    "spec",
    z3v.THEOREM_SPECS,
    ids=[spec.theorem_id for spec in z3v.THEOREM_SPECS],
)
def test_all_eight_theorems_proved_unsat(spec: z3v.TheoremSpec) -> None:
    result = z3v.check_theorem(spec)
    assert result["z3_status"] == "unsat"
    assert result["proved"] is True
    assert result["counterexample"] is None


def test_all_eight_mutations_killed_with_targeted_counterexamples() -> None:
    mutations = z3v.run_mutation_self_check()
    assert len(mutations) == 8
    by_id = {m["theorem_id"]: m for m in mutations}

    for tid, mut in by_id.items():
        assert mut["z3_status"] == "sat", f"Mutation {tid} did not return SAT"
        assert mut["killed"] is True
        assert isinstance(mut["counterexample"], dict)

    # Verify each counterexample genuinely violates its corresponding theorem.
    c1 = by_id["T1"]["counterexample"]
    assert c1["kill_switch_active"] is True
    assert c1["approved_containment"] is True or c1["auto_approved"] is True

    c2 = by_id["T2"]["counterexample"]
    assert c2["asset_is_ot_ics"] is True
    assert c2["is_containment"] is True
    assert c2["auto_approved"] is True or (
        c2["approved_containment"] is False
        and c2["decision"] == z3v.DECISION_ALLOW
    )

    c3 = by_id["T3"]["counterexample"]
    assert c3["approved_containment"] is True
    assert c3["valid_distinct_ed25519_signers"] < z3v.REQUIRED_QUORUM_SIGNERS

    c4 = by_id["T4"]["counterexample"]
    assert c4["containment_admitted"] is True
    cap = (
        z3v.CRITICAL_HOURLY_CAP
        if c4["is_critical_tier"]
        else z3v.STANDARD_HOURLY_CAP
    )
    assert c4["next_hourly_count"] > cap

    c5 = by_id["T5"]["counterexample"]
    assert c5["is_rollback_order"] is True
    assert c5["rollback_sig_valid"] is True
    assert c5["nonce_reused"] is False
    assert c5["hourly_count"] >= z3v.CRITICAL_HOURLY_CAP
    assert c5["rollback_permitted"] is False

    c6 = by_id["T6"]["counterexample"]
    assert c6["auto_approved"] is True
    assert any(
        c6[flag]
        for flag in (
            "l1b_flagged",
            "l1_l2_disagree",
            "claim_verifier_failed",
            "invariance_veto",
            "invariance_budget_saturated",
        )
    )

    c7 = by_id["T7"]["counterexample"]
    assert c7["deception_permitted"] is True
    assert not (c7["deception_egress_blocked"] and c7["deception_zero_real_data"])

    c8 = by_id["T8"]["counterexample"]
    assert c8["executable"] is True
    assert c8["lease_age_sec"] > z3v.MAX_LEASE_AGE_SEC or c8["nonce_reused"] is True


@pytest.mark.parametrize(
    "flag_name",
    [
        "l1b_flagged",
        "l1_l2_disagree",
        "claim_verifier_failed",
        "invariance_veto",
        "invariance_budget_saturated",
    ],
)
def test_t6_each_ai_verifier_flag_individually_blocks_auto_approval(
    flag_name: str,
) -> None:
    v = z3v.make_policy_vars()
    solver = z3.Solver()
    solver.add(z3v.build_policy_constraints(v))
    solver.add(getattr(v, flag_name) == z3.BoolVal(True))
    solver.add(v.auto_approved == z3.BoolVal(True))
    assert solver.check() == z3.unsat


def test_t4_and_t8_subconditions_individually_unsat() -> None:
    # T4: standard cap <= 5 and critical cap <= 8 separately.
    for is_critical, cap in ((False, 5), (True, 8)):
        v = z3v.make_policy_vars()
        solver = z3.Solver()
        solver.add(z3v.build_policy_constraints(v))
        solver.add(v.is_critical_tier == z3.BoolVal(is_critical))
        solver.add(v.containment_admitted == z3.BoolVal(True))
        solver.add(v.next_hourly_count > cap)
        assert solver.check() == z3.unsat

    # T8: expired lease (> 60s) and reused nonce separately.
    for bad_cond in (
        lambda v: v.lease_age_sec > 60,
        lambda v: v.nonce_reused == z3.BoolVal(True),
    ):
        v = z3v.make_policy_vars()
        solver = z3.Solver()
        solver.add(z3v.build_policy_constraints(v))
        solver.add(bad_cond(v))
        solver.add(v.executable == z3.BoolVal(True))
        assert solver.check() == z3.unsat


def test_unknown_disabled_rule_rejected() -> None:
    v = z3v.make_policy_vars()
    with pytest.raises(ValueError, match="Unknown rule ID"):
        z3v.build_policy_constraints(v, disabled_rules=frozenset({"nonexistent_rule"}))


def test_full_verification_main_and_subprocess_cli(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = z3v.run_full_verification()
    assert report["schema"] == "policy_z3_verification_v1"
    assert report["passed"] is True
    assert report["theorems_proved"] == 8
    assert report["theorems_total"] == 8
    assert report["mutations_killed"] == 8
    assert report["mutations_total"] == 8
    assert report["z3_version"] == z3.get_version_string()

    rc = z3v.main(["--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["passed"] is True
    assert parsed["mutations_killed"] == 8

    proc = subprocess.run(
        [sys.executable, "-B", "scripts/verify_policy_z3.py", "--json"],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    sub_report = json.loads(proc.stdout)
    assert sub_report["passed"] is True
    assert sub_report["theorems_proved"] == 8
    assert sub_report["mutations_killed"] == 8
