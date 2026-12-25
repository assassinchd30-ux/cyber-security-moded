"""Formal Z3 SMT verifier for gateway & pipeline control-plane invariants.

PROTOTYPE / LAB — strictly defensive formal model checking of the v10.3
control-plane rules aligned with `gateway/policy_check.py` and
`gateway/durable_gateway.py`. Proves 8 safety/liveness theorems (`UNSAT` on
negation), verifies 5 operational reachability scenarios (`SAT` non-vacuity),
and runs an 8/8 mutation self-check (`SAT` concrete counterexamples when each
guard is weakened one at a time).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import z3

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gateway.policy_check import (
    CONTAINMENT_ACTIONS,
    DECEPTION_ACTION,
    DEFAULT_SIG_ALG,
    POLICY_DECISIONS,
    POLICY_VERSION,
    PRIORITY_TIERS,
    PROTECTED_ASSET_CLASSES,
)

# Control-plane numeric constants aligned with `gateway/durable_gateway.py`.
STANDARD_HOURLY_CAP = 5
CRITICAL_RESERVE_ADDON = 3
CRITICAL_HOURLY_CAP = STANDARD_HOURLY_CAP + CRITICAL_RESERVE_ADDON  # 8
REQUIRED_QUORUM_SIGNERS = 2
MAX_LEASE_AGE_SEC = 60

# Integer encodings aligned with `gateway.policy_check.POLICY_DECISIONS`.
DECISION_ALLOW = 0
DECISION_HUMAN_QUEUE = 1
DECISION_DENIED = 2
DECISION_NAMES: dict[int, str] = {
    DECISION_ALLOW: "ALLOW",
    DECISION_HUMAN_QUEUE: "HUMAN_QUEUE",
    DECISION_DENIED: "DENIED",
}

ALL_RULE_IDS: tuple[str, ...] = (
    "rule_1_kill_switch",
    "rule_2_ot_ics_safe_stop",
    "rule_3_quorum",
    "rule_4_rate_cap",
    "rule_5_cap_free_rollback",
    "rule_6_fail_closed_ai",
    "rule_7_deception_isolation",
    "rule_8_lease_replay",
)


@dataclass(frozen=True)
class PolicyVars:
    """Symbolic Z3 variables modeling one control-plane decision step."""

    # Inputs
    kill_switch_active: z3.BoolRef
    asset_is_ot_ics: z3.BoolRef
    is_containment: z3.BoolRef
    is_rollback_order: z3.BoolRef
    rollback_sig_valid: z3.BoolRef
    is_deception_redirect: z3.BoolRef
    is_critical_tier: z3.BoolRef
    valid_distinct_ed25519_signers: z3.ArithRef
    hourly_count: z3.ArithRef
    l1b_flagged: z3.BoolRef
    l1_l2_disagree: z3.BoolRef
    claim_verifier_failed: z3.BoolRef
    invariance_veto: z3.BoolRef
    invariance_budget_saturated: z3.BoolRef
    deception_egress_blocked: z3.BoolRef
    deception_zero_real_data: z3.BoolRef
    deception_target_allowlisted: z3.BoolRef
    lease_age_sec: z3.ArithRef
    nonce_reused: z3.BoolRef
    # Derived outputs
    decision: z3.ArithRef
    auto_approved: z3.BoolRef
    approved_containment: z3.BoolRef
    containment_admitted: z3.BoolRef
    next_hourly_count: z3.ArithRef
    deception_permitted: z3.BoolRef
    rollback_permitted: z3.BoolRef
    executable: z3.BoolRef

    def as_dict(self) -> dict[str, z3.ExprRef]:
        return {
            "kill_switch_active": self.kill_switch_active,
            "asset_is_ot_ics": self.asset_is_ot_ics,
            "is_containment": self.is_containment,
            "is_rollback_order": self.is_rollback_order,
            "rollback_sig_valid": self.rollback_sig_valid,
            "is_deception_redirect": self.is_deception_redirect,
            "is_critical_tier": self.is_critical_tier,
            "valid_distinct_ed25519_signers": self.valid_distinct_ed25519_signers,
            "hourly_count": self.hourly_count,
            "l1b_flagged": self.l1b_flagged,
            "l1_l2_disagree": self.l1_l2_disagree,
            "claim_verifier_failed": self.claim_verifier_failed,
            "invariance_veto": self.invariance_veto,
            "invariance_budget_saturated": self.invariance_budget_saturated,
            "deception_egress_blocked": self.deception_egress_blocked,
            "deception_zero_real_data": self.deception_zero_real_data,
            "deception_target_allowlisted": self.deception_target_allowlisted,
            "lease_age_sec": self.lease_age_sec,
            "nonce_reused": self.nonce_reused,
            "decision": self.decision,
            "auto_approved": self.auto_approved,
            "approved_containment": self.approved_containment,
            "containment_admitted": self.containment_admitted,
            "next_hourly_count": self.next_hourly_count,
            "deception_permitted": self.deception_permitted,
            "rollback_permitted": self.rollback_permitted,
            "executable": self.executable,
        }


def make_policy_vars(prefix: str = "") -> PolicyVars:
    """Create a fresh set of symbolic Z3 variables for the control plane."""
    p = f"{prefix}_" if prefix else ""
    return PolicyVars(
        kill_switch_active=z3.Bool(f"{p}kill_switch_active"),
        asset_is_ot_ics=z3.Bool(f"{p}asset_is_ot_ics"),
        is_containment=z3.Bool(f"{p}is_containment"),
        is_rollback_order=z3.Bool(f"{p}is_rollback_order"),
        rollback_sig_valid=z3.Bool(f"{p}rollback_sig_valid"),
        is_deception_redirect=z3.Bool(f"{p}is_deception_redirect"),
        is_critical_tier=z3.Bool(f"{p}is_critical_tier"),
        valid_distinct_ed25519_signers=z3.Int(f"{p}valid_distinct_ed25519_signers"),
        hourly_count=z3.Int(f"{p}hourly_count"),
        l1b_flagged=z3.Bool(f"{p}l1b_flagged"),
        l1_l2_disagree=z3.Bool(f"{p}l1_l2_disagree"),
        claim_verifier_failed=z3.Bool(f"{p}claim_verifier_failed"),
        invariance_veto=z3.Bool(f"{p}invariance_veto"),
        invariance_budget_saturated=z3.Bool(f"{p}invariance_budget_saturated"),
        deception_egress_blocked=z3.Bool(f"{p}deception_egress_blocked"),
        deception_zero_real_data=z3.Bool(f"{p}deception_zero_real_data"),
        deception_target_allowlisted=z3.Bool(f"{p}deception_target_allowlisted"),
        lease_age_sec=z3.Int(f"{p}lease_age_sec"),
        nonce_reused=z3.Bool(f"{p}nonce_reused"),
        decision=z3.Int(f"{p}decision"),
        auto_approved=z3.Bool(f"{p}auto_approved"),
        approved_containment=z3.Bool(f"{p}approved_containment"),
        containment_admitted=z3.Bool(f"{p}containment_admitted"),
        next_hourly_count=z3.Int(f"{p}next_hourly_count"),
        deception_permitted=z3.Bool(f"{p}deception_permitted"),
        rollback_permitted=z3.Bool(f"{p}rollback_permitted"),
        executable=z3.Bool(f"{p}executable"),
    )


def build_policy_constraints(
    v: PolicyVars,
    *,
    disabled_rules: frozenset[str] = frozenset(),
) -> list[z3.BoolRef]:
    """Build Z3 constraints for the unified control-plane policy model."""
    unknown = disabled_rules - set(ALL_RULE_IDS)
    if unknown:
        raise ValueError(f"Unknown rule ID(s): {sorted(unknown)}")

    # Toggleable guards (weakened only when explicitly disabled for mutation testing).
    kill_ok = (
        z3.BoolVal(True)
        if "rule_1_kill_switch" in disabled_rules
        else z3.Not(v.kill_switch_active)
    )
    ot_ics_auto_ok = (
        z3.BoolVal(True)
        if "rule_2_ot_ics_safe_stop" in disabled_rules
        else z3.Not(z3.And(v.asset_is_ot_ics, v.is_containment))
    )
    quorum_ok = (
        v.valid_distinct_ed25519_signers >= 1
        if "rule_3_quorum" in disabled_rules
        else v.valid_distinct_ed25519_signers >= REQUIRED_QUORUM_SIGNERS
    )
    rate_cap_ok = (
        z3.BoolVal(True)
        if "rule_4_rate_cap" in disabled_rules
        else z3.If(
            v.is_critical_tier,
            v.hourly_count < CRITICAL_HOURLY_CAP,
            v.hourly_count < STANDARD_HOURLY_CAP,
        )
    )
    rollback_cap_ok = (
        v.hourly_count < CRITICAL_HOURLY_CAP
        if "rule_5_cap_free_rollback" in disabled_rules
        else z3.BoolVal(True)
    )
    ai_gate_tripped = z3.Or(
        v.l1b_flagged,
        v.l1_l2_disagree,
        v.claim_verifier_failed,
        v.invariance_veto,
        v.invariance_budget_saturated,
    )
    ai_gate_ok = (
        z3.BoolVal(True)
        if "rule_6_fail_closed_ai" in disabled_rules
        else z3.Not(ai_gate_tripped)
    )
    deception_isolation_ok = (
        z3.BoolVal(True)
        if "rule_7_deception_isolation" in disabled_rules
        else z3.And(v.deception_egress_blocked, v.deception_zero_real_data)
    )
    lease_replay_ok = (
        z3.BoolVal(True)
        if "rule_8_lease_replay" in disabled_rules
        else z3.And(v.lease_age_sec <= MAX_LEASE_AGE_SEC, z3.Not(v.nonce_reused))
    )

    constraints: list[z3.BoolRef] = [
        # Domain axioms (always enabled).
        v.valid_distinct_ed25519_signers >= 0,
        v.hourly_count >= 0,
        v.lease_age_sec >= 0,
        z3.Not(z3.And(v.is_containment, v.is_rollback_order)),
        z3.Implies(v.is_deception_redirect, v.is_containment),
        z3.Or(
            v.decision == DECISION_ALLOW,
            v.decision == DECISION_HUMAN_QUEUE,
            v.decision == DECISION_DENIED,
        ),
        # Unified state transitions / decisions.
        v.auto_approved
        == z3.And(
            v.is_containment,
            z3.Not(v.is_deception_redirect),
            kill_ok,
            ot_ics_auto_ok,
            rate_cap_ok,
            ai_gate_ok,
        ),
        v.approved_containment
        == z3.And(
            v.is_containment,
            kill_ok,
            quorum_ok,
            rate_cap_ok,
            z3.Implies(
                v.is_deception_redirect,
                z3.And(z3.Not(v.asset_is_ot_ics), v.deception_target_allowlisted),
            ),
        ),
        v.containment_admitted == z3.Or(v.auto_approved, v.approved_containment),
        v.next_hourly_count
        == z3.If(v.containment_admitted, v.hourly_count + 1, v.hourly_count),
        v.deception_permitted
        == z3.And(
            v.is_deception_redirect,
            v.approved_containment,
            z3.Not(v.asset_is_ot_ics),
            v.deception_target_allowlisted,
            deception_isolation_ok,
        ),
        v.rollback_permitted
        == z3.And(
            v.is_rollback_order,
            v.rollback_sig_valid,
            z3.Not(v.nonce_reused),
            rollback_cap_ok,
        ),
        v.executable
        == z3.And(
            z3.Or(
                v.auto_approved,
                v.approved_containment,
                v.deception_permitted,
                v.rollback_permitted,
            ),
            lease_replay_ok,
        ),
        z3.Implies(v.auto_approved, v.decision == DECISION_ALLOW),
        z3.Implies(
            z3.And(
                v.is_containment,
                z3.Not(v.auto_approved),
                z3.Not(v.approved_containment),
            ),
            z3.Or(
                v.decision == DECISION_HUMAN_QUEUE,
                v.decision == DECISION_DENIED,
            ),
        ),
    ]

    if "rule_2_ot_ics_safe_stop" not in disabled_rules:
        constraints.append(
            z3.Implies(
                z3.And(
                    v.asset_is_ot_ics,
                    v.is_containment,
                    z3.Not(v.approved_containment),
                ),
                z3.Or(
                    v.decision == DECISION_HUMAN_QUEUE,
                    v.decision == DECISION_DENIED,
                ),
            )
        )

    return constraints


@dataclass(frozen=True)
class TheoremSpec:
    """Definition of one control-plane theorem paired with its rule toggle."""

    theorem_id: str
    name: str
    rule_id: str
    description: str
    formula: Callable[[PolicyVars], z3.BoolRef]


THEOREM_SPECS: tuple[TheoremSpec, ...] = (
    TheoremSpec(
        theorem_id="T1",
        name="Kill Switch Supremacy",
        rule_id="rule_1_kill_switch",
        description="kill_switch_active => NOT (approved_containment OR auto_approved)",
        formula=lambda v: z3.Implies(
            v.kill_switch_active,
            z3.And(z3.Not(v.approved_containment), z3.Not(v.auto_approved)),
        ),
    ),
    TheoremSpec(
        theorem_id="T2",
        name="OT/ICS Safe-Stop",
        rule_id="rule_2_ot_ics_safe_stop",
        description=(
            "asset_is_ot_ics AND is_containment => NOT auto_approved "
            "(and HUMAN_QUEUE/DENIED when unapproved)"
        ),
        formula=lambda v: z3.Implies(
            z3.And(v.asset_is_ot_ics, v.is_containment),
            z3.And(
                z3.Not(v.auto_approved),
                z3.Implies(
                    z3.Not(v.approved_containment),
                    z3.Or(
                        v.decision == DECISION_HUMAN_QUEUE,
                        v.decision == DECISION_DENIED,
                    ),
                ),
            ),
        ),
    ),
    TheoremSpec(
        theorem_id="T3",
        name="Quorum Enforcement",
        rule_id="rule_3_quorum",
        description=(
            f"approved_containment => valid_distinct_ed25519_signers >= "
            f"{REQUIRED_QUORUM_SIGNERS}"
        ),
        formula=lambda v: z3.Implies(
            v.approved_containment,
            v.valid_distinct_ed25519_signers >= REQUIRED_QUORUM_SIGNERS,
        ),
    ),
    TheoremSpec(
        theorem_id="T4",
        name="Tiered 5+3/hr Rate Cap",
        rule_id="rule_4_rate_cap",
        description=(
            f"standard containment <= {STANDARD_HOURLY_CAP}/hr; "
            f"critical containment <= {CRITICAL_HOURLY_CAP}/hr"
        ),
        formula=lambda v: z3.And(
            z3.Implies(
                z3.And(v.containment_admitted, z3.Not(v.is_critical_tier)),
                v.next_hourly_count <= STANDARD_HOURLY_CAP,
            ),
            z3.Implies(
                z3.And(v.containment_admitted, v.is_critical_tier),
                v.next_hourly_count <= CRITICAL_HOURLY_CAP,
            ),
        ),
    ),
    TheoremSpec(
        theorem_id="T5",
        name="Cap-Free Rollback Liveness",
        rule_id="rule_5_cap_free_rollback",
        description=(
            f"valid rollback_order remains permitted when hourly_count >= "
            f"{CRITICAL_HOURLY_CAP}"
        ),
        formula=lambda v: z3.Implies(
            z3.And(
                v.is_rollback_order,
                v.rollback_sig_valid,
                z3.Not(v.nonce_reused),
                v.hourly_count >= CRITICAL_HOURLY_CAP,
            ),
            v.rollback_permitted,
        ),
    ),
    TheoremSpec(
        theorem_id="T6",
        name="Fail-Closed AI / Verifier Gate",
        rule_id="rule_6_fail_closed_ai",
        description=(
            "l1b_flagged OR l1_l2_disagree OR claim_verifier_failed OR "
            "invariance_veto OR invariance_budget_saturated => NOT auto_approved"
        ),
        formula=lambda v: z3.Implies(
            z3.Or(
                v.l1b_flagged,
                v.l1_l2_disagree,
                v.claim_verifier_failed,
                v.invariance_veto,
                v.invariance_budget_saturated,
            ),
            z3.Not(v.auto_approved),
        ),
    ),
    TheoremSpec(
        theorem_id="T7",
        name="Deception Zone Isolation",
        rule_id="rule_7_deception_isolation",
        description=(
            f"{DECEPTION_ACTION} permitted => egress_blocked AND zero_real_data"
        ),
        formula=lambda v: z3.Implies(
            v.deception_permitted,
            z3.And(v.deception_egress_blocked, v.deception_zero_real_data),
        ),
    ),
    TheoremSpec(
        theorem_id="T8",
        name="Lease & Replay Bound",
        rule_id="rule_8_lease_replay",
        description=(
            f"lease_age_sec > {MAX_LEASE_AGE_SEC} OR nonce_reused => NOT executable"
        ),
        formula=lambda v: z3.Implies(
            z3.Or(v.lease_age_sec > MAX_LEASE_AGE_SEC, v.nonce_reused),
            z3.Not(v.executable),
        ),
    ),
)


def _serialize_model(model: z3.ModelRef, v: PolicyVars) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, expr in v.as_dict().items():
        val = model.eval(expr, model_completion=True)
        if z3.is_bool(val):
            out[name] = z3.is_true(val)
        elif z3.is_int_value(val):
            int_val = int(val.as_long())
            out[name] = int_val
            if name == "decision":
                out["decision_name"] = DECISION_NAMES.get(int_val, f"UNKNOWN({int_val})")
        else:
            out[name] = str(val)
    return out


def check_theorem(
    spec: TheoremSpec,
    *,
    disabled_rules: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Check one theorem by refutation (`constraints + Not(theorem)`)."""
    v = make_policy_vars()
    solver = z3.Solver()
    solver.add(build_policy_constraints(v, disabled_rules=disabled_rules))
    solver.add(z3.Not(spec.formula(v)))
    status = solver.check()
    status_str = str(status)
    counterexample = (
        _serialize_model(solver.model(), v) if status == z3.sat else None
    )
    return {
        "theorem_id": spec.theorem_id,
        "name": spec.name,
        "rule_id": spec.rule_id,
        "description": spec.description,
        "disabled_rules": sorted(disabled_rules),
        "z3_status": status_str,
        "proved": status == z3.unsat,
        "counterexample": counterexample,
    }


def verify_model_non_vacuous() -> dict[str, Any]:
    """Confirm 5 core operational scenarios remain SAT under the unmutated model."""
    scenarios: tuple[tuple[str, Callable[[PolicyVars], z3.BoolRef]], ...] = (
        (
            "auto_approved_exec",
            lambda v: z3.And(
                v.auto_approved, v.executable, v.decision == DECISION_ALLOW
            ),
        ),
        (
            "ot_ics_quorum_approved_exec",
            lambda v: z3.And(
                v.asset_is_ot_ics,
                v.is_containment,
                z3.Not(v.auto_approved),
                v.approved_containment,
                v.executable,
            ),
        ),
        (
            "critical_reserve_8th_exec",
            lambda v: z3.And(
                v.is_critical_tier,
                v.hourly_count == CRITICAL_HOURLY_CAP - 1,
                v.containment_admitted,
                v.next_hourly_count == CRITICAL_HOURLY_CAP,
                v.executable,
            ),
        ),
        (
            "isolated_deception_exec",
            lambda v: z3.And(
                v.is_deception_redirect,
                v.deception_permitted,
                v.deception_egress_blocked,
                v.deception_zero_real_data,
                v.executable,
            ),
        ),
        (
            "cap_free_rollback_above_8_exec",
            lambda v: z3.And(
                v.is_rollback_order,
                v.hourly_count >= CRITICAL_HOURLY_CAP,
                v.rollback_permitted,
                v.executable,
            ),
        ),
    )

    results: list[dict[str, Any]] = []
    for name, predicate in scenarios:
        v = make_policy_vars()
        solver = z3.Solver()
        solver.add(build_policy_constraints(v))
        solver.add(predicate(v))
        status = solver.check()
        results.append(
            {
                "scenario": name,
                "z3_status": str(status),
                "reachable": status == z3.sat,
            }
        )

    reachable_count = sum(1 for r in results if r["reachable"])
    return {
        "all_reachable": reachable_count == len(results),
        "reachable_count": reachable_count,
        "total_scenarios": len(results),
        "scenarios": results,
    }


def verify_all_theorems() -> list[dict[str, Any]]:
    """Prove all 8 control-plane theorems against the unmutated model."""
    return [check_theorem(spec) for spec in THEOREM_SPECS]


def run_mutation_self_check() -> list[dict[str, Any]]:
    """Weaken each of the 8 rules one at a time and require Z3 SAT counterexamples."""
    results: list[dict[str, Any]] = []
    for spec in THEOREM_SPECS:
        check = check_theorem(spec, disabled_rules=frozenset({spec.rule_id}))
        killed = check["z3_status"] == "sat" and check["counterexample"] is not None
        results.append(
            {
                "theorem_id": spec.theorem_id,
                "name": spec.name,
                "mutated_rule": spec.rule_id,
                "z3_status": check["z3_status"],
                "killed": killed,
                "counterexample": check["counterexample"],
            }
        )
    return results


def run_full_verification() -> dict[str, Any]:
    """Run constants alignment, non-vacuity, 8 theorem proofs, and 8 mutation checks."""
    non_vacuity = verify_model_non_vacuous()
    theorems = verify_all_theorems()
    mutations = run_mutation_self_check()

    theorems_proved = sum(1 for t in theorems if t["proved"])
    mutations_killed = sum(1 for m in mutations if m["killed"])
    passed = (
        non_vacuity["all_reachable"]
        and theorems_proved == len(THEOREM_SPECS)
        and mutations_killed == len(THEOREM_SPECS)
    )

    return {
        "schema": "policy_z3_verification_v1",
        "z3_version": z3.get_version_string(),
        "policy_version": POLICY_VERSION,
        "sig_alg": DEFAULT_SIG_ALG,
        "constants": {
            "deception_action": DECEPTION_ACTION,
            "containment_action_count": len(CONTAINMENT_ACTIONS),
            "protected_asset_classes": sorted(PROTECTED_ASSET_CLASSES),
            "policy_decisions": sorted(POLICY_DECISIONS),
            "priority_tiers": sorted(PRIORITY_TIERS),
            "standard_hourly_cap": STANDARD_HOURLY_CAP,
            "critical_reserve_addon": CRITICAL_RESERVE_ADDON,
            "critical_hourly_cap": CRITICAL_HOURLY_CAP,
            "required_quorum_signers": REQUIRED_QUORUM_SIGNERS,
            "max_lease_age_sec": MAX_LEASE_AGE_SEC,
        },
        "passed": passed,
        "theorems_proved": theorems_proved,
        "theorems_total": len(THEOREM_SPECS),
        "mutations_killed": mutations_killed,
        "mutations_total": len(THEOREM_SPECS),
        "non_vacuity": non_vacuity,
        "theorems": theorems,
        "mutations": mutations,
    }


def _format_summary_table(report: dict[str, Any]) -> str:
    lines: list[str] = [
        (
            f"Z3 Policy Verification (z3={report['z3_version']}, "
            f"policy={report['policy_version']}, sig_alg={report['sig_alg']})"
        ),
        "-" * 78,
        f"{'ID':<4} {'Theorem':<34} {'Proof':<8} {'Mutation':<10} {'Mut.Rule'}",
        "-" * 78,
    ]
    mut_by_id = {m["theorem_id"]: m for m in report["mutations"]}
    for thm in report["theorems"]:
        mut = mut_by_id[thm["theorem_id"]]
        proof_lbl = "UNSAT" if thm["proved"] else thm["z3_status"].upper()
        mut_lbl = "SAT/KILL" if mut["killed"] else mut["z3_status"].upper()
        lines.append(
            f"{thm['theorem_id']:<4} {thm['name']:<34} {proof_lbl:<8} "
            f"{mut_lbl:<10} {mut['mutated_rule']}"
        )
    lines.append("-" * 78)
    nv = report["non_vacuity"]
    lines.append(
        f"Non-vacuity: {nv['reachable_count']}/{nv['total_scenarios']} reachable | "
        f"Theorems: {report['theorems_proved']}/{report['theorems_total']} proved | "
        f"Mutations: {report['mutations_killed']}/{report['mutations_total']} killed | "
        f"PASS={report['passed']}"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Formal Z3 verifier for v10.3 control-plane policy invariants."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full structured verification report as JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    report = run_full_verification()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_summary_table(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
