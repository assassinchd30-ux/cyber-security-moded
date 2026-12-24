"""Pure isolated gateway policy evaluation module (stdlib only, no I/O).

PROTOTYPE / LAB — strictly defensive, deterministic policy checks separated from
SQLite persistence and network/filesystem side effects so policy logic can be
versioned, audited, and unit-tested in isolation.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

POLICY_VERSION = "v10.3.0"
DEFAULT_SIG_ALG = "ed25519"
DECEPTION_ACTION = "DECEPTION_REDIRECT"
PROTECTED_ASSET_CLASSES: frozenset[str] = frozenset(
    {"ot_ics", "safety_critical", "domain_controller"}
)
CONTAINMENT_ACTIONS: frozenset[str] = frozenset(
    {
        "isolate-host",
        "quarantine-endpoint",
        "block-domain",
        "block-ip",
        "shutdown-host",
        "disable-account",
        "contain-host",
        "DECEPTION_REDIRECT",
        "deception-redirect",
    }
)
POLICY_DECISIONS: frozenset[str] = frozenset({"ALLOW", "HUMAN_QUEUE", "DENIED"})
PRIORITY_TIERS: frozenset[str] = frozenset({"standard", "critical"})


def _require_unit_float(value: Any, name: str) -> float:
    """Require a finite float (rejecting bool/None/NaN/Inf) within [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"Expected finite number for {name!r} (bool rejected), "
            f"got {type(value).__name__}"
        )
    num = float(value)
    if not math.isfinite(num) or not 0.0 <= num <= 1.0:
        raise ValueError(f"{name!r} must be finite in [0.0, 1.0], got {value!r}")
    return num


def extract_protected_classes(
    asset_metadata: Mapping[str, Any] | None,
) -> list[str]:
    """Extract canonical protected asset classes (inventory.py compatible)."""
    if asset_metadata is None:
        return []
    if not isinstance(asset_metadata, Mapping):
        raise TypeError(
            f"Expected mapping asset_metadata, got {type(asset_metadata).__name__}"
        )
    candidates: set[str] = set()
    for single_key in ("asset_class", "criticality_class", "class"):
        raw = asset_metadata.get(single_key)
        if isinstance(raw, str) and raw.strip():
            candidates.add(raw.strip().lower())
    for list_key in ("tags", "asset_classes", "protected_classes"):
        raw_seq = asset_metadata.get(list_key)
        if isinstance(raw_seq, Sequence) and not isinstance(raw_seq, (str, bytes)):
            for item in raw_seq:
                if isinstance(item, str) and item.strip():
                    candidates.add(item.strip().lower())
    return sorted(candidates & PROTECTED_ASSET_CLASSES)


@dataclass(frozen=True)
class CompositeRiskScore:
    """Escalation-only bounded risk score (can NEVER override DENY/HUMAN_QUEUE)."""

    model_confidence: float
    entropy_anomaly: float = 0.0
    asset_criticality: float = 0.0
    prompt_injection_risk: float = 0.0

    def __post_init__(self) -> None:
        _require_unit_float(self.model_confidence, "model_confidence")
        _require_unit_float(self.entropy_anomaly, "entropy_anomaly")
        _require_unit_float(self.asset_criticality, "asset_criticality")
        _require_unit_float(self.prompt_injection_risk, "prompt_injection_risk")

    @property
    def score(self) -> float:
        """Compute weighted composite risk score strictly in [0.0, 1.0]."""
        weighted = (
            0.35 * float(self.model_confidence)
            + 0.25 * float(self.asset_criticality)
            + 0.20 * float(self.entropy_anomaly)
            + 0.20 * float(self.prompt_injection_risk)
        )
        return round(min(1.0, max(0.0, weighted)), 6)

    def evaluate_escalation(
        self,
        *,
        base_decision: str,
        escalation_threshold: float = 0.70,
    ) -> dict[str, Any]:
        """Escalate ALLOW -> HUMAN_QUEUE if >= threshold; never downgrade denials."""
        if base_decision not in POLICY_DECISIONS:
            raise ValueError(
                f"base_decision must be one of {sorted(POLICY_DECISIONS)}, "
                f"got {base_decision!r}"
            )
        threshold = _require_unit_float(escalation_threshold, "escalation_threshold")
        current_score = self.score
        if base_decision in {"DENIED", "HUMAN_QUEUE"}:
            return {
                "decision": base_decision,
                "base_decision": base_decision,
                "score": current_score,
                "escalation_threshold": threshold,
                "escalated": False,
                "can_override_deny": False,
                "reason": "hard_invariant_preserved",
                "policy_version": POLICY_VERSION,
            }
        if current_score >= threshold:
            return {
                "decision": "HUMAN_QUEUE",
                "base_decision": base_decision,
                "score": current_score,
                "escalation_threshold": threshold,
                "escalated": True,
                "can_override_deny": False,
                "reason": "composite_risk_escalation",
                "policy_version": POLICY_VERSION,
            }
        return {
            "decision": "ALLOW",
            "base_decision": base_decision,
            "score": current_score,
            "escalation_threshold": threshold,
            "escalated": False,
            "can_override_deny": False,
            "reason": "below_escalation_threshold",
            "policy_version": POLICY_VERSION,
        }


def coerce_risk_score(
    risk_score: CompositeRiskScore | float | None,
) -> CompositeRiskScore | None:
    if risk_score is None:
        return None
    if isinstance(risk_score, CompositeRiskScore):
        return risk_score
    scalar = _require_unit_float(risk_score, "risk_score")
    return CompositeRiskScore(
        model_confidence=scalar,
        entropy_anomaly=scalar,
        asset_criticality=scalar,
        prompt_injection_risk=scalar,
    )


def evaluate_gateway_policy_pure(
    *,
    action: str,
    mode: str,
    target_id: str,
    required_approvals: int,
    asset_metadata: Mapping[str, Any] | None = None,
    risk_score: CompositeRiskScore | float | None = None,
    escalation_threshold: float = 0.70,
    deception_allowlist: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Pure policy check for OT/ICS Safe-Stop, deception allowlist, and risk."""
    protected_classes = extract_protected_classes(asset_metadata)
    base_decision = "ALLOW"
    reason = "policy_allow"
    error_code: str | None = None

    if protected_classes and action in CONTAINMENT_ACTIONS:
        classes_str = ", ".join(protected_classes)
        if action == DECEPTION_ACTION:
            base_decision = "DENIED"
            reason = (
                f"ot_ics_safe_stop: {DECEPTION_ACTION} denied on protected "
                f"asset class ({classes_str})"
            )
            error_code = "protected_asset_safe_stop"
        elif mode == "auto":
            base_decision = "DENIED"
            reason = (
                f"ot_ics_safe_stop: automated containment ({action}) denied on "
                f"protected asset class ({classes_str}); route to HUMAN_QUEUE"
            )
            error_code = "protected_asset_safe_stop"
        elif required_approvals < 2:
            base_decision = "HUMAN_QUEUE"
            reason = (
                f"ot_ics_safe_stop: protected asset class ({classes_str}) "
                "requires human quorum >= 2"
            )
            error_code = "protected_asset_safe_stop"

    if action == DECEPTION_ACTION and base_decision == "ALLOW":
        if mode != "approved" or required_approvals < 2:
            base_decision = "DENIED"
            reason = (
                f"{DECEPTION_ACTION} requires approved mode with quorum >= 2 "
                f"(got mode={mode!r}, required_approvals={required_approvals})"
            )
            error_code = "protected_asset_safe_stop"
        elif deception_allowlist is not None and target_id not in deception_allowlist:
            base_decision = "DENIED"
            reason = f"deception_target_not_allowlisted: {target_id!r}"
            error_code = "protected_asset_safe_stop"

    risk_obj = coerce_risk_score(risk_score)
    risk_result: dict[str, Any] | None = None
    final_decision = base_decision
    if risk_obj is not None:
        risk_result = risk_obj.evaluate_escalation(
            base_decision=base_decision,
            escalation_threshold=escalation_threshold,
        )
        final_decision = str(risk_result["decision"])
        if risk_result["escalated"]:
            if mode == "auto" or required_approvals < 2:
                reason = (
                    f"composite_risk_escalation: score={risk_result['score']} >= "
                    f"threshold={risk_result['escalation_threshold']} requires "
                    "HUMAN_QUEUE"
                )
                error_code = "risk_escalation_required"
            else:
                final_decision = "ALLOW"

    return {
        "policy_version": POLICY_VERSION,
        "decision": final_decision,
        "base_decision": base_decision,
        "protected_classes": protected_classes,
        "reason": reason,
        "error_code": error_code,
        "risk_evaluation": risk_result,
    }


def evaluate_tiered_budget(
    *,
    mode: str,
    priority_tier: str,
    standard_used: int,
    standard_cap: int,
    reserved_used: int,
    reserved_cap: int,
) -> dict[str, Any]:
    """Pure tiered blast-radius decision keeping critical reserve isolated."""
    if priority_tier not in PRIORITY_TIERS:
        raise ValueError(
            f"priority_tier must be one of {sorted(PRIORITY_TIERS)}, "
            f"got {priority_tier!r}"
        )
    if standard_used < standard_cap:
        return {
            "allowed": True,
            "bucket": "standard",
            "reason": (
                f"standard_budget_available ({standard_used}/{standard_cap} "
                f"for mode={mode!r})"
            ),
            "policy_version": POLICY_VERSION,
        }
    if priority_tier == "critical" and reserved_used < reserved_cap:
        return {
            "allowed": True,
            "bucket": "critical_reserve",
            "reason": (
                "critical_reserve_budget_available "
                f"({reserved_used}/{reserved_cap})"
            ),
            "policy_version": POLICY_VERSION,
        }
    if priority_tier == "critical":
        return {
            "allowed": False,
            "bucket": "critical_reserve",
            "reason": (
                f"Blast-radius cap exhausted for mode={mode!r} and critical reserve: "
                f"standard={standard_used}/{standard_cap}, "
                f"reserved={reserved_used}/{reserved_cap}"
            ),
            "policy_version": POLICY_VERSION,
        }
    return {
        "allowed": False,
        "bucket": "standard",
        "reason": (
            f"Blast-radius cap exhausted for mode={mode!r}: "
            f"{standard_used}/{standard_cap} executions in trailing 1h"
        ),
        "policy_version": POLICY_VERSION,
    }
