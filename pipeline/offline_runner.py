"""End-to-end v10.2 (Rev C) offline defensive lab pipeline runner.

PROTOTYPE / LAB — strictly defensive, offline-by-default orchestration:
(a) Ingest Sysmon / Zeek / Suricata JSON -> OCSF -> DuckDB time-window subgraph.
(b) Layer 0 deterministic severity-floor check -> AnalystQueue (bypasses_ai=True).
(c) CPU PII/secret redaction -> quarantined read-only Tier-3 adapter (zero tools,
    zero credentials, AdvisorGate(offline_mode=True)).
(d) Band 2 sandbox verification (patches) -> DurableGateway (Ed25519 collector
    signature, multi-approver sign-off, 5+3/hr cap, 60s lease, kill switch) ->
    mock least-privilege executor emitting `audit_receipt_v1`.
(e) Rev C routing: rejected proposals/rules -> AnalystQueue; sanitized failed
    runs -> QuarantineQueue.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.tier3_roles import (
    FORBIDDEN_ROLE_KEYS,
    DeterministicOfflineStubBackend,
    Tier3RoleSuite,
)
from analysis.sandbox_verify import SandboxConfig, verify_patch
from defense_ops.sensor_watchdog import SensorHeartbeatWatchdog
from gateway.durable_gateway import (
    DECEPTION_ACTION,
    DEFAULT_SIG_ALG,
    CompositeRiskScore,
    DurableGateway,
    KillSwitchEngagedError,
    approval_message,
    generate_ed25519_keypair,
    require_strict_int,
    sign_bytes,
    validate_ascii_identifier,
)
from gateway.policy_check import CONTAINMENT_ACTIONS
from gateway.rev_c_controls import (
    AdvisorBlockedError,
    AnalystQueue,
    ControlPlaneError,
    QuarantineQueue,
)
from pipeline.calibration import SplitConformalAbstainer
from pipeline.incident_fusion import IncidentFusionEngine
from pipeline.invariance_probe import (
    BUDGET_SATURATED_HUMAN_QUEUE,
    InvarianceProbe,
)
from pipeline.l1b_prompt_guard import (
    DEFAULT_L1B_THRESHOLD,
    DEFAULT_MAX_TOKENS,
    DEFAULT_OVERLAP_TOKENS,
    L1BPromptGuard,
    deterministic_stub_pi_scorer,
)
from pipeline.l3_appsec_guard import L3AppSecGuard
from pipeline.pre_model_gate import evaluate_pre_model_gate
from pipeline.rule_engine import DeterministicRuleEngine
from pipeline.storm_dedup import (
    SEVERITY_ID_TO_NAME,
    SEVERITY_NAME_TO_ID,
    StormDeduplicator,
)
from security_core.chameleon_layer import (
    DriftAutoTightener,
    PhantomMorphingShield,
)
from telemetry.correlate_graph import build_entity_subgraph
from telemetry.ocsf_normalizer import normalize_stream_reconciled

ALLOWED_DEFENSIVE_ACTIONS: frozenset[str] = frozenset(
    {
        "apply-verified-patch",
        "stage-detection-rule",
        "isolate-host",
        "block-domain",
        "quarantine-endpoint",
        "create-triage-ticket",
        DECEPTION_ACTION,
    }
)
_CONTAINMENT_ACTIONS_LOWER: frozenset[str] = frozenset(
    action.lower() for action in CONTAINMENT_ACTIONS
)


def _require_temperature(temperature: Any) -> float:
    if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
        raise TypeError("temperature must be a finite positive number (bool rejected)")
    temp = float(temperature)
    if not math.isfinite(temp) or temp <= 0.0:
        raise ValueError(f"temperature must be finite and > 0.0, got {temperature!r}")
    return temp


def temperature_scale_logits(
    logits: Sequence[float],
    temperature: float = 1.0,
) -> list[float]:
    """Scale raw logits by temperature T > 0 and return calibrated softmax probs."""
    temp = _require_temperature(temperature)
    if not isinstance(logits, Sequence) or isinstance(logits, (str, bytes)):
        raise TypeError("logits must be a sequence of finite numbers")
    vals: list[float] = []
    for item in logits:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise TypeError("logits entries must be finite numbers (bool rejected)")
        num = float(item)
        if not math.isfinite(num):
            raise ValueError(f"logits entries must be finite, got {item!r}")
        vals.append(num / temp)
    if not vals:
        raise ValueError("logits must not be empty")
    peak = max(vals)
    exps = [math.exp(v - peak) for v in vals]
    denom = sum(exps)
    return [round(v / denom, 6) for v in exps]


def temperature_scale_probability(
    probability: float,
    temperature: float = 1.0,
) -> float:
    """Apply binary logit temperature scaling to a probability in [0.0, 1.0]."""
    temp = _require_temperature(temperature)
    if isinstance(probability, bool) or not isinstance(probability, (int, float)):
        raise TypeError("probability must be a finite number (bool rejected)")
    prob = float(probability)
    if not math.isfinite(prob) or not 0.0 <= prob <= 1.0:
        raise ValueError(f"probability must be finite in [0.0, 1.0], got {prob!r}")
    eps = 1e-6
    clamped = min(1.0 - eps, max(eps, prob))
    logit = math.log(clamped / (1.0 - clamped))
    scaled = 1.0 / (1.0 + math.exp(-logit / temp))
    return round(scaled, 6)


def evaluate_l1_l2_disagreement(
    l1_priority: str,
    l2_priority: str,
    *,
    l1_probability: float | None = None,
    temperature: float = 1.0,
) -> dict[str, Any]:
    """Compare L1 and L2 priorities; flag disagreement_set > 1 for human queue."""
    if not isinstance(l1_priority, str) or not l1_priority.strip():
        raise ValueError("l1_priority must be a non-empty string")
    if not isinstance(l2_priority, str) or not l2_priority.strip():
        raise ValueError("l2_priority must be a non-empty string")
    norm_l1 = l1_priority.strip().lower()
    norm_l2 = l2_priority.strip().lower()
    disagreement_set = sorted({norm_l1, norm_l2})
    disagreed = len(disagreement_set) > 1
    calibrated_prob = (
        temperature_scale_probability(l1_probability, temperature=temperature)
        if l1_probability is not None
        else None
    )
    return {
        "l1_priority": norm_l1,
        "l2_priority": norm_l2,
        "disagreement_set": disagreement_set,
        "disagreed": disagreed,
        "reason": "l1_l2_disagreement" if disagreed else "consensus",
        "temperature": _require_temperature(temperature),
        "raw_l1_probability": (
            float(l1_probability) if l1_probability is not None else None
        ),
        "calibrated_l1_probability": calibrated_prob,
    }


def _coerce_severity_id(value: int | str, name: str) -> int:
    if isinstance(value, bool):
        raise TypeError(f"{name} must be int (1..5) or str (bool rejected)")
    if isinstance(value, int):
        if not 1 <= value <= 5:
            raise ValueError(f"{name} int must be in [1, 5], got {value}")
        return value
    if isinstance(value, str):
        key = value.strip().lower()
        aliases: dict[str, int] = {
            **SEVERITY_NAME_TO_ID,
            "routine_benign": 1,
            "benign": 1,
            "high_priority_alert": 4,
        }
        if key in aliases:
            return aliases[key]
        raise ValueError(f"Unsupported {name} label: {value!r}")
    raise TypeError(
        f"{name} must be int (1..5) or str, got {type(value).__name__}"
    )


def enforce_severity_floor(
    rule_severity: int | str,
    model_severity: int | str,
) -> dict[str, Any]:
    """Enforce final_severity = max(rule_severity, model_severity) with no auto-close."""
    rule_id = _coerce_severity_id(rule_severity, "rule_severity")
    model_id = _coerce_severity_id(model_severity, "model_severity")
    final_id = max(rule_id, model_id)
    attempted_downgrade = model_id < rule_id
    can_auto_close = not (rule_id >= 2 or attempted_downgrade)
    return {
        "rule_severity_id": rule_id,
        "rule_severity": SEVERITY_ID_TO_NAME[rule_id],
        "model_severity_id": model_id,
        "model_severity": SEVERITY_ID_TO_NAME[model_id],
        "final_severity_id": final_id,
        "final_severity": SEVERITY_ID_TO_NAME[final_id],
        "model_attempted_downgrade": attempted_downgrade,
        "can_auto_close": can_auto_close,
    }

_REDACT_DROP_KEYS: frozenset[str] = FORBIDDEN_ROLE_KEYS | frozenset(
    {
        "raw_payload",
        "raw_log",
        "raw_event",
        "ssn",
        "customer_id",
        "tenant_id",
        "account_secret",
    }
)

_SANITIZE_ID_RE = re.compile(r"[^A-Za-z0-9._:@-]+")

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        "[REDACTED_JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer)\s+(?!\[REDACTED_)([A-Za-z0-9._~+/=-]{8,})"),
        r"\1 [REDACTED_TOKEN]",
    ),
    (
        "cloud_or_api_key",
        re.compile(
            r"\b(?:"
            r"(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{12,}"
            r"|sk-[A-Za-z0-9_-]{12,}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|AIza[0-9A-Za-z_-]{16,}"
            r")\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        "inline_secret",
        re.compile(
            r"(?i)\b(api_key|access_token|refresh_token|auth_token|token|"
            r"password|passwd|pwd|secret|client_secret|session_id)"
            r"(\s*[=:]\s*)(?!\[REDACTED_)([^\s,;}\]]+)"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "phone",
        re.compile(
            r"(?<!\d)(?:\+?1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])"
            r"\d{3}[-.\s]\d{4}(?!\d)"
        ),
        "[REDACTED_PHONE]",
    ),
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _safe_ascii_id(raw: str, fallback: str) -> str:
    cleaned = _SANITIZE_ID_RE.sub("-", raw.strip()).strip("-._:@")
    if not cleaned or not cleaned[0].isalnum():
        return fallback
    return cleaned[:120]


def _pseudonymize_user(raw_user: str) -> str:
    digest = hashlib.sha256(raw_user.encode("utf-8")).hexdigest()[:8]
    return f"user_redacted_{digest}"


def _redact_string(
    value: str,
    matched: set[str],
) -> tuple[str, int]:
    count = 0
    current = value
    if current.startswith("user:") and len(current) > 5:
        raw_user = current[5:]
        if not raw_user.startswith("user_redacted_"):
            matched.add("user_identity")
            return f"user:{_pseudonymize_user(raw_user)}", 1
    for pattern_name, regex, replacement in _REDACTION_PATTERNS:
        current, hits = regex.subn(replacement, current)
        if hits:
            matched.add(pattern_name)
            count += hits
    return current, count


def _redact_node(
    node: Any,
    *,
    prefix: str,
    stripped_keys: list[str],
    matched_patterns: set[str],
) -> tuple[Any, int]:
    count = 0
    if isinstance(node, Mapping):
        cleaned: dict[str, Any] = {}
        is_user_entity = node.get("type") == "user"
        is_user_actor = prefix.endswith("actor.user") or prefix == "user"
        for key, value in node.items():
            key_str = str(key)
            key_path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in _REDACT_DROP_KEYS:
                stripped_keys.append(key_path)
                count += 1
                continue
            if (
                is_user_entity
                and key_str == "value"
                and isinstance(value, str)
                and not value.startswith("user_redacted_")
            ):
                cleaned[key_str] = _pseudonymize_user(value)
                matched_patterns.add("user_identity")
                count += 1
                continue
            if (
                is_user_actor
                and key_str == "name"
                and isinstance(value, str)
                and not value.startswith("user_redacted_")
            ):
                cleaned[key_str] = _pseudonymize_user(value)
                matched_patterns.add("user_identity")
                count += 1
                continue
            nested, sub_count = _redact_node(
                value,
                prefix=key_path,
                stripped_keys=stripped_keys,
                matched_patterns=matched_patterns,
            )
            cleaned[key_str] = nested
            count += sub_count
        return cleaned, count

    if isinstance(node, list):
        items: list[Any] = []
        for idx, item in enumerate(node):
            nested, sub_count = _redact_node(
                item,
                prefix=f"{prefix}[{idx}]",
                stripped_keys=stripped_keys,
                matched_patterns=matched_patterns,
            )
            items.append(nested)
            count += sub_count
        return items, count

    if isinstance(node, tuple):
        items = []
        for idx, item in enumerate(node):
            nested, sub_count = _redact_node(
                item,
                prefix=f"{prefix}[{idx}]",
                stripped_keys=stripped_keys,
                matched_patterns=matched_patterns,
            )
            items.append(nested)
            count += sub_count
        return items, count

    if isinstance(node, str):
        return _redact_string(node, matched_patterns)

    if callable(node):
        stripped_keys.append(prefix or "<callable>")
        return "[STRIPPED_CALLABLE]", 1

    return copy.deepcopy(node), 0


def redact_for_quarantined_model(
    payload: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strip forbidden keys, PII, secrets, and raw user identities on CPU."""
    if not isinstance(payload, Mapping):
        raise TypeError(f"Expected mapping payload, got {type(payload).__name__}")
    stripped_keys: list[str] = []
    matched_patterns: set[str] = set()
    cleaned, count = _redact_node(
        payload,
        prefix="",
        stripped_keys=stripped_keys,
        matched_patterns=matched_patterns,
    )
    cleaned["sanitized"] = True
    cleaned["redacted"] = True
    report = {
        "redaction_count": count,
        "patterns_matched": sorted(matched_patterns),
        "stripped_keys": sorted(set(stripped_keys)),
    }
    return cleaned, report


def _summarize_ocsf_events(
    ocsf_events: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    allowed_scalar = frozenset({"raw_source", "class_name", "severity_id", "time"})
    allowed_nested = frozenset(
        {
            "metadata",
            "device",
            "actor",
            "network",
            "file",
            "finding_info",
            "src_endpoint",
            "dst_endpoint",
        }
    )
    allowed_proc = frozenset({"name", "pid", "cmd_line"})
    for ev in ocsf_events:
        entry: dict[str, Any] = {}
        for key, value in ev.items():
            if key in allowed_scalar:
                entry[key] = value
            elif key == "process" and isinstance(value, Mapping):
                compact_proc = {
                    pk: copy.deepcopy(pv)
                    for pk, pv in value.items()
                    if pk in allowed_proc
                }
                if compact_proc:
                    entry["process"] = compact_proc
            elif key in allowed_nested and value:
                entry[key] = copy.deepcopy(value)
        for req_key in ("raw_source", "class_name", "time"):
            entry.setdefault(req_key, ev.get(req_key))
        entry.setdefault("severity_id", ev.get("severity_id", 0))
        summaries.append(entry)
    return summaries


def evaluate_layer0_gate(
    ocsf_events: Sequence[Mapping[str, Any]],
    *,
    severity_floor: int = 4,
) -> dict[str, Any]:
    """Deterministically bypass AI for alerts meeting or exceeding severity floor."""
    floor = require_strict_int(severity_floor, "severity_floor", minimum=1)
    trigger_events: list[dict[str, Any]] = []
    max_sev = 0
    saw_critical_marker = False

    for ev in ocsf_events:
        raw_sev = ev.get("severity_id", 0)
        sev = (
            raw_sev
            if isinstance(raw_sev, int) and not isinstance(raw_sev, bool)
            else 0
        )
        max_sev = max(max_sev, sev)
        if sev >= floor:
            finding = (
                ev.get("finding_info")
                if isinstance(ev.get("finding_info"), Mapping)
                else {}
            )
            title = str(finding.get("title", ""))
            category = str(finding.get("category", ""))
            if "critical" in title.lower() or "critical" in category.lower():
                saw_critical_marker = True
            trigger_events.append(
                {
                    "raw_source": ev.get("raw_source"),
                    "severity_id": sev,
                    "time": ev.get("time"),
                    "device": copy.deepcopy(ev.get("device", {})),
                    "finding_info": copy.deepcopy(dict(finding)),
                }
            )

    if not trigger_events:
        return {
            "triggered": False,
            "severity": None,
            "max_severity_id": max_sev,
            "trigger_events": [],
            "reason": f"No OCSF event reached Layer-0 floor ({floor})",
        }

    queue_severity = "critical" if (max_sev >= 5 or saw_critical_marker) else "high"
    return {
        "triggered": True,
        "severity": queue_severity,
        "max_severity_id": max_sev,
        "trigger_events": trigger_events,
        "reason": (
            f"Layer-0 deterministic severity floor ({floor}) met by "
            f"{len(trigger_events)} event(s) (max_severity_id={max_sev})"
        ),
    }


@dataclass(frozen=True)
class CollectorCredentials:
    """Collector Ed25519 signing identity kept strictly outside model context."""

    collector_id: str
    private_key: Any


@dataclass(frozen=True)
class ApproverCredentials:
    """Approver Ed25519 signing identity kept strictly outside model context."""

    pubkey_hex: str
    display_name: str
    private_key: Any


@dataclass(frozen=True)
class PatchVerificationSpec:
    """Band 2 deterministic patch verification configuration."""

    source_dir: Path
    repro_cmd: Sequence[str]
    regression_cmd: Sequence[str]
    sandbox_config: SandboxConfig | None = None


class QuarantinedTriageAdapter:
    """Read-only quarantined model adapter wrapping offline Tier-3 roles."""

    def __init__(self, role_suite: Tier3RoleSuite) -> None:
        if not role_suite.advisor_gate.offline_mode:
            raise AdvisorBlockedError(
                "QuarantinedTriageAdapter requires AdvisorGate(offline_mode=True)"
            )
        self.role_suite = role_suite

    def propose(
        self,
        redacted_context: Mapping[str, Any],
        *,
        proposal_mode: str = "auto",
    ) -> dict[str, Any]:
        """Produce a Critic-reviewed defensive proposal from redacted context."""
        if proposal_mode not in {"auto", "patch", "rule", "action", "triage"}:
            raise ValueError(f"Unsupported proposal_mode: {proposal_mode!r}")

        trace = self.role_suite.tracer.run(redacted_context)
        enriched = copy.deepcopy(dict(redacted_context))
        enriched["trace"] = trace

        has_patch_hint = isinstance(
            redacted_context.get("patch_request"), Mapping
        ) or (
            isinstance(redacted_context.get("static_slices"), Sequence)
            and not isinstance(redacted_context.get("static_slices"), (str, bytes))
            and len(redacted_context.get("static_slices", [])) > 0
        )

        if proposal_mode == "patch" or (proposal_mode == "auto" and has_patch_hint):
            proposal = self.role_suite.patcher.run(enriched)
            proposal_type = "patch"
        elif proposal_mode == "rule" or (
            proposal_mode == "auto" and trace["recommended_next_role"] == "RuleWriter"
        ):
            proposal = self.role_suite.rule_writer.run(enriched)
            proposal_type = "rule"
        else:
            target_id = self._derive_target_id(redacted_context)
            is_high = trace["priority"] == "high_priority_alert"
            action = "isolate-host" if is_high else "create-triage-ticket"
            proposal = {
                "schema": "triage_action_proposal_v1",
                "read_only": True,
                "proposal_id": _safe_ascii_id(
                    f"triage-{target_id}", "triage-proposal-1"
                ),
                "proposal_type": "action",
                "target_id": target_id,
                "priority": trace["priority"],
                "defensive_action": action,
                "summary": trace["root_cause_summary"],
                "mitre_hints": list(trace["mitre_hints"]),
            }
            proposal_type = "action"

        critic_context = copy.deepcopy(enriched)
        critic_context["proposal"] = proposal
        critic_verdict = self.role_suite.critic.run(critic_context)
        return {
            "trace": trace,
            "proposal": proposal,
            "proposal_type": proposal_type,
            "critic": critic_verdict,
        }

    def _derive_target_id(self, context: Mapping[str, Any]) -> str:
        explicit = context.get("target_id")
        if isinstance(explicit, str) and explicit.strip():
            return _safe_ascii_id(explicit, "host-lab")
        subgraph = context.get("subgraph")
        if isinstance(subgraph, Mapping):
            for preferred in ("host", "ip", "domain"):
                for node in subgraph.get("nodes", []):
                    if isinstance(node, Mapping) and node.get("type") == preferred:
                        val = node.get("value")
                        if isinstance(val, str) and val.strip():
                            return _safe_ascii_id(val, "host-lab")
        return "host-lab"


class LeastPrivilegeExecutor:
    """Mock least-privilege executor emitting canonical audit receipts."""

    def __init__(
        self,
        *,
        allowed_actions: frozenset[str] = ALLOWED_DEFENSIVE_ACTIONS,
    ) -> None:
        self.allowed_actions = allowed_actions
        self.executed_receipts: list[dict[str, Any]] = []

    def execute(
        self,
        *,
        gateway: DurableGateway,
        exec_grant: Mapping[str, Any],
        order: Mapping[str, Any],
        proposal: Mapping[str, Any],
        proposal_type: str,
        approver_pubkeys: Sequence[str],
        sandbox_verified: bool,
    ) -> dict[str, Any]:
        """Verify gateway grant and action allowlist before emitting receipt."""
        if gateway.is_kill_switch_engaged():
            raise KillSwitchEngagedError(
                "Out-of-band kill switch engaged at executor boundary"
            )
        if exec_grant.get("status") != "executed":
            raise PermissionError(
                f"Executor rejected non-executed grant: {exec_grant.get('status')!r}"
            )
        action = str(order.get("action", ""))
        if action not in self.allowed_actions:
            raise PermissionError(
                f"Executor denied action outside least-privilege allowlist: {action!r}"
            )

        receipt_body = {
            "schema": "audit_receipt_v1",
            "sig_alg": DEFAULT_SIG_ALG,
            "order_id": str(order["order_id"]),
            "collector_id": str(order["collector_id"]),
            "target_id": str(order["target_id"]),
            "tenant_id": str(order["tenant_id"]),
            "action": action,
            "mode": str(order["mode"]),
            "proposal_id": str(proposal.get("proposal_id", "")),
            "proposal_type": proposal_type,
            "evidence_sha256": str(order["evidence_sha256"]),
            "order_digest": str(order["order_digest"]),
            "approver_pubkeys": sorted(str(pk) for pk in approver_pubkeys),
            "sandbox_verified": bool(sandbox_verified),
            "executed_at": int(exec_grant["executed_at"]),
            "status": "applied_mock",
        }
        digest = hashlib.sha256(
            json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode(
                "ascii"
            )
        ).hexdigest()
        receipt = {**receipt_body, "receipt_sha256": digest}
        self.executed_receipts.append(copy.deepcopy(receipt))
        return receipt


class OfflinePipelineRunner:
    """Orchestrates the full v10.2 (Rev C) offline defensive lab pipeline."""

    def __init__(
        self,
        *,
        gateway: DurableGateway,
        collector: CollectorCredentials,
        approvers: Sequence[ApproverCredentials] = (),
        role_suite: Tier3RoleSuite | None = None,
        executor: LeastPrivilegeExecutor | None = None,
        layer0_severity_floor: int = 4,
        window_seconds: int = 300,
        default_tenant_id: str = "tenant-lab",
        l1b_guard: L1BPromptGuard | None = None,
        invariance_probe: InvarianceProbe | None = None,
        drift_tightener: DriftAutoTightener | None = None,
        phantom_shield: PhantomMorphingShield | None = None,
        sensor_watchdog: SensorHeartbeatWatchdog | None = None,
        l3_appsec_guard: L3AppSecGuard | None = None,
        rule_engine: DeterministicRuleEngine | None = None,
        conformal_abstainer: SplitConformalAbstainer | None = None,
        incident_fusion: IncidentFusionEngine | None = None,
    ) -> None:
        self.gateway = gateway
        self.analyst_queue: AnalystQueue = gateway.analyst_queue
        self.quarantine_queue: QuarantineQueue = gateway.quarantine_queue
        self.collector = collector
        self.approvers = tuple(approvers)
        self.role_suite = (
            role_suite
            if role_suite is not None
            else Tier3RoleSuite(backend=DeterministicOfflineStubBackend())
        )
        if not self.role_suite.advisor_gate.offline_mode:
            raise AdvisorBlockedError(
                "OfflinePipelineRunner requires AdvisorGate(offline_mode=True)"
            )
        self.adapter = QuarantinedTriageAdapter(self.role_suite)
        self.executor = (
            executor if executor is not None else LeastPrivilegeExecutor()
        )
        self.layer0_severity_floor = require_strict_int(
            layer0_severity_floor, "layer0_severity_floor", minimum=1
        )
        self.window_seconds = require_strict_int(
            window_seconds, "window_seconds", minimum=0
        )
        self.default_tenant_id = validate_ascii_identifier(
            default_tenant_id, "default_tenant_id"
        )
        if l1b_guard is not None and not isinstance(l1b_guard, L1BPromptGuard):
            raise TypeError(
                f"l1b_guard must be L1BPromptGuard or None, got {type(l1b_guard).__name__}"
            )
        self.l1b_guard: L1BPromptGuard = (
            l1b_guard
            if l1b_guard is not None
            else L1BPromptGuard(
                threshold=DEFAULT_L1B_THRESHOLD,
                max_tokens=DEFAULT_MAX_TOKENS,
                overlap_tokens=DEFAULT_OVERLAP_TOKENS,
                use_safetensors=True,
                scorer=deterministic_stub_pi_scorer,
                backend="stub",
            )
        )
        if invariance_probe is not None and not isinstance(
            invariance_probe, InvarianceProbe
        ):
            raise TypeError(
                "invariance_probe must be InvarianceProbe or None, "
                f"got {type(invariance_probe).__name__}"
            )
        self.invariance_probe: InvarianceProbe = (
            invariance_probe if invariance_probe is not None else InvarianceProbe()
        )
        if drift_tightener is not None and not isinstance(
            drift_tightener, DriftAutoTightener
        ):
            raise TypeError(
                "drift_tightener must be DriftAutoTightener or None, "
                f"got {type(drift_tightener).__name__}"
            )
        self.drift_tightener: DriftAutoTightener | None = drift_tightener
        if phantom_shield is not None and not isinstance(
            phantom_shield, PhantomMorphingShield
        ):
            raise TypeError(
                "phantom_shield must be PhantomMorphingShield or None, "
                f"got {type(phantom_shield).__name__}"
            )
        self.phantom_shield: PhantomMorphingShield | None = phantom_shield
        if sensor_watchdog is not None and not isinstance(
            sensor_watchdog, SensorHeartbeatWatchdog
        ):
            raise TypeError(
                "sensor_watchdog must be SensorHeartbeatWatchdog or None, "
                f"got {type(sensor_watchdog).__name__}"
            )
        self.sensor_watchdog: SensorHeartbeatWatchdog | None = sensor_watchdog
        if l3_appsec_guard is not None and not isinstance(
            l3_appsec_guard, L3AppSecGuard
        ):
            raise TypeError(
                "l3_appsec_guard must be L3AppSecGuard or None, "
                f"got {type(l3_appsec_guard).__name__}"
            )
        self.l3_appsec_guard: L3AppSecGuard | None = l3_appsec_guard
        if rule_engine is not None and not isinstance(
            rule_engine, DeterministicRuleEngine
        ):
            raise TypeError(
                "rule_engine must be DeterministicRuleEngine or None, "
                f"got {type(rule_engine).__name__}"
            )
        self.rule_engine: DeterministicRuleEngine | None = rule_engine
        if conformal_abstainer is not None and not isinstance(
            conformal_abstainer, SplitConformalAbstainer
        ):
            raise TypeError(
                "conformal_abstainer must be SplitConformalAbstainer or None, "
                f"got {type(conformal_abstainer).__name__}"
            )
        self.conformal_abstainer: SplitConformalAbstainer | None = conformal_abstainer
        if incident_fusion is not None and not isinstance(
            incident_fusion, IncidentFusionEngine
        ):
            raise TypeError(
                "incident_fusion must be IncidentFusionEngine or None, "
                f"got {type(incident_fusion).__name__}"
            )
        self.incident_fusion: IncidentFusionEngine | None = incident_fusion

    def consult_advisor(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Always blocked in offline mode via AdvisorGate."""
        return self.role_suite.consult_advisor(payload)

    def _queue_counts(self) -> dict[str, int]:
        return {
            "analyst_queue_len": len(self.analyst_queue),
            "quarantine_queue_len": len(self.quarantine_queue),
        }

    def run(
        self,
        raw_events: Sequence[Mapping[str, Any]],
        *,
        run_id: str | None = None,
        tenant_id: str | None = None,
        mode: str = "approved",
        required_approvals: int = 2,
        proposal_mode: str = "auto",
        static_slices: Sequence[Mapping[str, Any]] | None = None,
        patch_request: Mapping[str, Any] | None = None,
        patch_spec: PatchVerificationSpec | None = None,
        extra_context: Mapping[str, Any] | None = None,
        seed_entity: str | None = None,
        max_hops: int = 2,
        now_ts: int | None = None,
        l1_prediction: Mapping[str, Any] | None = None,
        pre_model_gate_enabled: bool = True,
        block_high_confidence_injection: bool = False,
        baseline_counts: Sequence[float] | None = None,
        asset_metadata: Mapping[str, Any] | None = None,
        risk_score: CompositeRiskScore | float | None = None,
        l1b_guard: L1BPromptGuard | None = None,
        invariance_probe: InvarianceProbe | None = None,
        drift_tightener: DriftAutoTightener | None = None,
        phantom_shield: PhantomMorphingShield | None = None,
        sensor_watchdog: SensorHeartbeatWatchdog | None = None,
        l3_appsec_guard: L3AppSecGuard | None = None,
        rule_engine: DeterministicRuleEngine | None = None,
        conformal_abstainer: SplitConformalAbstainer | None = None,
        incident_fusion: IncidentFusionEngine | None = None,
        triage_invalid_json: bool = False,
        calibration_ece: float | None = None,
        phantom_epoch: int = 0,
    ) -> dict[str, Any]:
        """Execute stages (a)-(e) of the offline Rev C+ defensive pipeline."""
        resolved_run_id = _safe_ascii_id(
            run_id if run_id is not None else f"run-{uuid.uuid4().hex[:12]}",
            "run-offline",
        )
        resolved_tenant = validate_ascii_identifier(
            tenant_id if tenant_id is not None else self.default_tenant_id,
            "tenant_id",
        )
        req_approvals = require_strict_int(
            required_approvals, "required_approvals", minimum=0
        )
        if l1b_guard is not None and not isinstance(l1b_guard, L1BPromptGuard):
            raise TypeError(
                f"l1b_guard must be L1BPromptGuard or None, got {type(l1b_guard).__name__}"
            )
        active_l1b_guard = l1b_guard if l1b_guard is not None else self.l1b_guard
        if invariance_probe is not None and not isinstance(
            invariance_probe, InvarianceProbe
        ):
            raise TypeError(
                "invariance_probe must be InvarianceProbe or None, "
                f"got {type(invariance_probe).__name__}"
            )
        active_invariance_probe = (
            invariance_probe
            if invariance_probe is not None
            else self.invariance_probe
        )
        if drift_tightener is not None and not isinstance(
            drift_tightener, DriftAutoTightener
        ):
            raise TypeError(
                "drift_tightener must be DriftAutoTightener or None, "
                f"got {type(drift_tightener).__name__}"
            )
        active_drift = (
            drift_tightener if drift_tightener is not None else self.drift_tightener
        )
        if phantom_shield is not None and not isinstance(
            phantom_shield, PhantomMorphingShield
        ):
            raise TypeError(
                "phantom_shield must be PhantomMorphingShield or None, "
                f"got {type(phantom_shield).__name__}"
            )
        active_shield = (
            phantom_shield if phantom_shield is not None else self.phantom_shield
        )
        if sensor_watchdog is not None and not isinstance(
            sensor_watchdog, SensorHeartbeatWatchdog
        ):
            raise TypeError(
                "sensor_watchdog must be SensorHeartbeatWatchdog or None, "
                f"got {type(sensor_watchdog).__name__}"
            )
        active_watchdog = (
            sensor_watchdog if sensor_watchdog is not None else self.sensor_watchdog
        )
        if l3_appsec_guard is not None and not isinstance(
            l3_appsec_guard, L3AppSecGuard
        ):
            raise TypeError(
                "l3_appsec_guard must be L3AppSecGuard or None, "
                f"got {type(l3_appsec_guard).__name__}"
            )
        active_appsec = (
            l3_appsec_guard if l3_appsec_guard is not None else self.l3_appsec_guard
        )
        if rule_engine is not None and not isinstance(
            rule_engine, DeterministicRuleEngine
        ):
            raise TypeError(
                "rule_engine must be DeterministicRuleEngine or None, "
                f"got {type(rule_engine).__name__}"
            )
        active_rule_engine = (
            rule_engine if rule_engine is not None else self.rule_engine
        )
        if conformal_abstainer is not None and not isinstance(
            conformal_abstainer, SplitConformalAbstainer
        ):
            raise TypeError(
                "conformal_abstainer must be SplitConformalAbstainer or None, "
                f"got {type(conformal_abstainer).__name__}"
            )
        active_conformal = (
            conformal_abstainer
            if conformal_abstainer is not None
            else self.conformal_abstainer
        )
        if incident_fusion is not None and not isinstance(
            incident_fusion, IncidentFusionEngine
        ):
            raise TypeError(
                "incident_fusion must be IncidentFusionEngine or None, "
                f"got {type(incident_fusion).__name__}"
            )
        active_fusion = (
            incident_fusion if incident_fusion is not None else self.incident_fusion
        )
        phantom_headers = (
            active_shield.epoch_headers(
                epoch=phantom_epoch, context_key=resolved_run_id
            )
            if active_shield is not None
            else None
        )
        drift_status: dict[str, Any] | None = None
        watchdog_status: dict[str, Any] | None = None
        appsec_status: dict[str, Any] | None = None
        rule_engine_status: dict[str, Any] | None = None
        conformal_status: dict[str, Any] | None = None
        fusion_status: dict[str, Any] | None = None

        # (a) Telemetry ingestion -> reconciled OCSF normalization.
        rec = normalize_stream_reconciled(
            raw_events, quarantine_queue=self.quarantine_queue
        )
        ocsf_events = rec["events"]
        reconciliation = {k: v for k, v in rec.items() if k != "events"}
        stage_order: list[str] = ["normalize"]
        if not ocsf_events:
            return {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "all_events_rejected",
                "bypasses_ai": True,
                "ai_invoked": False,
                "executed": False,
                "tainted": False,
                "stage_order": stage_order,
                "reconciliation": reconciliation,
                "storm_dedup": None,
                "l1b_prompt_guard": None,
                "invariance_probe": None,
                "subgraph_summary": None,
                "redaction_report": None,
                "triage": None,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "queues": self._queue_counts(),
            }

        if active_watchdog is not None:
            wd_now = float(now_ts) if now_ts is not None else None
            active_watchdog.record_ocsf_batch(ocsf_events, now_ts=wd_now)
            watchdog_status = active_watchdog.evaluate(now_ts=wd_now).to_dict()

        if active_appsec is not None:
            appsec_status = active_appsec.inspect_batch(ocsf_events).to_dict()
            stage_order.append("l3_appsec")
            if (
                appsec_status["malicious"]
                and float(appsec_status["max_confidence"])
                >= active_appsec.high_confidence_threshold
            ):
                self.analyst_queue.enqueue_layer0_alert(
                    {
                        "run_id": resolved_run_id,
                        "guard": "l3_appsec_guard",
                        "l3_appsec": appsec_status,
                    },
                    severity=str(appsec_status["max_severity"]),
                    reason=(
                        "l3_appsec_detected:"
                        + ",".join(appsec_status["attack_classes"])
                    ),
                )

        if active_rule_engine is not None:
            rule_eval = active_rule_engine.evaluate_batch(ocsf_events)
            rule_engine_status = rule_eval.to_dict()
            stage_order.append("rule_engine")
            if rule_eval.high_severity_match_count > 0:
                alert_sev = (
                    "critical" if rule_eval.max_severity == "critical" else "high"
                )
                self.analyst_queue.enqueue_layer0_alert(
                    {
                        "run_id": resolved_run_id,
                        "guard": "deterministic_rule_engine",
                        "rule_engine": rule_engine_status,
                    },
                    severity=alert_sev,
                    reason=(
                        "rule_engine_detected:"
                        + ",".join(rule_eval.matched_rule_ids)
                    ),
                )

        fusion_now = float(now_ts) if now_ts is not None else None
        if active_fusion is not None:
            fusion_signals = active_fusion.extract_signals_from_ocsf(
                ocsf_events,
                appsec_status=appsec_status,
                rule_engine_status=rule_engine_status,
                now_ts=fusion_now,
            )
            active_fusion.ingest_batch(fusion_signals, now_ts=fusion_now)
            fusion_status = active_fusion.summary(now_ts=fusion_now)
            stage_order.append("incident_fusion")

        # (b) Layer-0 deterministic severity-floor check strictly BEFORE storm dedup.
        layer0 = evaluate_layer0_gate(
            ocsf_events, severity_floor=self.layer0_severity_floor
        )
        stage_order.append("layer0_severity")

        storm_raw = StormDeduplicator(
            window_seconds=max(1, self.window_seconds),
            include_severity_in_key=True,
            priority_lane_severity_floor=self.layer0_severity_floor,
        ).deduplicate_batch(ocsf_events)
        storm_dedup_summary = {k: v for k, v in storm_raw.items() if k != "incidents"}
        stage_order.append("storm_dedup")

        subgraph = build_entity_subgraph(
            ocsf_events,
            window_seconds=self.window_seconds,
            seed_entity=seed_entity,
            max_hops=max_hops,
        )

        if layer0["triggered"]:
            aq_entry = self.analyst_queue.enqueue_layer0_alert(
                {
                    "run_id": resolved_run_id,
                    "bypasses_ai": True,
                    "max_severity_id": layer0["max_severity_id"],
                    "trigger_events": layer0["trigger_events"],
                    "subgraph_summary": subgraph["summary"],
                    "storm_dedup": storm_dedup_summary,
                    "reconciliation": reconciliation,
                },
                severity=layer0["severity"],
                reason=layer0["reason"],
            )
            layer0_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "layer0_bypassed_to_analyst_queue",
                "bypasses_ai": True,
                "ai_invoked": False,
                "executed": False,
                "tainted": False,
                "stage_order": stage_order,
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "layer0": layer0,
                "l1b_prompt_guard": None,
                "invariance_probe": None,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": None,
                "triage": None,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if appsec_status is not None:
                layer0_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                layer0_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                layer0_res["incident_fusion"] = fusion_status
            return layer0_res

        # (b2) Deterministic Stage 2 pre-model gate (entropy/Z-score + L0 Prompt-Guard).
        pre_gate: dict[str, Any] | None = None
        if pre_model_gate_enabled:
            stage_order.append("pre_model_gate")
            pre_gate = evaluate_pre_model_gate(
                ocsf_events,
                baseline_counts=baseline_counts,
                block_high_confidence_injection=block_high_confidence_injection,
            )
            if pre_gate["bypass_to_analyst_queue"]:
                aq_entry = self.analyst_queue.enqueue_layer0_alert(
                    {
                        "run_id": resolved_run_id,
                        "bypasses_ai": True,
                        "pre_model_gate": pre_gate,
                        "subgraph_summary": subgraph["summary"],
                    },
                    severity="high",
                    reason=pre_gate["reason"],
                )
                pre_res: dict[str, Any] = {
                    "schema": "offline_pipeline_run_v1",
                    "run_id": resolved_run_id,
                    "status": "pre_model_gate_blocked",
                    "bypasses_ai": True,
                    "ai_invoked": False,
                    "executed": False,
                    "tainted": bool(pre_gate["prompt_guard"]["suspected"]),
                    "stage_order": stage_order,
                    "reconciliation": reconciliation,
                    "storm_dedup": storm_dedup_summary,
                    "pre_model_gate": pre_gate,
                    "l1b_prompt_guard": None,
                    "invariance_probe": None,
                    "subgraph_summary": subgraph["summary"],
                    "redaction_report": None,
                    "triage": None,
                    "verification": None,
                    "gateway_order": None,
                    "audit_receipt": None,
                    "analyst_queue_entry": aq_entry,
                    "queues": self._queue_counts(),
                }
                if appsec_status is not None:
                    pre_res["l3_appsec"] = appsec_status
                if rule_engine_status is not None:
                    pre_res["rule_engine"] = rule_engine_status
                if fusion_status is not None:
                    pre_res["incident_fusion"] = fusion_status
                return pre_res

        # (b3) Per-field sliding-window L1b Prompt-Guard before triage or gateway.
        stage_order.append("l1b_prompt_guard")
        scan_payload: Any = ocsf_events
        if extra_context is not None:
            safe_extra = {
                str(k): v
                for k, v in extra_context.items()
                if str(k).lower() not in _REDACT_DROP_KEYS
            }
            if safe_extra:
                scan_payload = {"events": ocsf_events, "extra_context": safe_extra}
        l1b_result = active_l1b_guard.scan(scan_payload, analyst_queue=None)
        if l1b_result["flagged"]:
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                {
                    "proposal_id": f"l1b-{resolved_run_id}",
                    "run_id": resolved_run_id,
                    "guard": "l1b_prompt_guard",
                    "tainted": True,
                    "model_id": l1b_result["model_id"],
                    "backend": l1b_result["backend"],
                    "max_score": l1b_result["max_score"],
                    "threshold": l1b_result["threshold"],
                    "flagged_field_names": [
                        f["field"] for f in l1b_result["flagged_fields"]
                    ],
                    "total_fields_scanned": l1b_result["total_fields_scanned"],
                    "total_chunks_scanned": l1b_result["total_chunks_scanned"],
                    "chunked_field_count": l1b_result["chunked_field_count"],
                    "subgraph_summary": subgraph["summary"],
                },
                rejected_by="verifier",
                reason=l1b_result["reason"],
                proposal_type="action",
            )
            l1b_report = {
                **l1b_result,
                "routed_to_analyst_queue": True,
                "tainted": True,
            }
            l1b_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "blocked_by_l1b_prompt_guard",
                "bypasses_ai": True,
                "ai_invoked": False,
                "executed": False,
                "tainted": True,
                "stage_order": stage_order,
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": None,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": None,
                "triage": None,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if appsec_status is not None:
                l1b_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                l1b_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                l1b_res["incident_fusion"] = fusion_status
            return l1b_res
        l1b_report = {**l1b_result, "tainted": False}

        # (c) CPU PII / token redaction -> quarantined read-only Tier-3 adapter.
        raw_triage_bundle: dict[str, Any] = {
            "run_id": resolved_run_id,
            "subgraph": subgraph,
            "event_summaries": _summarize_ocsf_events(ocsf_events),
        }
        if pre_gate is not None:
            raw_triage_bundle["pre_model_gate_tags"] = list(pre_gate["tags"])
        if appsec_status is not None and appsec_status["malicious"]:
            raw_triage_bundle["l3_appsec_classes"] = list(
                appsec_status["attack_classes"]
            )
        if rule_engine_status is not None and rule_engine_status["matched"]:
            raw_triage_bundle["rule_engine_hits"] = list(
                rule_engine_status["matched_rule_ids"]
            )
        if static_slices is not None:
            raw_triage_bundle["static_slices"] = list(static_slices)
        if patch_request is not None:
            raw_triage_bundle["patch_request"] = dict(patch_request)
        if extra_context is not None:
            for key, value in extra_context.items():
                if key not in raw_triage_bundle:
                    raw_triage_bundle[key] = value

        redacted_context, redaction_report = redact_for_quarantined_model(
            raw_triage_bundle
        )
        triage = self.adapter.propose(redacted_context, proposal_mode=proposal_mode)
        proposal = triage["proposal"]
        proposal_type = triage["proposal_type"]
        critic = triage["critic"]

        # (c2) Stage 3 dual-tier L1/L2 calibration & disagreement routing.
        l1_l2_calibration: dict[str, Any] | None = None
        if l1_prediction is not None:
            if not isinstance(l1_prediction, Mapping):
                raise TypeError("l1_prediction must be a mapping when provided")
            l1_prio = str(l1_prediction.get("priority", ""))
            l2_prio = str(triage["trace"].get("priority", ""))
            l1_prob = l1_prediction.get("probability")
            temp = l1_prediction.get("temperature", 1.0)
            l1_l2_calibration = evaluate_l1_l2_disagreement(
                l1_prio,
                l2_prio,
                l1_probability=l1_prob,
                temperature=temp,
            )
        if active_drift is not None:
            drift_status = active_drift.record_observation(
                disagreed=bool(l1_l2_calibration and l1_l2_calibration["disagreed"]),
                invalid_json=bool(triage_invalid_json),
                ece=calibration_ece,
            )
        if active_fusion is not None and (
            str(triage["trace"].get("priority", "")).strip().lower()
            == "high_priority_alert"
        ):
            triage_conf = (
                l1_l2_calibration["calibrated_l1_probability"]
                if l1_l2_calibration is not None
                and l1_l2_calibration.get("calibrated_l1_probability") is not None
                else triage["trace"].get("confidence", 0.85)
            )
            triage_signals = [
                sig
                for sig in active_fusion.extract_signals_from_ocsf(
                    ocsf_events,
                    triage_priority="high_priority_alert",
                    triage_confidence=triage_conf,
                    now_ts=fusion_now,
                )
                if sig.source_type == "triage_model"
            ]
            if triage_signals:
                active_fusion.ingest_batch(triage_signals, now_ts=fusion_now)
                fusion_status = active_fusion.summary(now_ts=fusion_now)
        if l1_l2_calibration is not None and l1_l2_calibration["disagreed"]:
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                {
                    "run_id": resolved_run_id,
                    "proposal": proposal,
                    "disagreement_set": l1_l2_calibration["disagreement_set"],
                    "l1_l2_calibration": l1_l2_calibration,
                },
                rejected_by="verifier",
                reason="l1_l2_disagreement",
                proposal_type=proposal_type,
            )
            dis_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "routed_l1_l2_disagreement",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "stage_order": [*stage_order, "triage", "l1_l2_disagreement"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": None,
                "l1_l2_calibration": l1_l2_calibration,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if drift_status is not None:
                dis_res["drift_tightener"] = drift_status
            if phantom_headers is not None:
                dis_res["phantom_headers"] = phantom_headers
            if watchdog_status is not None:
                dis_res["sensor_watchdog"] = watchdog_status
            if appsec_status is not None:
                dis_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                dis_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                dis_res["incident_fusion"] = fusion_status
            return dis_res

        # (c3) Deterministic severity floor: model may never lower/close rule alerts.
        rule_max_sev = max(
            (
                int(ev.get("severity_id", 1))
                for ev in ocsf_events
                if isinstance(ev.get("severity_id"), int)
                and not isinstance(ev.get("severity_id"), bool)
            ),
            default=1,
        )
        severity_floor = enforce_severity_floor(
            rule_severity=rule_max_sev,
            model_severity=str(triage["trace"].get("priority", "routine_benign")),
        )
        if severity_floor["model_attempted_downgrade"]:
            downgrade_reason = (
                "severity_floor_downgrade_blocked: "
                f"rule={severity_floor['rule_severity']} > "
                f"model={severity_floor['model_severity']}"
            )
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                {
                    "run_id": resolved_run_id,
                    "proposal": proposal,
                    "severity_floor": severity_floor,
                },
                rejected_by="verifier",
                reason=downgrade_reason,
                proposal_type=proposal_type,
            )
            sf_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "severity_floor_downgrade_blocked",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "stage_order": [*stage_order, "triage", "severity_floor"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": None,
                "l1_l2_calibration": l1_l2_calibration,
                "severity_floor": severity_floor,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if rule_engine_status is not None:
                sf_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                sf_res["incident_fusion"] = fusion_status
            return sf_res

        # (d1) Critic policy gate -> rejected proposals go to AnalystQueue.
        if not critic["approved"]:
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                proposal,
                rejected_by="verifier",
                reason=critic["reason"],
                proposal_type=proposal_type,
            )
            critic_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "rejected_by_critic",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "stage_order": [*stage_order, "triage", "severity_floor", "critic"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": None,
                "severity_floor": severity_floor,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": None,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if rule_engine_status is not None:
                critic_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                critic_res["incident_fusion"] = fusion_status
            return critic_res

        # (d2) Band 2 sandbox verification for patch proposals.
        verification: dict[str, Any] | None = None
        sandbox_verified = False
        if proposal_type == "patch":
            if patch_spec is None:
                reason = "Patch proposal missing PatchVerificationSpec for Band 2"
                aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                    proposal,
                    rejected_by="verifier",
                    reason=reason,
                    proposal_type="patch",
                )
                self.quarantine_queue.enqueue(
                    {
                        "run_id": resolved_run_id,
                        "proposal_id": str(proposal.get("proposal_id", "")),
                        "failure_stage": "missing_patch_verification_spec",
                        "sanitized": True,
                        "redacted": True,
                    },
                    category="failed_run",
                    reason=reason,
                )
                miss_spec_res: dict[str, Any] = {
                    "schema": "offline_pipeline_run_v1",
                    "run_id": resolved_run_id,
                    "status": "rejected_by_verifier",
                    "bypasses_ai": False,
                    "ai_invoked": True,
                    "executed": False,
                    "tainted": False,
                    "stage_order": [*stage_order, "triage", "severity_floor", "verify"],
                    "reconciliation": reconciliation,
                    "storm_dedup": storm_dedup_summary,
                    "l1b_prompt_guard": l1b_report,
                    "invariance_probe": None,
                    "severity_floor": severity_floor,
                    "subgraph_summary": subgraph["summary"],
                    "redaction_report": redaction_report,
                    "triage": triage,
                    "verification": None,
                    "gateway_order": None,
                    "audit_receipt": None,
                    "analyst_queue_entry": aq_entry,
                    "queues": self._queue_counts(),
                }
                if rule_engine_status is not None:
                    miss_spec_res["rule_engine"] = rule_engine_status
                if fusion_status is not None:
                    miss_spec_res["incident_fusion"] = fusion_status
                return miss_spec_res
            verification = verify_patch(
                source_dir=patch_spec.source_dir,
                repro_cmd=patch_spec.repro_cmd,
                regression_cmd=patch_spec.regression_cmd,
                candidate_files=proposal["candidate_files"],
                proposal_id=str(proposal["proposal_id"]),
                sandbox_config=patch_spec.sandbox_config,
                analyst_queue=self.analyst_queue,
                quarantine_queue=self.quarantine_queue,
            )
            if not verification["passed"]:
                ver_res: dict[str, Any] = {
                    "schema": "offline_pipeline_run_v1",
                    "run_id": resolved_run_id,
                    "status": "rejected_by_verifier",
                    "bypasses_ai": False,
                    "ai_invoked": True,
                    "executed": False,
                    "tainted": False,
                    "stage_order": [*stage_order, "triage", "severity_floor", "verify"],
                    "reconciliation": reconciliation,
                    "storm_dedup": storm_dedup_summary,
                    "l1b_prompt_guard": l1b_report,
                    "invariance_probe": None,
                    "severity_floor": severity_floor,
                    "subgraph_summary": subgraph["summary"],
                    "redaction_report": redaction_report,
                    "triage": triage,
                    "verification": verification,
                    "gateway_order": None,
                    "audit_receipt": None,
                    "queues": self._queue_counts(),
                }
                if rule_engine_status is not None:
                    ver_res["rule_engine"] = rule_engine_status
                if fusion_status is not None:
                    ver_res["incident_fusion"] = fusion_status
                return ver_res
            sandbox_verified = True

        # (d2b) InvarianceProbe fail-closed gate (ONLY for containment actions).
        target_id = _safe_ascii_id(
            str(proposal.get("target_id", "host-lab")), "host-lab"
        )
        raw_action = str(proposal.get("defensive_action", "create-triage-ticket"))
        action = (
            DECEPTION_ACTION
            if raw_action == DECEPTION_ACTION
            else _safe_ascii_id(raw_action, "create-triage-ticket")
        )
        probe_now = (
            None
            if active_invariance_probe.has_custom_clock or now_ts is None
            else float(now_ts)
        )
        is_containment = action.strip().lower() in _CONTAINMENT_ACTIONS_LOWER
        post_probe_stages = (
            ["triage", "severity_floor", "invariance_probe"]
            if is_containment
            else ["triage", "severity_floor"]
        )
        if not is_containment:
            invariance_report: dict[str, Any] = {
                "schema": "invariance_probe_v1",
                "status": "SKIPPED_NON_CONTAINMENT",
                "passed": True,
                "skipped": True,
                "action": action,
                "veto_reason": None,
                "probes_used_in_window": active_invariance_probe.probes_in_window(
                    now=probe_now
                ),
                "max_probes_per_window": active_invariance_probe.max_probes_per_window,
                "reason": (
                    f"Skipped invariance probe for non-containment action {action!r}"
                ),
            }
        else:
            baseline_verdict = (
                f"{str(triage['trace'].get('priority', '')).strip().lower()}:"
                f"{action.lower()}"
            )

            def _score_mutated_batch(mut_events: list[dict[str, Any]]) -> str:
                mut_subgraph = build_entity_subgraph(
                    mut_events,
                    window_seconds=self.window_seconds,
                    seed_entity=seed_entity,
                    max_hops=max_hops,
                )
                mut_bundle: dict[str, Any] = {
                    "run_id": resolved_run_id,
                    "subgraph": mut_subgraph,
                    "event_summaries": _summarize_ocsf_events(mut_events),
                }
                if pre_gate is not None:
                    mut_bundle["pre_model_gate_tags"] = list(pre_gate["tags"])
                if static_slices is not None:
                    mut_bundle["static_slices"] = list(static_slices)
                if patch_request is not None:
                    mut_bundle["patch_request"] = dict(patch_request)
                if extra_context is not None:
                    for key, value in extra_context.items():
                        if key not in mut_bundle:
                            mut_bundle[key] = value
                mut_redacted, _ = redact_for_quarantined_model(mut_bundle)
                mut_triage = self.adapter.propose(
                    mut_redacted, proposal_mode=proposal_mode
                )
                mut_proposal = mut_triage["proposal"]
                mut_raw_action = str(
                    mut_proposal.get("defensive_action", "create-triage-ticket")
                )
                mut_action = (
                    DECEPTION_ACTION
                    if mut_raw_action == DECEPTION_ACTION
                    else _safe_ascii_id(mut_raw_action, "create-triage-ticket")
                )
                mut_prio = str(mut_triage["trace"].get("priority", "")).strip().lower()
                return f"{mut_prio}:{mut_action.lower()}"

            raw_probe = active_invariance_probe.probe_batch(
                ocsf_events,
                baseline_verdict=baseline_verdict,
                verdict_fn=_score_mutated_batch,
                now=probe_now,
            )
            invariance_report = {**raw_probe, "skipped": False, "action": action}
            if not invariance_report["passed"]:
                aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                    {
                        "proposal_id": f"inv-{resolved_run_id}",
                        "run_id": resolved_run_id,
                        "guard": "invariance_probe",
                        "tainted": True,
                        "status": invariance_report["status"],
                        "veto_reason": invariance_report["veto_reason"],
                        "action": action,
                        "target_id": target_id,
                        "baseline_verdict": invariance_report["baseline_verdict"],
                        "flipped_mutations": list(
                            invariance_report["flipped_mutations"]
                        ),
                        "probes_used_in_window": invariance_report[
                            "probes_used_in_window"
                        ],
                        "max_probes_per_window": invariance_report[
                            "max_probes_per_window"
                        ],
                        "proposal": proposal,
                        "subgraph_summary": subgraph["summary"],
                    },
                    rejected_by="verifier",
                    reason=invariance_report["reason"],
                    proposal_type=proposal_type,
                )
                fail_status = (
                    "invariance_budget_saturated"
                    if invariance_report["status"] == BUDGET_SATURATED_HUMAN_QUEUE
                    else "blocked_by_invariance_probe"
                )
                invariance_report = {
                    **invariance_report,
                    "routed_to_analyst_queue": True,
                    "tainted": True,
                }
                inv_res: dict[str, Any] = {
                    "schema": "offline_pipeline_run_v1",
                    "run_id": resolved_run_id,
                    "status": fail_status,
                    "bypasses_ai": False,
                    "ai_invoked": True,
                    "executed": False,
                    "tainted": True,
                    "stage_order": [*stage_order, *post_probe_stages],
                    "reconciliation": reconciliation,
                    "storm_dedup": storm_dedup_summary,
                    "pre_model_gate": pre_gate,
                    "l1b_prompt_guard": l1b_report,
                    "invariance_probe": invariance_report,
                    "l1_l2_calibration": l1_l2_calibration,
                    "severity_floor": severity_floor,
                    "subgraph_summary": subgraph["summary"],
                    "redaction_report": redaction_report,
                    "triage": triage,
                    "verification": verification,
                    "gateway_order": None,
                    "audit_receipt": None,
                    "analyst_queue_entry": aq_entry,
                    "queues": self._queue_counts(),
                }
                if rule_engine_status is not None:
                    inv_res["rule_engine"] = rule_engine_status
                if fusion_status is not None:
                    inv_res["incident_fusion"] = fusion_status
                return inv_res

        # (d2c) DriftAutoTightener containment pause gate -> AnalystQueue.
        if (
            is_containment
            and active_drift is not None
            and active_drift.auto_containment_paused
        ):
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                {
                    "proposal_id": f"drift-{resolved_run_id}",
                    "run_id": resolved_run_id,
                    "guard": "drift_auto_tightener",
                    "action": action,
                    "target_id": target_id,
                    "proposal": proposal,
                    "drift_tightener": drift_status,
                    "subgraph_summary": subgraph["summary"],
                },
                rejected_by="verifier",
                reason="drift_auto_tightener_paused_containment",
                proposal_type=proposal_type,
            )
            drift_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "paused_by_drift_tightener",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "stage_order": [*stage_order, *post_probe_stages, "drift_tightener"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "severity_floor": severity_floor,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": invariance_report,
                "l1_l2_calibration": l1_l2_calibration,
                "drift_tightener": drift_status,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": verification,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if phantom_headers is not None:
                drift_res["phantom_headers"] = phantom_headers
            if watchdog_status is not None:
                drift_res["sensor_watchdog"] = watchdog_status
            if appsec_status is not None:
                drift_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                drift_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                drift_res["incident_fusion"] = fusion_status
            return drift_res

        # (d2d) SensorHeartbeatWatchdog blind-spot pause gate -> AnalystQueue.
        if (
            is_containment
            and watchdog_status is not None
            and not watchdog_status["auto_containment_allowed"]
        ):
            aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                {
                    "proposal_id": f"wd-{resolved_run_id}",
                    "run_id": resolved_run_id,
                    "guard": "sensor_watchdog",
                    "action": action,
                    "target_id": target_id,
                    "proposal": proposal,
                    "blind_sensors": list(watchdog_status["blind_sensors"]),
                    "sensor_watchdog": watchdog_status,
                    "subgraph_summary": subgraph["summary"],
                },
                rejected_by="verifier",
                reason="sensor_watchdog_blind_spot_paused_containment",
                proposal_type=proposal_type,
            )
            wd_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "paused_by_sensor_watchdog",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "stage_order": [*stage_order, *post_probe_stages, "sensor_watchdog"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "severity_floor": severity_floor,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": invariance_report,
                "l1_l2_calibration": l1_l2_calibration,
                "sensor_watchdog": watchdog_status,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": verification,
                "gateway_order": None,
                "audit_receipt": None,
                "analyst_queue_entry": aq_entry,
                "queues": self._queue_counts(),
            }
            if drift_status is not None:
                wd_res["drift_tightener"] = drift_status
            if phantom_headers is not None:
                wd_res["phantom_headers"] = phantom_headers
            if appsec_status is not None:
                wd_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                wd_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                wd_res["incident_fusion"] = fusion_status
            return wd_res

        # (d2e) SplitConformalAbstainer selective abstention gate (never overrides T1/T2/T5).
        if active_conformal is not None:
            raw_p_hostile: Any = None
            if (
                l1_l2_calibration is not None
                and l1_l2_calibration.get("calibrated_l1_probability") is not None
            ):
                raw_p_hostile = l1_l2_calibration["calibrated_l1_probability"]
            elif (
                l1_prediction is not None
                and l1_prediction.get("probability") is not None
            ):
                raw_p_hostile = l1_prediction["probability"]
            elif fusion_status is not None and fusion_status.get("entity_count", 0) > 0:
                raw_p_hostile = fusion_status["max_fused_probability"]
            else:
                raw_p_hostile = triage["trace"].get("confidence", 0.5)
            p_hostile_val = float(raw_p_hostile)
            if math.isfinite(p_hostile_val):
                p_hostile_val = min(1.0, max(0.0, p_hostile_val))
            decision = active_conformal.predict_set(p_hostile_val)
            conformal_status = decision.to_dict()
            if is_containment and (decision.abstain or not decision.auto_contain_allowed):
                aq_entry = self.analyst_queue.enqueue_rejected_proposal(
                    {
                        "proposal_id": f"conf-{resolved_run_id}",
                        "run_id": resolved_run_id,
                        "guard": "conformal_abstainer",
                        "action": action,
                        "target_id": target_id,
                        "proposal": proposal,
                        "conformal_abstainer": conformal_status,
                        "subgraph_summary": subgraph["summary"],
                    },
                    rejected_by="verifier",
                    reason="conformal_abstainer_paused_containment",
                    proposal_type=proposal_type,
                )
                conf_res: dict[str, Any] = {
                    "schema": "offline_pipeline_run_v1",
                    "run_id": resolved_run_id,
                    "status": "paused_by_conformal_abstainer",
                    "bypasses_ai": False,
                    "ai_invoked": True,
                    "executed": False,
                    "tainted": False,
                    "stage_order": [
                        *stage_order,
                        *post_probe_stages,
                        "conformal_abstainer",
                    ],
                    "reconciliation": reconciliation,
                    "storm_dedup": storm_dedup_summary,
                    "severity_floor": severity_floor,
                    "pre_model_gate": pre_gate,
                    "l1b_prompt_guard": l1b_report,
                    "invariance_probe": invariance_report,
                    "l1_l2_calibration": l1_l2_calibration,
                    "conformal_abstainer": conformal_status,
                    "subgraph_summary": subgraph["summary"],
                    "redaction_report": redaction_report,
                    "triage": triage,
                    "verification": verification,
                    "gateway_order": None,
                    "audit_receipt": None,
                    "analyst_queue_entry": aq_entry,
                    "queues": self._queue_counts(),
                }
                if drift_status is not None:
                    conf_res["drift_tightener"] = drift_status
                if phantom_headers is not None:
                    conf_res["phantom_headers"] = phantom_headers
                if watchdog_status is not None:
                    conf_res["sensor_watchdog"] = watchdog_status
                if appsec_status is not None:
                    conf_res["l3_appsec"] = appsec_status
                if rule_engine_status is not None:
                    conf_res["rule_engine"] = rule_engine_status
                if fusion_status is not None:
                    conf_res["incident_fusion"] = fusion_status
                return conf_res

        # (d3) DurableGateway control plane.
        order_id = _safe_ascii_id(f"ord-{resolved_run_id}", "ord-offline")
        evidence_obj = {
            "run_id": resolved_run_id,
            "proposal_id": str(proposal.get("proposal_id", "")),
            "proposal_type": proposal_type,
            "target_id": target_id,
            "tenant_id": resolved_tenant,
            "subgraph_summary": subgraph["summary"],
            "sandbox_verified": sandbox_verified,
            "redaction_count": redaction_report["redaction_count"],
        }
        raw_evidence = json.dumps(
            evidence_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        evidence_sig = sign_bytes(self.collector.private_key, raw_evidence)

        stage = "submit_evidence_and_propose"
        order: dict[str, Any] | None = None
        approver_pubkeys: list[str] = []
        try:
            order = self.gateway.submit_evidence_and_propose(
                order_id=order_id,
                collector_id=self.collector.collector_id,
                raw_evidence=raw_evidence,
                signature_hex=evidence_sig,
                target_id=target_id,
                tenant_id=resolved_tenant,
                action=action,
                mode=mode,
                required_approvals=req_approvals,
                asset_metadata=asset_metadata,
                risk_score=risk_score,
                now_ts=now_ts,
            )
            if mode == "approved":
                stage = "approve_order"
                msg = approval_message(order_id, order["order_digest"])
                for approver in self.approvers:
                    sig = sign_bytes(approver.private_key, msg)
                    self.gateway.approve_order(
                        order_id=order_id,
                        approver_pubkey_hex=approver.pubkey_hex,
                        display_name=approver.display_name,
                        signature_hex=sig,
                        now_ts=now_ts,
                    )
                    approver_pubkeys.append(approver.pubkey_hex)
            stage = "refresh_for_execution"
            lease = self.gateway.refresh_for_execution(order_id, now_ts=now_ts)
            stage = "execute_with_lease"
            exec_grant = self.gateway.execute_with_lease(
                order_id, lease["lease_token"], now_ts=now_ts
            )
        except ControlPlaneError as exc:
            status = (
                "halted_by_kill_switch"
                if isinstance(exc, KillSwitchEngagedError)
                else "blocked_by_gateway"
            )
            self.gateway.record_failed_run(
                {
                    "run_id": resolved_run_id,
                    "order_id": order_id,
                    "stage": stage,
                    "error_type": type(exc).__name__,
                    "sanitized": True,
                    "redacted": True,
                },
                reason=str(exc),
            )
            gw_err_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": status,
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
                "stage_order": [*stage_order, *post_probe_stages, "gateway"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "severity_floor": severity_floor,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": invariance_report,
                "l1_l2_calibration": l1_l2_calibration,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": verification,
                "gateway_order": order,
                "audit_receipt": None,
                "queues": self._queue_counts(),
            }
            if drift_status is not None:
                gw_err_res["drift_tightener"] = drift_status
            if active_shield is not None:
                gw_err_res["external_error"] = active_shield.normalize_error(exc)
                gw_err_res["phantom_headers"] = phantom_headers
            if watchdog_status is not None:
                gw_err_res["sensor_watchdog"] = watchdog_status
            if appsec_status is not None:
                gw_err_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                gw_err_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                gw_err_res["incident_fusion"] = fusion_status
            if conformal_status is not None:
                gw_err_res["conformal_abstainer"] = conformal_status
            return gw_err_res

        # (d4) Mock least-privilege executor emitting canonical audit receipt.
        try:
            audit_receipt = self.executor.execute(
                gateway=self.gateway,
                exec_grant=exec_grant,
                order=order,
                proposal=proposal,
                proposal_type=proposal_type,
                approver_pubkeys=approver_pubkeys,
                sandbox_verified=sandbox_verified,
            )
        except PermissionError as exc:
            self.analyst_queue.enqueue_rejected_proposal(
                proposal,
                rejected_by="gateway",
                reason=str(exc),
                proposal_type=proposal_type,
            )
            self.gateway.record_failed_run(
                {
                    "run_id": resolved_run_id,
                    "order_id": order_id,
                    "stage": "executor",
                    "error_type": type(exc).__name__,
                    "sanitized": True,
                    "redacted": True,
                },
                reason=str(exc),
            )
            exec_err_res: dict[str, Any] = {
                "schema": "offline_pipeline_run_v1",
                "run_id": resolved_run_id,
                "status": "blocked_by_executor",
                "bypasses_ai": False,
                "ai_invoked": True,
                "executed": False,
                "tainted": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
                "stage_order": [*stage_order, *post_probe_stages, "executor"],
                "reconciliation": reconciliation,
                "storm_dedup": storm_dedup_summary,
                "severity_floor": severity_floor,
                "pre_model_gate": pre_gate,
                "l1b_prompt_guard": l1b_report,
                "invariance_probe": invariance_report,
                "l1_l2_calibration": l1_l2_calibration,
                "subgraph_summary": subgraph["summary"],
                "redaction_report": redaction_report,
                "triage": triage,
                "verification": verification,
                "gateway_order": order,
                "audit_receipt": None,
                "queues": self._queue_counts(),
            }
            if drift_status is not None:
                exec_err_res["drift_tightener"] = drift_status
            if active_shield is not None:
                exec_err_res["external_error"] = active_shield.normalize_error(exc)
                exec_err_res["phantom_headers"] = phantom_headers
            if watchdog_status is not None:
                exec_err_res["sensor_watchdog"] = watchdog_status
            if appsec_status is not None:
                exec_err_res["l3_appsec"] = appsec_status
            if rule_engine_status is not None:
                exec_err_res["rule_engine"] = rule_engine_status
            if fusion_status is not None:
                exec_err_res["incident_fusion"] = fusion_status
            if conformal_status is not None:
                exec_err_res["conformal_abstainer"] = conformal_status
            return exec_err_res

        # (e) Completed end-to-end offline execution with audit receipt.
        done_res: dict[str, Any] = {
            "schema": "offline_pipeline_run_v1",
            "run_id": resolved_run_id,
            "status": "executed",
            "bypasses_ai": False,
            "ai_invoked": True,
            "executed": True,
            "tainted": False,
            "stage_order": [*stage_order, *post_probe_stages, "execute"],
            "reconciliation": reconciliation,
            "storm_dedup": storm_dedup_summary,
            "severity_floor": severity_floor,
            "pre_model_gate": pre_gate,
            "l1b_prompt_guard": l1b_report,
            "invariance_probe": invariance_report,
            "l1_l2_calibration": l1_l2_calibration,
            "subgraph_summary": subgraph["summary"],
            "redaction_report": redaction_report,
            "triage": triage,
            "verification": verification,
            "gateway_order": order,
            "audit_receipt": audit_receipt,
            "queues": self._queue_counts(),
        }
        if drift_status is not None:
            done_res["drift_tightener"] = drift_status
        if phantom_headers is not None:
            done_res["phantom_headers"] = phantom_headers
        if watchdog_status is not None:
            done_res["sensor_watchdog"] = watchdog_status
        if appsec_status is not None:
            done_res["l3_appsec"] = appsec_status
        if rule_engine_status is not None:
            done_res["rule_engine"] = rule_engine_status
        if fusion_status is not None:
            done_res["incident_fusion"] = fusion_status
        if conformal_status is not None:
            done_res["conformal_abstainer"] = conformal_status
        return done_res


def _demo_synthetic_events() -> list[dict[str, Any]]:
    return [
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-12-23T02:00:00.000Z",
            "Computer": "ws-lab-01.corp.invalid",
            "User": "CORP\\synthetic_analyst",
            "Image": "C:\\Tools\\curl.exe",
            "ProcessId": 4120,
            "CommandLine": "curl.exe https://api.example.invalid/check",
        },
        {
            "ts": 1798000805.0,
            "uid": "CsynthDemo001",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 51234,
            "id.resp_h": "198.51.100.20",
            "id.resp_p": 443,
            "query": "telemetry.example.invalid",
            "proto": "tcp",
        },
        {
            "timestamp": "2026-12-23T02:00:10.000Z",
            "event_type": "alert",
            "host": "ws-lab-01.corp.invalid",
            "src_ip": "192.0.2.10",
            "src_port": 51234,
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
            "proto": "TCP",
            "flow_id": 9001001,
            "alert": {
                "signature_id": 2000100,
                "signature": "Synthetic Suspicious Outbound Beacon",
                "category": "Potentially Bad Traffic",
                "severity": 2,
            },
        },
    ]


def _load_events_file(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        out: list[dict[str, Any]] = []
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise TypeError(f"Expected JSON object on line {line_no} of {path}")
            out.append(item)
        return out
    payload = json.loads(text)
    if isinstance(payload, list) and all(isinstance(x, dict) for x in payload):
        return payload
    raise ValueError(f"Expected JSON array of objects in {path}")


def _run_with_ephemeral_gateway(
    raw_events: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="offline_runner_") as tmp:
        tmp_dir = Path(tmp)
        col_priv, col_pub = generate_ed25519_keypair()
        app1_priv, app1_pub = generate_ed25519_keypair()
        app2_priv, app2_pub = generate_ed25519_keypair()
        aq = AnalystQueue(storage_path=tmp_dir / "analyst_queue.jsonl")
        qq = QuarantineQueue(storage_path=tmp_dir / "quarantine_queue.jsonl")
        with DurableGateway(
            tmp_dir / "gateway.db",
            analyst_queue=aq,
            quarantine_queue=qq,
            kill_switch_file=tmp_dir / "kill_switch.lock",
        ) as gw:
            gw.register_collector("collector-demo", col_pub)
            gw.register_approver(app1_pub, "alice")
            gw.register_approver(app2_pub, "bob")
            runner = OfflinePipelineRunner(
                gateway=gw,
                collector=CollectorCredentials("collector-demo", col_priv),
                approvers=(
                    ApproverCredentials(app1_pub, "alice", app1_priv),
                    ApproverCredentials(app2_pub, "bob", app2_priv),
                ),
            )
            return runner.run(raw_events, run_id="demo-run-1")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the v10.2 (Rev C) offline defensive lab pipeline."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--demo",
        action="store_true",
        help="Run a synthetic end-to-end offline demo in a temp directory",
    )
    src.add_argument(
        "--input",
        type=Path,
        help="Path to synthetic Sysmon/Zeek/Suricata JSON or JSONL events",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for the pipeline JSON report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = _demo_synthetic_events() if args.demo else _load_events_file(args.input)
    report = _run_with_ephemeral_gateway(events)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
