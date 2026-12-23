"""Read-only, zero-tool, zero-credential Tier-3 defensive role contracts.

PROTOTYPE / LAB — strictly defensive role interfaces (`Tracer`, `Patcher`,
`Critic`, `RuleWriter`) plus a deterministic offline CPU stub backend.
Every role enforces `AdvisorGate(offline_mode=True)` so external Advisor API
egress is hard-blocked in offline mode.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from gateway.durable_gateway import validate_ascii_identifier
from gateway.rev_c_controls import (
    AdvisorBlockedError,
    AdvisorGate,
    ControlPlaneError,
)

FORBIDDEN_ROLE_KEYS: frozenset[str] = frozenset(
    {
        "tools",
        "tool_calls",
        "tool_definitions",
        "functions",
        "function_call",
        "credentials",
        "api_key",
        "api_keys",
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "secret",
        "secrets",
        "password",
        "passwords",
        "authorization",
        "cookie",
        "cookies",
        "private_key",
        "ssh_key",
        "aws_secret_access_key",
        "shell",
        "subprocess",
        "filesystem_write",
        "network_client",
    }
)

TRACER_PRIORITIES: frozenset[str] = frozenset(
    {"high_priority_alert", "routine_benign"}
)
TRACER_NEXT_ROLES: frozenset[str] = frozenset(
    {"Patcher", "RuleWriter", "AnalystQueue", "none"}
)
CRITIC_RISK_LEVELS: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
RULE_FORMATS: frozenset[str] = frozenset({"sigma", "suricata", "yara"})
RULE_SEVERITIES: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)

_UNSAFE_DEFENSIVE_ACTIONS: frozenset[str] = frozenset(
    {"disable-logging", "delete-all", "allow-any", "shell-exec", "disable-auth"}
)
_UNSAFE_PATCH_PATTERNS: tuple[str, ...] = (
    "shell=True",
    "eval(",
    "exec(",
    "0.0.0.0/0",
)
_SANITIZE_ID_RE = re.compile(r"[^A-Za-z0-9._:@-]+")


class RoleContractError(ControlPlaneError):
    """Raised when a read-only/zero-tool/zero-credential or schema check fails."""


@dataclass(frozen=True)
class RoleCapabilityPolicy:
    """Immutable capability policy enforcing read-only, zero-tool isolation."""

    read_only: bool = True
    tools_enabled: bool = False
    credentials_enabled: bool = False
    network_egress_enabled: bool = False

    def __post_init__(self) -> None:
        if self.read_only is not True:
            raise RoleContractError("Tier-3 role contract requires read_only=True")
        if self.tools_enabled is not False:
            raise RoleContractError("Tier-3 role contract requires tools_enabled=False")
        if self.credentials_enabled is not False:
            raise RoleContractError(
                "Tier-3 role contract requires credentials_enabled=False"
            )
        if self.network_egress_enabled is not False:
            raise RoleContractError(
                "Tier-3 role contract requires network_egress_enabled=False"
            )


def _scan_forbidden_and_callables(node: Any, prefix: str = "") -> None:
    if callable(node):
        loc = prefix or "<root>"
        raise RoleContractError(
            f"Callable value rejected at {loc!r}: Tier-3 roles allow zero tools"
        )
    if isinstance(node, Mapping):
        for key, value in node.items():
            key_str = str(key)
            key_path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_ROLE_KEYS:
                raise RoleContractError(
                    f"Forbidden key {key_path!r} violates zero-tool/zero-credential "
                    "contract"
                )
            _scan_forbidden_and_callables(value, key_path)
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            _scan_forbidden_and_callables(item, f"{prefix}[{idx}]")


def _require_str(value: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(
            f"Expected str for {field_name!r}, got {type(value).__name__}"
        )
    if not allow_empty and not value.strip():
        raise RoleContractError(f"Field {field_name!r} must not be blank")
    return value


def _require_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise RoleContractError(f"Field {field_name!r} must be a list of strings")
    return list(value)


def _require_safe_relative_path(rel_path: str) -> str:
    if not isinstance(rel_path, str):
        raise TypeError(
            f"Expected str relative path, got {type(rel_path).__name__}"
        )
    cleaned = rel_path.strip()
    if not cleaned:
        raise RoleContractError("Candidate file path must not be blank")
    if "\\" in cleaned or cleaned.startswith("/"):
        raise RoleContractError(
            f"Disallowed absolute or backslash path in patch output: {rel_path!r}"
        )
    path = Path(cleaned)
    if path.is_absolute() or any(part == ".." for part in path.parts):
        raise RoleContractError(
            f"Path traversal blocked in patch output: {rel_path!r}"
        )
    return cleaned


def _safe_ascii_id(raw: str, fallback: str) -> str:
    cleaned = _SANITIZE_ID_RE.sub("-", raw.strip()).strip("-._:@")
    if not cleaned or not cleaned[0].isalnum():
        return fallback
    return cleaned[:64]


def validate_quarantined_role_context(context: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce sanitized, zero-tool, zero-credential input contract for roles."""
    if not isinstance(context, Mapping):
        raise TypeError(
            f"Expected mapping role context, got {type(context).__name__}"
        )
    _scan_forbidden_and_callables(context)

    if (
        context.get("redacted") is False
        or context.get("sanitized") is False
        or context.get("contains_pii") is True
        or context.get("has_secrets") is True
    ):
        raise RoleContractError(
            "Unredacted, PII-bearing, or secret-bearing context rejected by Tier-3 role"
        )
    if context.get("redacted") is not True and context.get("sanitized") is not True:
        raise RoleContractError(
            "Tier-3 role context must be explicitly redacted=True or sanitized=True"
        )
    return copy.deepcopy(dict(context))


def _validate_common_output(
    output: Mapping[str, Any],
    *,
    expected_schema: str,
    expected_role: str,
) -> dict[str, Any]:
    if not isinstance(output, Mapping):
        raise TypeError(
            f"Expected mapping output from {expected_role}, got {type(output).__name__}"
        )
    _scan_forbidden_and_callables(output)
    if output.get("schema") != expected_schema:
        raise RoleContractError(
            f"{expected_role} output schema must be {expected_schema!r}, "
            f"got {output.get('schema')!r}"
        )
    if output.get("role") != expected_role:
        raise RoleContractError(
            f"{expected_role} output role must be {expected_role!r}, "
            f"got {output.get('role')!r}"
        )
    if output.get("read_only") is not True:
        raise RoleContractError(f"{expected_role} output must set read_only=True")
    return copy.deepcopy(dict(output))


def validate_tracer_output(output: Mapping[str, Any]) -> dict[str, Any]:
    """Validate structured output emitted by the `Tracer` role."""
    cleaned = _validate_common_output(
        output, expected_schema="tier3_tracer_v1", expected_role="Tracer"
    )
    priority = _require_str(cleaned.get("priority"), "priority")
    if priority not in TRACER_PRIORITIES:
        raise RoleContractError(f"Invalid Tracer priority: {priority!r}")
    _require_str(cleaned.get("root_cause_summary"), "root_cause_summary")
    _require_str_list(cleaned.get("correlated_entities"), "correlated_entities")
    _require_str_list(cleaned.get("mitre_hints"), "mitre_hints")
    next_role = _require_str(
        cleaned.get("recommended_next_role"), "recommended_next_role"
    )
    if next_role not in TRACER_NEXT_ROLES:
        raise RoleContractError(
            f"Invalid Tracer recommended_next_role: {next_role!r}"
        )
    conf = cleaned.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        raise RoleContractError(
            f"Tracer confidence must be numeric (non-bool), got {type(conf).__name__}"
        )
    if not (0.0 <= float(conf) <= 1.0):
        raise RoleContractError(f"Tracer confidence out of [0.0, 1.0]: {conf!r}")
    cleaned["confidence"] = float(conf)
    return cleaned


def validate_patcher_output(output: Mapping[str, Any]) -> dict[str, Any]:
    """Validate structured output emitted by the `Patcher` role."""
    cleaned = _validate_common_output(
        output, expected_schema="tier3_patcher_v1", expected_role="Patcher"
    )
    try:
        validate_ascii_identifier(cleaned.get("proposal_id"), "proposal_id")
        validate_ascii_identifier(cleaned.get("target_id"), "target_id")
        validate_ascii_identifier(cleaned.get("defensive_action"), "defensive_action")
    except (ControlPlaneError, TypeError) as exc:
        raise RoleContractError(str(exc)) from exc

    if cleaned.get("proposal_type") != "patch":
        raise RoleContractError("Patcher output must set proposal_type='patch'")
    _require_str(cleaned.get("summary"), "summary")
    _require_str(cleaned.get("unified_diff"), "unified_diff", allow_empty=True)

    candidate_files = cleaned.get("candidate_files")
    if not isinstance(candidate_files, Mapping) or not candidate_files:
        raise RoleContractError(
            "Patcher candidate_files must be a non-empty mapping of path -> content"
        )
    validated_files: dict[str, str] = {}
    for rel_path, content in candidate_files.items():
        safe_path = _require_safe_relative_path(rel_path)
        if not isinstance(content, str):
            raise RoleContractError(
                f"Patcher file content for {rel_path!r} must be str"
            )
        validated_files[safe_path] = content
    cleaned["candidate_files"] = validated_files
    return cleaned


def validate_critic_output(output: Mapping[str, Any]) -> dict[str, Any]:
    """Validate structured output emitted by the `Critic` role."""
    cleaned = _validate_common_output(
        output, expected_schema="tier3_critic_v1", expected_role="Critic"
    )
    _require_str(cleaned.get("proposal_id"), "proposal_id")
    if not isinstance(cleaned.get("approved"), bool):
        raise RoleContractError("Critic approved field must be a bool")
    risk_level = _require_str(cleaned.get("risk_level"), "risk_level")
    if risk_level not in CRITIC_RISK_LEVELS:
        raise RoleContractError(f"Invalid Critic risk_level: {risk_level!r}")
    _require_str_list(cleaned.get("findings"), "findings")
    _require_str(cleaned.get("reason"), "reason")
    return cleaned


def validate_rule_writer_output(output: Mapping[str, Any]) -> dict[str, Any]:
    """Validate structured output emitted by the `RuleWriter` role."""
    cleaned = _validate_common_output(
        output, expected_schema="tier3_rule_writer_v1", expected_role="RuleWriter"
    )
    try:
        validate_ascii_identifier(cleaned.get("proposal_id"), "proposal_id")
        validate_ascii_identifier(cleaned.get("target_id"), "target_id")
        validate_ascii_identifier(cleaned.get("defensive_action"), "defensive_action")
    except (ControlPlaneError, TypeError) as exc:
        raise RoleContractError(str(exc)) from exc

    if cleaned.get("proposal_type") != "rule":
        raise RoleContractError("RuleWriter output must set proposal_type='rule'")
    rule_format = _require_str(cleaned.get("rule_format"), "rule_format")
    if rule_format not in RULE_FORMATS:
        raise RoleContractError(f"Invalid RuleWriter rule_format: {rule_format!r}")
    _require_str(cleaned.get("rule_title"), "rule_title")
    severity = _require_str(cleaned.get("severity"), "severity")
    if severity not in RULE_SEVERITIES:
        raise RoleContractError(f"Invalid RuleWriter severity: {severity!r}")
    _require_str(cleaned.get("rule_body"), "rule_body")
    _require_str_list(cleaned.get("mitre_tags"), "mitre_tags")
    return cleaned


class Tier3ModelBackend(Protocol):
    """Protocol implemented by quarantined read-only Tier-3 model backends."""

    def run_tracer(self, context: Mapping[str, Any]) -> dict[str, Any]: ...

    def run_patcher(self, context: Mapping[str, Any]) -> dict[str, Any]: ...

    def run_critic(self, context: Mapping[str, Any]) -> dict[str, Any]: ...

    def run_rule_writer(self, context: Mapping[str, Any]) -> dict[str, Any]: ...


class DeterministicOfflineStubBackend:
    """Deterministic zero-tool, zero-credential CPU stub for integration tests."""

    def __init__(
        self,
        *,
        critic_force_reject: bool = False,
        critic_reject_reason: str = "Critic policy rejection",
    ) -> None:
        self.critic_force_reject = bool(critic_force_reject)
        self.critic_reject_reason = critic_reject_reason
        self.observed_inputs: list[dict[str, Any]] = []

    def _record(self, role: str, context: Mapping[str, Any]) -> None:
        self.observed_inputs.append(
            {"role": role, "context": copy.deepcopy(dict(context))}
        )

    def _derive_target_id(self, context: Mapping[str, Any]) -> str:
        explicit = context.get("target_id")
        if isinstance(explicit, str) and explicit.strip():
            return _safe_ascii_id(explicit, "host-lab")
        subgraph = context.get("subgraph")
        if isinstance(subgraph, Mapping):
            nodes = subgraph.get("nodes", [])
            if isinstance(nodes, Sequence):
                for preferred in ("host", "ip", "domain"):
                    for node in nodes:
                        if isinstance(node, Mapping) and node.get("type") == preferred:
                            val = node.get("value")
                            if isinstance(val, str) and val.strip():
                                return _safe_ascii_id(val, "host-lab")
        return "host-lab"

    def run_tracer(self, context: Mapping[str, Any]) -> dict[str, Any]:
        self._record("Tracer", context)
        subgraph = (
            context.get("subgraph")
            if isinstance(context.get("subgraph"), Mapping)
            else {}
        )
        nodes = subgraph.get("nodes", [])
        events = subgraph.get("events", [])
        static_slices = context.get("static_slices", [])
        has_slices = isinstance(static_slices, Sequence) and len(static_slices) > 0
        has_patch_req = isinstance(context.get("patch_request"), Mapping)

        sources: set[str] = set()
        entity_ids: list[str] = []
        entity_types: set[str] = set()
        max_sev = 0
        if isinstance(nodes, Sequence):
            for node in nodes:
                if not isinstance(node, Mapping):
                    continue
                if isinstance(node.get("id"), str):
                    entity_ids.append(node["id"])
                if isinstance(node.get("type"), str):
                    entity_types.add(node["type"])
                sev = node.get("max_severity", 0)
                if not isinstance(sev, bool) and isinstance(sev, int):
                    max_sev = max(max_sev, sev)
                node_sources = node.get("sources", [])
                if isinstance(node_sources, Sequence) and not isinstance(
                    node_sources, (str, bytes)
                ):
                    sources.update(str(s) for s in node_sources)
        if isinstance(events, Sequence):
            for ev in events:
                if not isinstance(ev, Mapping):
                    continue
                if isinstance(ev.get("raw_source"), str):
                    sources.add(ev["raw_source"])
                sev = ev.get("severity_id", 0)
                if not isinstance(sev, bool) and isinstance(sev, int):
                    max_sev = max(max_sev, sev)

        is_high = max_sev >= 3 or has_slices or len(sources) >= 2
        priority = "high_priority_alert" if is_high else "routine_benign"

        mitre_hints: list[str] = []
        if "process" in entity_types:
            mitre_hints.append("T1059")
        if "domain" in entity_types:
            mitre_hints.append("T1071")
        if "signature" in entity_types or max_sev >= 2 or "ip" in entity_types:
            mitre_hints.append("T1046")
        if not mitre_hints:
            mitre_hints.append("T1082")

        if has_slices or has_patch_req:
            recommended = "Patcher"
        elif is_high:
            recommended = "RuleWriter"
        else:
            recommended = "none"

        summary = (
            f"Correlated {len(events) if isinstance(events, Sequence) else 0} "
            f"events across {len(sources)} source(s) and {len(entity_ids)} entities "
            f"(max_severity={max_sev})."
        )
        return {
            "schema": "tier3_tracer_v1",
            "role": "Tracer",
            "read_only": True,
            "priority": priority,
            "root_cause_summary": summary,
            "correlated_entities": sorted(set(entity_ids)),
            "mitre_hints": mitre_hints,
            "recommended_next_role": recommended,
            "confidence": 0.85 if is_high else 0.72,
        }

    def run_patcher(self, context: Mapping[str, Any]) -> dict[str, Any]:
        self._record("Patcher", context)
        patch_req = context.get("patch_request")
        target_id = self._derive_target_id(context)
        if isinstance(patch_req, Mapping):
            proposal_id = _safe_ascii_id(
                str(patch_req.get("proposal_id", "patch-proposal-1")),
                "patch-proposal-1",
            )
            req_target = patch_req.get("target_id")
            if isinstance(req_target, str) and req_target.strip():
                target_id = _safe_ascii_id(req_target, target_id)
            candidate_files = patch_req.get("candidate_files", {})
            summary = str(
                patch_req.get(
                    "summary",
                    "Apply bounded defensive patch from static slice context.",
                )
            )
            unified_diff = str(
                patch_req.get("unified_diff", "--- a/patched\n+++ b/patched\n")
            )
            defensive_action = _safe_ascii_id(
                str(patch_req.get("defensive_action", "apply-verified-patch")),
                "apply-verified-patch",
            )
        else:
            proposal_id = "patch-proposal-1"
            slices = context.get("static_slices", [])
            rule_hint = "static-slice"
            if isinstance(slices, Sequence) and slices and isinstance(slices[0], Mapping):
                rule_hint = str(slices[0].get("rule_id", rule_hint))
            candidate_files = {
                "remediation_note.txt": (
                    f"Defensive remediation stub for {rule_hint} on {target_id}.\n"
                )
            }
            summary = f"Defensive patch proposal for {rule_hint}."
            unified_diff = (
                "--- /dev/null\n+++ b/remediation_note.txt\n"
                f"+Defensive remediation stub for {rule_hint} on {target_id}.\n"
            )
            defensive_action = "apply-verified-patch"

        return {
            "schema": "tier3_patcher_v1",
            "role": "Patcher",
            "read_only": True,
            "proposal_id": proposal_id,
            "proposal_type": "patch",
            "target_id": target_id,
            "summary": summary,
            "unified_diff": unified_diff,
            "candidate_files": dict(candidate_files),
            "defensive_action": defensive_action,
        }

    def run_critic(self, context: Mapping[str, Any]) -> dict[str, Any]:
        self._record("Critic", context)
        proposal = (
            context.get("proposal")
            if isinstance(context.get("proposal"), Mapping)
            else {}
        )
        proposal_id = str(proposal.get("proposal_id", "unknown-proposal"))
        findings: list[str] = []

        if self.critic_force_reject:
            findings.append(self.critic_reject_reason)
            return {
                "schema": "tier3_critic_v1",
                "role": "Critic",
                "read_only": True,
                "proposal_id": proposal_id,
                "approved": False,
                "risk_level": "high",
                "findings": findings,
                "reason": self.critic_reject_reason,
            }

        action = str(proposal.get("defensive_action", "")).strip().lower()
        if not action or action in _UNSAFE_DEFENSIVE_ACTIONS:
            findings.append(f"Unsafe or empty defensive_action: {action!r}")

        cand_files = proposal.get("candidate_files")
        if isinstance(cand_files, Mapping):
            for path, content in cand_files.items():
                text = str(content)
                for pattern in _UNSAFE_PATCH_PATTERNS:
                    if pattern in text:
                        findings.append(
                            f"Unsafe pattern {pattern!r} found in {path!r}"
                        )

        rule_body = proposal.get("rule_body")
        if isinstance(rule_body, str) and "value: '*'" in rule_body:
            findings.append("Overly broad wildcard rule rejected")

        if findings:
            return {
                "schema": "tier3_critic_v1",
                "role": "Critic",
                "read_only": True,
                "proposal_id": proposal_id,
                "approved": False,
                "risk_level": "high",
                "findings": findings,
                "reason": "; ".join(findings),
            }

        return {
            "schema": "tier3_critic_v1",
            "role": "Critic",
            "read_only": True,
            "proposal_id": proposal_id,
            "approved": True,
            "risk_level": "low",
            "findings": [],
            "reason": "Proposal satisfies defensive-only static policy checks",
        }

    def run_rule_writer(self, context: Mapping[str, Any]) -> dict[str, Any]:
        self._record("RuleWriter", context)
        target_id = self._derive_target_id(context)
        trace = (
            context.get("trace")
            if isinstance(context.get("trace"), Mapping)
            else {}
        )
        mitre_raw = trace.get("mitre_hints", ["T1046"])
        mitre_tags = (
            [str(tag) for tag in mitre_raw]
            if isinstance(mitre_raw, Sequence)
            and not isinstance(mitre_raw, (str, bytes))
            else ["T1046"]
        )
        selectors: list[str] = []
        subgraph = context.get("subgraph")
        if isinstance(subgraph, Mapping):
            for node in subgraph.get("nodes", []):
                if not isinstance(node, Mapping):
                    continue
                if node.get("type") in {"domain", "process", "ip", "signature"}:
                    val = node.get("value")
                    if isinstance(val, str) and val.strip():
                        selectors.append(val.strip())
        if not selectors:
            selectors.append(target_id)

        rule_body_lines = [
            f"title: Defensive Correlation Alert for {target_id}",
            "status: experimental",
            "logsource:",
            "  category: network_connection",
            "detection:",
            "  selection:",
            f"    indicators: {json.dumps(sorted(set(selectors))[:6])}",
            "  condition: selection",
            "level: medium",
        ]
        proposal_id = _safe_ascii_id(
            str(context.get("rule_proposal_id", f"rule-{target_id}")),
            "rule-proposal-1",
        )
        return {
            "schema": "tier3_rule_writer_v1",
            "role": "RuleWriter",
            "read_only": True,
            "proposal_id": proposal_id,
            "proposal_type": "rule",
            "rule_format": "sigma",
            "rule_title": f"Defensive Correlation Alert for {target_id}",
            "severity": "medium",
            "rule_body": "\n".join(rule_body_lines) + "\n",
            "mitre_tags": mitre_tags,
            "target_id": target_id,
            "defensive_action": "stage-detection-rule",
        }


class BaseTier3Role:
    """Base enforcing read-only, zero-tool, zero-credential, offline contracts."""

    role_name: str = "BaseRole"

    def __init__(
        self,
        *,
        backend: Tier3ModelBackend | None = None,
        advisor_gate: AdvisorGate | None = None,
        policy: RoleCapabilityPolicy | None = None,
        require_offline: bool = True,
    ) -> None:
        self.policy = policy if policy is not None else RoleCapabilityPolicy()
        self.backend: Tier3ModelBackend = (
            backend if backend is not None else DeterministicOfflineStubBackend()
        )
        self.advisor_gate = (
            advisor_gate if advisor_gate is not None else AdvisorGate(offline_mode=True)
        )
        self.require_offline = bool(require_offline)
        if self.require_offline and not self.advisor_gate.offline_mode:
            raise AdvisorBlockedError(
                "Tier-3 offline contract requires AdvisorGate(offline_mode=True)"
            )

    def consult_advisor(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Attempt Advisor API call through AdvisorGate (hard-blocked offline)."""
        if self.require_offline and not self.advisor_gate.offline_mode:
            raise AdvisorBlockedError(
                "Advisor API call blocked: Tier-3 role requires offline_mode=True"
            )
        return self.advisor_gate.call(payload)

    def _invoke_backend(self, clean_context: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def _validate_output(self, raw_output: Mapping[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def run(self, context: Mapping[str, Any]) -> dict[str, Any]:
        """Validate isolated context, call backend, and validate output schema."""
        clean_context = validate_quarantined_role_context(context)
        raw_output = self._invoke_backend(clean_context)
        return self._validate_output(raw_output)


class Tracer(BaseTier3Role):
    """Read-only root-cause and correlation role."""

    role_name = "Tracer"

    def _invoke_backend(self, clean_context: dict[str, Any]) -> dict[str, Any]:
        return self.backend.run_tracer(clean_context)

    def _validate_output(self, raw_output: Mapping[str, Any]) -> dict[str, Any]:
        return validate_tracer_output(raw_output)


class Patcher(BaseTier3Role):
    """Read-only defensive patch proposal role (never applies patches directly)."""

    role_name = "Patcher"

    def _invoke_backend(self, clean_context: dict[str, Any]) -> dict[str, Any]:
        return self.backend.run_patcher(clean_context)

    def _validate_output(self, raw_output: Mapping[str, Any]) -> dict[str, Any]:
        return validate_patcher_output(raw_output)


class Critic(BaseTier3Role):
    """Read-only defensive policy reviewer role."""

    role_name = "Critic"

    def _invoke_backend(self, clean_context: dict[str, Any]) -> dict[str, Any]:
        return self.backend.run_critic(clean_context)

    def _validate_output(self, raw_output: Mapping[str, Any]) -> dict[str, Any]:
        return validate_critic_output(raw_output)


class RuleWriter(BaseTier3Role):
    """Read-only defensive detection-rule authoring role."""

    role_name = "RuleWriter"

    def _invoke_backend(self, clean_context: dict[str, Any]) -> dict[str, Any]:
        return self.backend.run_rule_writer(clean_context)

    def _validate_output(self, raw_output: Mapping[str, Any]) -> dict[str, Any]:
        return validate_rule_writer_output(raw_output)


class Tier3RoleSuite:
    """Bundled offline Tier-3 role contracts sharing a single backend and gate."""

    def __init__(
        self,
        *,
        backend: Tier3ModelBackend | None = None,
        advisor_gate: AdvisorGate | None = None,
        policy: RoleCapabilityPolicy | None = None,
    ) -> None:
        self.policy = policy if policy is not None else RoleCapabilityPolicy()
        self.backend: Tier3ModelBackend = (
            backend if backend is not None else DeterministicOfflineStubBackend()
        )
        self.advisor_gate = (
            advisor_gate if advisor_gate is not None else AdvisorGate(offline_mode=True)
        )
        if not self.advisor_gate.offline_mode:
            raise AdvisorBlockedError(
                "Tier3RoleSuite requires AdvisorGate(offline_mode=True)"
            )
        self.tracer = Tracer(
            backend=self.backend,
            advisor_gate=self.advisor_gate,
            policy=self.policy,
            require_offline=True,
        )
        self.patcher = Patcher(
            backend=self.backend,
            advisor_gate=self.advisor_gate,
            policy=self.policy,
            require_offline=True,
        )
        self.critic = Critic(
            backend=self.backend,
            advisor_gate=self.advisor_gate,
            policy=self.policy,
            require_offline=True,
        )
        self.rule_writer = RuleWriter(
            backend=self.backend,
            advisor_gate=self.advisor_gate,
            policy=self.policy,
            require_offline=True,
        )

    def consult_advisor(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Hard-blocked in offline mode via AdvisorGate."""
        return self.advisor_gate.call(payload)
