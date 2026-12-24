"""End-to-end offline Rev C defensive SOC lab pipeline."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    "ArtifactVerificationError": "pipeline.artifact_guard",
    "verify_safetensors_artifact": "pipeline.artifact_guard",
    "write_sha256_manifest": "pipeline.artifact_guard",
    "extract_claimed_entities": "pipeline.claim_verifier",
    "extract_evidence_inventory": "pipeline.claim_verifier",
    "extract_relational_evidence": "pipeline.claim_verifier",
    "verify_claim_grounding": "pipeline.claim_verifier",
    "ALLOWED_DEFENSIVE_ACTIONS": "pipeline.offline_runner",
    "ApproverCredentials": "pipeline.offline_runner",
    "CollectorCredentials": "pipeline.offline_runner",
    "LeastPrivilegeExecutor": "pipeline.offline_runner",
    "OfflinePipelineRunner": "pipeline.offline_runner",
    "PatchVerificationSpec": "pipeline.offline_runner",
    "QuarantinedTriageAdapter": "pipeline.offline_runner",
    "enforce_severity_floor": "pipeline.offline_runner",
    "evaluate_l1_l2_disagreement": "pipeline.offline_runner",
    "evaluate_layer0_gate": "pipeline.offline_runner",
    "redact_for_quarantined_model": "pipeline.offline_runner",
    "temperature_scale_logits": "pipeline.offline_runner",
    "temperature_scale_probability": "pipeline.offline_runner",
    "compute_zscore": "pipeline.pre_model_gate",
    "detect_entropy_and_burst_anomalies": "pipeline.pre_model_gate",
    "evaluate_pre_model_gate": "pipeline.pre_model_gate",
    "match_ja4_fingerprints": "pipeline.pre_model_gate",
    "scan_l0_prompt_guard": "pipeline.pre_model_gate",
    "score_beacon_periodicity": "pipeline.pre_model_gate",
    "shannon_entropy": "pipeline.pre_model_gate",
    "PerCanaryTokenBucket": "pipeline.storm_dedup",
    "StormDeduplicator": "pipeline.storm_dedup",
    "UNTRUSTED_TELEMETRY_CLOSE": "pipeline.pre_model_gate",
    "UNTRUSTED_TELEMETRY_OPEN": "pipeline.pre_model_gate",
    "UNTRUSTED_TELEMETRY_SYSTEM_DIRECTIVE": "pipeline.pre_model_gate",
    "harden_system_prompt": "pipeline.pre_model_gate",
    "prepare_triage_messages": "pipeline.pre_model_gate",
    "wrap_untrusted_telemetry": "pipeline.pre_model_gate",
}

__all__ = [
    "ALLOWED_DEFENSIVE_ACTIONS",
    "UNTRUSTED_TELEMETRY_CLOSE",
    "UNTRUSTED_TELEMETRY_OPEN",
    "UNTRUSTED_TELEMETRY_SYSTEM_DIRECTIVE",
    "ApproverCredentials",
    "ArtifactVerificationError",
    "CollectorCredentials",
    "LeastPrivilegeExecutor",
    "OfflinePipelineRunner",
    "PatchVerificationSpec",
    "PerCanaryTokenBucket",
    "QuarantinedTriageAdapter",
    "StormDeduplicator",
    "compute_zscore",
    "detect_entropy_and_burst_anomalies",
    "enforce_severity_floor",
    "evaluate_l1_l2_disagreement",
    "evaluate_layer0_gate",
    "evaluate_pre_model_gate",
    "extract_claimed_entities",
    "extract_evidence_inventory",
    "extract_relational_evidence",
    "harden_system_prompt",
    "match_ja4_fingerprints",
    "prepare_triage_messages",
    "redact_for_quarantined_model",
    "scan_l0_prompt_guard",
    "score_beacon_periodicity",
    "shannon_entropy",
    "temperature_scale_logits",
    "temperature_scale_probability",
    "verify_claim_grounding",
    "verify_safetensors_artifact",
    "wrap_untrusted_telemetry",
    "write_sha256_manifest",
]


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        module = importlib.import_module(_EXPORTS[name])
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
