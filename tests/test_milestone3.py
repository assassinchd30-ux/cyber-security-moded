"""Unit tests for v10.2 (Rev C) fail-closed gateway controls (synthetic only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gateway.rev_c_controls import (
    AdvisorBlockedError,
    AdvisorGate,
    AnalystQueue,
    EgressBlock,
    EgressBlockedError,
    QuarantineQueue,
    QuarantineRejectedError,
)


@pytest.mark.parametrize(
    "bad_record",
    [
        {"text": "untagged lab alert"},
        {"text": "explicit false", "public_or_synthetic": False},
        {"text": "non-bool string", "public_or_synthetic": "true"},
        {
            "text": "customer tag",
            "public_or_synthetic": True,
            "tags": ["customer"],
        },
        {
            "text": "pii flag",
            "public_or_synthetic": True,
            "contains_pii": True,
        },
        {
            "text": "tenant field",
            "public_or_synthetic": True,
            "tenant_id": "tenant-lab-01",
        },
        {
            "text": "restricted classification",
            "public_or_synthetic": True,
            "classification": "customer-confidential",
        },
        {
            "text": "secret field",
            "public_or_synthetic": True,
            "api_key": "synthetic-dummy-key",
        },
    ],
)
def test_egress_block_rejects_untagged_and_restricted_records(
    bad_record: dict[str, Any],
) -> None:
    gate = EgressBlock()
    with pytest.raises(EgressBlockedError):
        gate.validate_record(bad_record)


def test_egress_block_export_atomic_fail_closed_and_allow(tmp_path: Path) -> None:
    gate = EgressBlock()
    good_record = {
        "source": "synthetic_lab",
        "text": "Synthetic defensive alert for 192.0.2.10 on host.lab.invalid.",
        "public_or_synthetic": True,
        "classification": "public",
        "tags": ["synthetic"],
    }
    bad_record = {
        "source": "customer_alert",
        "text": "Should be blocked.",
        "is_customer_data": True,
    }

    blocked_path = tmp_path / "blocked.jsonl"
    with pytest.raises(EgressBlockedError):
        gate.export_for_cloud_training([good_record, bad_record], blocked_path)
    assert not blocked_path.exists()

    allowed_path = tmp_path / "allowed.jsonl"
    gate.export_for_cloud_training([good_record], allowed_path)
    lines = allowed_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["public_or_synthetic"] is True


def test_advisor_gate_defaults_offline_and_blocks_calls() -> None:
    called = False

    def handler(_payload: dict[str, Any]) -> dict[str, str]:
        nonlocal called
        called = True
        return {"status": "ok"}

    gate = AdvisorGate(handler=handler)
    assert gate.offline_mode is True
    with pytest.raises(AdvisorBlockedError, match="offline_mode=True"):
        gate.call({"prompt": "Summarize alert", "redacted": True})
    assert called is False


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"prompt": "Missing redacted flag"},
        {"prompt": "Not redacted", "redacted": False},
        {"prompt": "Non-bool redacted", "redacted": "yes"},
    ],
)
def test_advisor_gate_online_rejects_unredacted_calls(
    bad_payload: dict[str, Any],
) -> None:
    called = False

    def handler(_payload: dict[str, Any]) -> dict[str, str]:
        nonlocal called
        called = True
        return {"status": "ok"}

    gate = AdvisorGate(offline_mode=False, handler=handler)
    with pytest.raises(AdvisorBlockedError, match="redacted=True"):
        gate.call(bad_payload)
    assert called is False


def test_advisor_gate_online_strips_tools_and_credentials() -> None:
    seen: dict[str, Any] = {}

    def handler(payload: dict[str, Any]) -> dict[str, str]:
        seen["payload"] = payload
        return {"summary": "defensive triage guidance"}

    gate = AdvisorGate(offline_mode=False, handler=handler)
    result = gate.call(
        {
            "redacted": True,
            "prompt": "Triage synthetic alert on 198.51.100.20",
            "tools": [{"name": "shell"}],
            "tool_calls": [{"id": "tc-1"}],
            "api_key": "synthetic-key",
            "credentials": {"token": "synthetic-token"},
            "nested": {
                "keep": "safe-value",
                "secret": "synthetic-secret",
                "authorization": "Bearer synthetic",
            },
        }
    )

    assert result["allowed"] is True
    assert result["response"] == {"summary": "defensive triage guidance"}
    assert set(result["stripped_fields"]) == {
        "api_key",
        "credentials",
        "nested.authorization",
        "nested.secret",
        "tool_calls",
        "tools",
    }
    sent = seen["payload"]
    assert sent["redacted"] is True
    assert sent["nested"] == {"keep": "safe-value"}
    for key in ("tools", "tool_calls", "api_key", "credentials"):
        assert key not in sent


def test_analyst_queue_routes_layer0_and_rejected_proposals(tmp_path: Path) -> None:
    q_path = tmp_path / "analyst_queue.jsonl"
    queue = AnalystQueue(storage_path=q_path)

    with pytest.raises(ValueError, match="severity"):
        queue.enqueue_layer0_alert({"id": "a0"}, severity="low")

    alert_item = queue.enqueue_layer0_alert(
        {"id": "l0-001", "ip": "192.0.2.55"},
        severity="critical",
        reason="Deterministic Layer-0 match",
    )
    assert alert_item["category"] == "layer0_high_severity_bypass"
    assert alert_item["auto_execute"] is False
    assert alert_item["status"] == "pending_human_review"

    verifier_item = queue.enqueue_rejected_proposal(
        {"id": "patch-01", "diff": "# synthetic patch"},
        rejected_by="verifier",
        reason="gVisor verification test failed",
        proposal_type="patch",
    )
    gateway_item = queue.enqueue_rejected_proposal(
        {"id": "rule-02", "rule": "synthetic rule"},
        rejected_by="gateway",
        reason="Policy gate check failed",
        proposal_type="rule",
    )
    assert verifier_item["category"] == "verifier_rejected_proposal"
    assert verifier_item["auto_execute"] is False
    assert gateway_item["category"] == "gateway_rejected_proposal"
    assert gateway_item["auto_execute"] is False
    assert len(queue) == 3

    reloaded = AnalystQueue(storage_path=q_path)
    assert len(reloaded) == 3
    assert len(reloaded.list_items(category="layer0_high_severity_bypass")) == 1
    assert len(reloaded.list_items(category="verifier_rejected_proposal")) == 1
    assert len(reloaded.list_items(category="gateway_rejected_proposal")) == 1


@pytest.mark.parametrize(
    "bad_record",
    [
        {"event": "missing sanitization flags"},
        {"event": "explicit false", "sanitized": False},
        {"event": "explicit unredacted", "redacted": False},
        {"event": "raw flagged", "sanitized": True, "raw": True},
        {"event": "unredacted flagged", "sanitized": True, "unredacted": True},
        {"event": "pii flagged", "redacted": True, "contains_pii": True},
        {"event": "raw log field", "sanitized": True, "raw_log": "raw payload"},
        {
            "event": "nested token",
            "redacted": True,
            "meta": {"access_token": "synthetic-token"},
        },
    ],
)
def test_quarantine_queue_rejects_raw_or_unredacted(
    tmp_path: Path,
    bad_record: dict[str, Any],
) -> None:
    q_path = tmp_path / "quarantine.jsonl"
    queue = QuarantineQueue(storage_path=q_path)
    with pytest.raises(QuarantineRejectedError):
        queue.enqueue(bad_record, category="sanitized_telemetry")
    assert len(queue) == 0
    assert not q_path.exists()


def test_quarantine_queue_accepts_sanitized_items_and_persists(tmp_path: Path) -> None:
    q_path = tmp_path / "quarantine.jsonl"
    queue = QuarantineQueue(storage_path=q_path)

    t_item = queue.enqueue(
        {
            "event_id": "ocsf-syn-01",
            "src_ip": "192.0.2.15",
            "sanitized": True,
            "redacted": True,
        },
        category="sanitized_telemetry",
        reason="Unclassified event for offline analyst review",
    )
    f_item = queue.enqueue(
        {
            "run_id": "run-syn-02",
            "error": "Verifier timeout",
            "redacted": True,
        },
        category="failed_run",
        reason="Failed sandbox run",
    )
    assert t_item["status"] == "pending_offline_review"
    assert f_item["category"] == "failed_run"
    assert len(queue) == 2

    reloaded = QuarantineQueue(storage_path=q_path)
    assert len(reloaded) == 2
    assert len(reloaded.list_items(category="sanitized_telemetry")) == 1
    assert len(reloaded.list_items(category="failed_run")) == 1
