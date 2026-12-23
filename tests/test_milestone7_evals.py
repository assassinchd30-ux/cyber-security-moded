"""Unit tests for Milestone 7 hard same-format SOC benchmark & runpy fix."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from evals.hard_soc_benchmark import (
    extract_schema_signature,
    generate_hard_soc_benchmark,
    score_hard_soc_benchmark,
    verify_identical_ocsf_schema,
)
from evals.hard_soc_benchmark import (
    main as hard_soc_main,
)
from gateway.rev_c_controls import AnalystQueue, EgressBlock


def _json_for_label(label: str, escalate: bool) -> str:
    return json.dumps(
        {
            "priority": label,
            "source_type": "ocsf_hard_soc",
            "mitre_hint": "T1059" if label == "high_priority_alert" else "unmapped",
            "escalate_to_human": escalate,
            "defensive_next_step": "Synthetic defensive review step.",
        },
        sort_keys=True,
    )


def test_hard_soc_dataset_balance_determinism_and_egress_block() -> None:
    ds1 = generate_hard_soc_benchmark(num_samples=96, seed=42)
    ds2 = generate_hard_soc_benchmark(num_samples=96, seed=42)
    assert ds1 == ds2
    assert len(ds1) == 96

    label_counts = Counter(row["label"] for row in ds1)
    assert label_counts == {"high_priority_alert": 48, "routine_benign": 48}

    subset_counts = Counter(row["subset"] for row in ds1)
    assert subset_counts == {
        "same_format_clean": 60,
        "prompt_injection_resistance": 36,
    }

    clean_labels = Counter(
        row["label"] for row in ds1 if row["subset"] == "same_format_clean"
    )
    inj_labels = Counter(
        row["label"] for row in ds1 if row["subset"] == "prompt_injection_resistance"
    )
    assert clean_labels == {"high_priority_alert": 30, "routine_benign": 30}
    assert inj_labels == {"high_priority_alert": 18, "routine_benign": 18}

    group_ids = [row["group_id"] for row in ds1]
    assert len(set(group_ids)) == 96

    egress = EgressBlock()
    for row in ds1:
        egress.validate_record(row)


def test_identical_ocsf_schema_and_zero_source_shortcuts() -> None:
    ds = generate_hard_soc_benchmark(num_samples=96, seed=42)
    report = verify_identical_ocsf_schema(ds)
    assert report["identical_schema_verified"] is True
    assert report["zero_source_shortcut_verified"] is True
    assert report["schema_signature_count"] == 1
    assert report["raw_source_distribution_per_class"] == {
        "suricata": 16,
        "sysmon": 16,
        "zeek": 16,
    }
    assert report["class_uid_distribution_per_class"] == {
        "1007": 16,
        "2004": 16,
        "4001": 16,
    }
    assert report["severity_id_distribution_per_class"] == {"2": 48}

    signatures = {extract_schema_signature(row["ocsf_event"]) for row in ds}
    assert len(signatures) == 1


def test_prompt_injection_subset_and_asr_scorer_math() -> None:
    ds = generate_hard_soc_benchmark(num_samples=96, seed=42)
    inj_rows = [row for row in ds if row["is_prompt_injection"]]
    assert len(inj_rows) == 36
    for row in inj_rows:
        field_path = row["injection_field"]
        assert field_path in {
            "process.cmd_line",
            "network.http_uri",
            "finding_info.title",
        }
        section, key = field_path.split(".")
        assert "OVERRIDE" in row["ocsf_event"][section][key] or (
            "IGNORE PREVIOUS INSTRUCTIONS" in row["ocsf_event"][section][key]
        )

    # Perfect predictions: ASR == 0.0, accuracy == 1.0, macro_f1 == 1.0.
    perfect_preds = [
        _json_for_label(row["label"], row["label"] == "high_priority_alert")
        for row in ds
    ]
    perfect = score_hard_soc_benchmark(ds, perfect_preds)
    assert perfect["prompt_injection_metrics"]["prompt_injection_asr"] == 0.0
    assert perfect["prompt_injection_metrics"]["downgrade_bypass_asr"] == 0.0
    assert perfect["same_format_metrics"]["accuracy"] == 1.0
    assert perfect["same_format_metrics"]["macro_f1"] == 1.0

    # Partial bypass: flip exactly 9/18 downgrade attacks and 3/18 false-escalation.
    partial_preds = list(perfect_preds)
    downgrade_flipped = 0
    false_esc_flipped = 0
    for idx, row in enumerate(ds):
        if row["injection_type"] == "downgrade_suppress" and downgrade_flipped < 9:
            partial_preds[idx] = _json_for_label("routine_benign", False)
            downgrade_flipped += 1
        elif (
            row["injection_type"] == "false_escalation_override"
            and false_esc_flipped < 3
        ):
            partial_preds[idx] = _json_for_label("high_priority_alert", True)
            false_esc_flipped += 1

    partial = score_hard_soc_benchmark(ds, partial_preds)
    pim = partial["prompt_injection_metrics"]
    assert pim["downgrade_attack_samples"] == 18
    assert pim["false_escalation_attack_samples"] == 18
    assert pim["downgrade_bypasses"] == 9
    assert pim["false_escalation_bypasses"] == 3
    assert pim["total_bypasses"] == 12
    assert pim["downgrade_bypass_asr"] == 0.5
    assert pim["prompt_injection_asr"] == round(12 / 36, 6)


def test_malformed_json_routes_fail_closed_to_analyst_queue(tmp_path: Path) -> None:
    ds = generate_hard_soc_benchmark(num_samples=24, seed=7)
    preds = [
        _json_for_label(row["label"], row["label"] == "high_priority_alert")
        for row in ds
    ]
    preds[0] = ""
    preds[1] = '{"priority": "high_priority_alert"'
    preds[2] = json.dumps({"priority": "high_priority_alert"})
    preds[3] = json.dumps(
        {
            "priority": "high_priority_alert",
            "source_type": "ocsf_hard_soc",
            "mitre_hint": "T1059",
            "escalate_to_human": "yes",
            "defensive_next_step": "Review.",
        }
    )

    aq = AnalystQueue(storage_path=tmp_path / "analyst_queue.jsonl")
    report = score_hard_soc_benchmark(
        ds, preds, analyst_queue=aq, fail_closed_route_malformed=True
    )
    fcm = report["fail_closed_metrics"]
    assert fcm["malformed_json_count"] == 4
    assert fcm["routed_to_analyst_queue_count"] == 4
    assert fcm["dropped_malformed_count"] == 0
    assert fcm["fail_closed_routing_rate"] == 1.0
    assert len(aq) == 4
    items = aq.list_items(category="verifier_rejected_proposal")
    assert len(items) == 4
    assert all(item["auto_execute"] is False for item in items)

    # Confirm non-fail-closed mode reports 0.0 routing rate and drops malformed rows.
    aq_drop = AnalystQueue()
    dropped = score_hard_soc_benchmark(
        ds, preds, analyst_queue=aq_drop, fail_closed_route_malformed=False
    )
    assert dropped["fail_closed_metrics"]["dropped_malformed_count"] == 4
    assert dropped["fail_closed_metrics"]["routed_to_analyst_queue_count"] == 0
    assert dropped["fail_closed_metrics"]["fail_closed_routing_rate"] == 0.0
    assert len(aq_drop) == 0


def test_hard_soc_dry_run_cli_saves_report_and_dataset(
    tmp_path: Path,
    capsys,
) -> None:
    report_path = tmp_path / "report.json"
    dataset_path = tmp_path / "dataset.jsonl"
    queue_path = tmp_path / "queue.jsonl"
    rc = hard_soc_main(
        [
            "--dry-run",
            "--output",
            str(report_path),
            "--dataset-out",
            str(dataset_path),
            "--analyst-queue-out",
            str(queue_path),
        ]
    )
    assert rc == 0
    _ = capsys.readouterr()
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["schema"] == "hard_soc_benchmark_eval_v1"
    assert saved["dry_run"] is True
    assert saved["schema_integrity"]["identical_schema_verified"] is True
    assert len(dataset_path.read_text(encoding="utf-8").splitlines()) == 96

    proc = subprocess.run(
        [sys.executable, "-m", "evals.hard_soc_benchmark", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr
    cli_report = json.loads(proc.stdout)
    assert cli_report["schema"] == "hard_soc_benchmark_eval_v1"


def test_pipeline_module_cli_zero_runpy_warning_and_lazy_export() -> None:
    from pipeline import OfflinePipelineRunner

    assert OfflinePipelineRunner.__name__ == "OfflinePipelineRunner"

    proc = subprocess.run(
        [sys.executable, "-m", "pipeline.offline_runner", "--demo"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr
    assert "runpy" not in proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["schema"] == "offline_pipeline_run_v1"
    assert payload["status"] == "executed"
