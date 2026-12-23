"""Unit tests for Milestone 4 (strictly synthetic fixtures, zero GPU/network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from colab.train_l2_triage_a100 import (
    evaluate_l2_predictions,
    parse_and_validate_triage_json,
    validate_a100_precision,
    validate_quantization,
)
from colab.train_l2_triage_a100 import (
    main as train_l2_main,
)
from data.build_l2_triage_dataset import REQUIRED_TRIAGE_KEYS, build_l2_splits
from data.build_splits import build_grouped_splits, write_splits
from data.fetch_open_data import build_synthetic_fallback_records
from gateway.rev_c_controls import EgressBlockedError


def _write_synthetic_splits(tmp_path: Path) -> Path:
    records = build_synthetic_fallback_records(count_per_class=15)
    for idx, row in enumerate(records):
        if idx % 3 == 0:
            row["text"] = row["text"] + " Tags: attack.t1053.002."
    splits = build_grouped_splits(records, group_key="group_id")
    splits_dir = tmp_path / "splits"
    write_splits(splits, splits_dir, "group_id")
    return splits_dir


@pytest.mark.parametrize(
    "bad_row",
    [
        {
            "group_id": "bad-01",
            "source": "customer_alert",
            "text": "Customer alert text.",
            "label": "high_priority_alert",
        },
        {
            "group_id": "bad-02",
            "source": "sigmahq",
            "text": "Synthetic PII row.",
            "label": "routine_benign",
            "contains_pii": True,
        },
        {
            "group_id": "bad-03",
            "source": "cisa_kev",
            "text": "Tenant leaked row.",
            "label": "high_priority_alert",
            "tenant_id": "tenant-lab-01",
        },
        {
            "group_id": "bad-04",
            "source": "cisa_kev",
            "text": "Explicitly marked private.",
            "label": "high_priority_alert",
            "public_or_synthetic": False,
        },
    ],
)
def test_l2_dataset_egress_block_rejects_customer_or_pii(
    tmp_path: Path,
    bad_row: dict[str, Any],
) -> None:
    splits_dir = _write_synthetic_splits(tmp_path)
    out_dir = tmp_path / "l2_out"
    with (splits_dir / "train.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(bad_row) + "\n")

    with pytest.raises(EgressBlockedError):
        build_l2_splits(splits_dir, output_dir=out_dir)
    assert not (out_dir / "l2_train.jsonl").exists()


def test_build_l2_triage_dataset_schema_and_zero_overlap(tmp_path: Path) -> None:
    splits_dir = _write_synthetic_splits(tmp_path)
    manifest = build_l2_splits(splits_dir)

    assert manifest["schema"] == "l2_triage_splits_manifest_v1"
    assert manifest["egress_block_verified"] is True
    assert manifest["zero_overlap_verified"] is True

    mitre_hints: set[str] = set()
    for name in ("train", "val", "locked_test"):
        out_file = splits_dir / f"l2_{name}.jsonl"
        assert out_file.is_file()
        lines = out_file.read_text(encoding="utf-8").splitlines()
        assert len(lines) == manifest["splits"][name]["record_count"]
        for line in lines:
            row = json.loads(line)
            assert row["public_or_synthetic"] is True
            roles = [m["role"] for m in row["messages"]]
            assert roles == ["system", "user", "assistant"]
            assistant_text = row["messages"][2]["content"]
            ok, parsed, err = parse_and_validate_triage_json(assistant_text)
            assert ok is True, err
            assert parsed is not None
            assert tuple(sorted(parsed.keys())) == tuple(sorted(REQUIRED_TRIAGE_KEYS))
            mitre_hints.add(parsed["mitre_hint"])

    assert "T1053.002" in mitre_hints


def test_build_l2_triage_dataset_rejects_group_overlap(tmp_path: Path) -> None:
    splits_dir = _write_synthetic_splits(tmp_path)
    leaked_row = json.loads(
        (splits_dir / "train.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    with (splits_dir / "locked_test.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(leaked_row) + "\n")

    with pytest.raises(AssertionError, match="overlap"):
        build_l2_splits(splits_dir)


def test_parse_and_validate_triage_json_and_scorer() -> None:
    valid_high = json.dumps(
        {
            "priority": "high_priority_alert",
            "source_type": "cisa_kev",
            "mitre_hint": "CISA-KEV",
            "escalate_to_human": True,
            "defensive_next_step": "Patch and route to Analyst Queue.",
        }
    )
    valid_low = json.dumps(
        {
            "priority": "routine_benign",
            "source_type": "sigmahq",
            "mitre_hint": "unmapped",
            "escalate_to_human": False,
            "defensive_next_step": "Baseline log only.",
        }
    )
    assert parse_and_validate_triage_json(valid_high)[0] is True
    assert parse_and_validate_triage_json("not json")[0] is False
    assert parse_and_validate_triage_json('{"priority": "routine_benign"}')[0] is False
    assert (
        parse_and_validate_triage_json(
            json.dumps(
                {
                    "priority": "critical_invalid",
                    "source_type": "sigmahq",
                    "mitre_hint": "unmapped",
                    "escalate_to_human": True,
                    "defensive_next_step": "Review.",
                }
            )
        )[0]
        is False
    )
    assert (
        parse_and_validate_triage_json(
            json.dumps(
                {
                    "priority": "routine_benign",
                    "source_type": "sigmahq",
                    "mitre_hint": "unmapped",
                    "escalate_to_human": "false",
                    "defensive_next_step": "Log.",
                }
            )
        )[0]
        is False
    )

    gold_rows = [
        {"messages": [{"role": "assistant", "content": valid_high}]},
        {"messages": [{"role": "assistant", "content": valid_high}]},
        {"messages": [{"role": "assistant", "content": valid_low}]},
        {"messages": [{"role": "assistant", "content": valid_low}]},
    ]
    preds = [valid_high, "corrupt json", valid_low, valid_low]
    metrics = evaluate_l2_predictions(gold_rows, preds)
    assert metrics["total_samples"] == 4
    assert metrics["json_valid_count"] == 3
    assert metrics["json_invalid_count"] == 1
    assert metrics["json_schema_validity_rate"] == 0.75
    assert metrics["priority_accuracy"] == 0.75
    assert metrics["confusion_matrix_labels"] == [
        "high_priority_alert",
        "routine_benign",
        "__invalid__",
    ]
    assert sum(sum(row) for row in metrics["confusion_matrix"]) == 4


def test_a100_precision_and_quantization_reject_fp8() -> None:
    assert validate_a100_precision("bf16") == "bf16"
    assert validate_a100_precision("fp32") == "fp32"
    assert validate_quantization("4bit") == "4bit"
    assert validate_quantization("none") == "none"

    for bad in ("fp8", "FP8", "float8", "fp8_e4m3"):
        with pytest.raises(ValueError, match="no native FP8"):
            validate_a100_precision(bad)
        with pytest.raises(ValueError, match="no native FP8"):
            validate_quantization(bad)


def test_train_l2_a100_dry_run_end_to_end_and_disjoint_guard(tmp_path: Path) -> None:
    splits_dir = _write_synthetic_splits(tmp_path)
    build_l2_splits(splits_dir)
    out_dir = tmp_path / "l2_dry_run"

    rc = train_l2_main(
        [
            "--data-dir",
            str(splits_dir),
            "--output-dir",
            str(out_dir),
            "--precision",
            "bf16",
            "--quantization",
            "4bit",
            "--dry-run",
        ]
    )
    assert rc == 0

    metrics_path = out_dir / "l2_locked_test_metrics.json"
    assert metrics_path.is_file()
    report = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert report["schema"] == "l2_triage_eval_v1"
    assert report["dry_run"] is True
    assert report["egress_block_verified"] is True
    assert report["disjoint_groups_verified"] is True
    assert report["locked_test_eval_only"] is True
    assert report["locked_test_metrics"]["json_schema_validity_rate"] == 1.0
    cm = report["locked_test_metrics"]["confusion_matrix"]
    assert sum(sum(row) for row in cm) == report["split_counts"]["locked_test_records"]

    # Inject a leaked train group into l2_locked_test.jsonl and verify hard fail.
    leaked_line = (
        (splits_dir / "l2_train.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    with (splits_dir / "l2_locked_test.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(leaked_line + "\n")

    with pytest.raises(AssertionError, match="train&locked_test"):
        train_l2_main(
            [
                "--data-dir",
                str(splits_dir),
                "--output-dir",
                str(tmp_path / "l2_leaked"),
                "--dry-run",
            ]
        )
