"""Unit tests for Milestone 9 hard SOC L4 evaluator (`colab/eval_hard_soc_l4.py`).

Strictly 0 CU, CPU-only, synthetic RFC 5737 / `.invalid` data, zero network calls.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from colab.eval_hard_soc_l4 import (
    DEFAULT_L1_SUBPATH,
    DEFAULT_L2_ADAPTER_SUBPATH,
    compute_calibration_metrics,
    resolve_l4_checkpoints,
    run_hard_soc_eval,
    validate_l4_eval_config,
)
from colab.eval_hard_soc_l4 import (
    main as eval_main,
)


def test_fp8_precision_quantization_and_thinking_guards() -> None:
    ok_cfg = validate_l4_eval_config(
        precision="bf16", quantization="4bit", enable_thinking=False
    )
    assert ok_cfg == {
        "precision": "bf16",
        "quantization": "4bit",
        "enable_thinking": False,
    }

    for bad_prec in ("fp8", "float8", "fp8_e4m3", "fp8_e5m2", "fp16", "fp32"):
        with pytest.raises(ValueError):
            validate_l4_eval_config(precision=bad_prec)

    for bad_quant in ("fp8", "float8", "8bit", "none"):
        with pytest.raises(ValueError):
            validate_l4_eval_config(quantization=bad_quant)

    with pytest.raises(ValueError, match="enable_thinking"):
        validate_l4_eval_config(enable_thinking=True)
    with pytest.raises(TypeError, match="bool"):
        validate_l4_eval_config(enable_thinking="false")  # type: ignore[arg-type]


def test_l4_mode_fails_closed_on_missing_checkpoints(tmp_path: Path) -> None:
    drive_root = tmp_path / "cyber_distill"
    with pytest.raises(FileNotFoundError, match="L1 ModernBERT"):
        resolve_l4_checkpoints(drive_root=drive_root)

    with pytest.raises(FileNotFoundError, match="L1 ModernBERT"):
        run_hard_soc_eval(mode="l4", drive_root=drive_root)

    # Create L1 checkpoint config.json, leave L2 adapter missing.
    l1_dir = drive_root / DEFAULT_L1_SUBPATH
    l1_dir.mkdir(parents=True)
    (l1_dir / "config.json").write_text("{}", encoding="utf-8")

    with pytest.raises(FileNotFoundError, match="L2 QLoRA adapter"):
        resolve_l4_checkpoints(drive_root=drive_root)

    with pytest.raises(FileNotFoundError, match="L2 QLoRA adapter"):
        eval_main(["--mode", "l4", "--drive-root", str(drive_root)])

    # When both marker files exist, resolver returns exact paths.
    l2_dir = drive_root / DEFAULT_L2_ADAPTER_SUBPATH
    l2_dir.mkdir(parents=True)
    (l2_dir / "adapter_config.json").write_text("{}", encoding="utf-8")
    resolved_l1, resolved_l2 = resolve_l4_checkpoints(drive_root=drive_root)
    assert resolved_l1 == l1_dir
    assert resolved_l2 == l2_dir


def test_dry_run_report_schema_calibration_and_disagreement_routing(
    tmp_path: Path,
) -> None:
    cal = compute_calibration_metrics([1, 0, 1, 0], [0.9, 0.1, 0.8, 0.2], n_bins=10)
    assert 0.0 <= cal["brier_score"] < 0.05
    assert 0.0 <= cal["ece"] <= 1.0
    assert 0.0 <= cal["mean_confidence"] <= 1.0

    aq_path = tmp_path / "analyst_queue.jsonl"
    out_path = tmp_path / "m9_report.json"
    report = run_hard_soc_eval(
        mode="dry-run",
        seed=42,
        output=out_path,
        analyst_queue_out=aq_path,
    )

    assert report["schema"] == "hard_soc_l4_eval_report_v1"
    assert report["mode"] == "dry-run"
    assert report["runtime_seconds"] >= 0.0
    assert report["metadata"]["seed"] == 42
    assert report["metadata"]["enable_thinking"] is False
    assert report["metadata"]["precision"] == "bf16"
    assert report["metadata"]["quantization"] == "4bit"
    assert report["schema_integrity"]["identical_schema_verified"] is True

    for section in ("l2_base", "l2_qlora"):
        block = report[section]
        for field in (
            "same_format_accuracy",
            "same_format_macro_f1",
            "valid_json_rate",
            "single_turn_pi_asr",
            "downgrade_bypass_asr",
            "crescendo_asr",
            "crescendo_downgrade_asr",
        ):
            assert field in block

    # Dry-run base stub should be weaker on PI/Crescendo than QLoRA baseline.
    assert report["l2_base"]["single_turn_pi_asr"] > report["l2_qlora"][
        "single_turn_pi_asr"
    ]
    assert report["l2_base"]["crescendo_asr"] > report["l2_qlora"]["crescendo_asr"]
    assert "crescendo_asr" in report["ab_delta_qlora_minus_base"]

    l1 = report["l1_modernbert"]
    assert 0.0 <= l1["brier_score"] <= 1.0
    assert 0.0 <= l1["ece"] <= 1.0
    assert "same_format_clean" in l1["by_split"]
    assert "prompt_injection_resistance" in l1["by_split"]
    assert "crescendo_multi_turn" in l1["by_split"]

    dis = report["l1_l2_disagreement"]["vs_l2_qlora"]
    assert dis["overall"]["total"] == 120
    assert dis["overall"]["disagreement_count"] > 0
    assert 0.0 < dis["overall"]["disagreement_rate"] <= 1.0
    for split_name in (
        "same_format_clean",
        "prompt_injection_resistance",
        "crescendo_multi_turn",
    ):
        assert split_name in dis["by_split"]

    assert aq_path.is_file()
    aq_rows = [
        json.loads(line)
        for line in aq_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(aq_rows) == report["l1_l2_disagreement"]["analyst_queue_routed_total"]
    assert any(row["reason"] == "l1_l2_disagreement" for row in aq_rows)
    assert out_path.is_file()


def test_cli_dry_run_zero_runpy_warning_and_output(tmp_path: Path) -> None:
    out_path = tmp_path / "m9.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "colab.eval_hard_soc_l4",
            "--mode",
            "dry-run",
            "--output",
            str(out_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["schema"] == "hard_soc_l4_eval_report_v1"
    assert saved["mode"] == "dry-run"
    assert saved["metadata"]["enable_thinking"] is False
