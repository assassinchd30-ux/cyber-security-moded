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
    MIN_L1_TEMPERATURE,
    calibrate_l1_temperature,
    compute_calibration_metrics,
    compute_l1_metrics,
    resolve_l4_checkpoints,
    run_hard_soc_eval,
    validate_l4_eval_config,
)
from colab.eval_hard_soc_l4 import (
    main as eval_main,
)
from colab.train_l2_triage_a100 import parse_and_validate_triage_json
from data.adapt_distill_to_l2 import (
    adapt_distill_row,
    build_combined_l2_train,
)
from pipeline.artifact_guard import (
    ArtifactVerificationError,
    verify_safetensors_artifact,
    write_sha256_manifest,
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


def test_artifact_guard_rejects_unsafe_weights_and_verifies_sha256(
    tmp_path: Path,
) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(ArtifactVerificationError, match=r"No \.safetensors"):
        verify_safetensors_artifact(empty_dir)

    for suffix in (".bin", ".pt", ".pth", ".pkl"):
        bad_dir = tmp_path / f"bad_{suffix.lstrip('.')}"
        bad_dir.mkdir()
        (bad_dir / "model.safetensors").write_bytes(b"safe-header")
        (bad_dir / f"legacy{suffix}").write_bytes(b"unsafe-payload")
        with pytest.raises(ArtifactVerificationError, match="Forbidden"):
            verify_safetensors_artifact(bad_dir)
        with pytest.raises(ArtifactVerificationError, match="Forbidden"):
            write_sha256_manifest(bad_dir)

    good_dir = tmp_path / "good"
    good_dir.mkdir()
    (good_dir / "config.json").write_text('{"arch": "synthetic"}\n', encoding="utf-8")
    weights = good_dir / "model.safetensors"
    weights.write_bytes(b"synthetic-safetensors-bytes")

    manifest = write_sha256_manifest(good_dir)
    assert manifest["safetensors_files"] == ["model.safetensors"]
    assert manifest["file_count"] == 2

    res = verify_safetensors_artifact(good_dir)
    assert res["verified"] is True
    assert res["manifest_verified"] is True
    assert res["safetensors_files"] == ["model.safetensors"]

    # Tampering with a single byte must fail SHA-256 verification.
    weights.write_bytes(b"synthetic-safetensors-byteX")
    with pytest.raises(ArtifactVerificationError, match="SHA-256 mismatch"):
        verify_safetensors_artifact(good_dir)


def test_eval_l4_rejects_bin_or_tampered_checkpoint_before_gpu_load(
    tmp_path: Path,
) -> None:
    drive_root = tmp_path / "work"
    l1_dir = drive_root / DEFAULT_L1_SUBPATH
    l2_dir = drive_root / DEFAULT_L2_ADAPTER_SUBPATH
    l1_dir.mkdir(parents=True)
    l2_dir.mkdir(parents=True)

    (l1_dir / "config.json").write_text("{}", encoding="utf-8")
    (l1_dir / "model.bin").write_bytes(b"legacy-bin")
    (l2_dir / "adapter_config.json").write_text("{}", encoding="utf-8")
    (l2_dir / "adapter_model.safetensors").write_bytes(b"safe-adapter")

    with pytest.raises(ArtifactVerificationError, match="Forbidden"):
        run_hard_soc_eval(mode="l4", drive_root=drive_root)

    # Replace .bin with valid .safetensors + manifest, then tamper manifest byte.
    (l1_dir / "model.bin").unlink()
    l1_weights = l1_dir / "model.safetensors"
    l1_weights.write_bytes(b"l1-safe-bytes")
    write_sha256_manifest(l1_dir)
    write_sha256_manifest(l2_dir)
    l1_weights.write_bytes(b"l1-tampered-bytes")

    with pytest.raises(ArtifactVerificationError, match="SHA-256 mismatch"):
        run_hard_soc_eval(mode="l4", drive_root=drive_root)


def test_adapt_distill_to_l2_filters_maps_and_checks_zero_leakage(
    tmp_path: Path,
) -> None:
    def _mk_distill(
        key: str,
        task_type: str,
        verifier_passed: bool,
        severity: str,
        user_text: str,
        source: str = "SigmaHQ:synthetic.invalid",
    ) -> dict[str, object]:
        inner = {
            "severity": severity,
            "suspected_techniques": ["T1059.001 Command Scripting"],
            "key_indicators": ["synthetic-indicator"],
            "false_positive_checks": ["Verify change ticket on host.invalid"],
            "containment_actions": ["Isolate synthetic host 192.0.2.10"],
        }
        return {
            "key": key,
            "source": source,
            "task_type": task_type,
            "verifier_passed": verifier_passed,
            "messages": [
                {"role": "user", "content": user_text},
                {
                    "role": "assistant",
                    "content": f"```json\n{json.dumps(inner)}\n```",
                },
            ],
        }

    distill_rows = [
        _mk_distill("k1", "telemetry_triage", True, "High", "Alert 1 on 192.0.2.1"),
        _mk_distill("k2", "telemetry_triage", True, "Critical", "Alert 2 on 192.0.2.2"),
        _mk_distill("k3", "telemetry_triage", True, "Medium", "Event 3 on 198.51.100.3"),
        _mk_distill("k4", "telemetry_triage", True, "Low", "Event 4 on 203.0.113.4"),
        _mk_distill("k5", "telemetry_triage", True, "8", "Alert 5 on 192.0.2.5"),
        _mk_distill("k6", "python_patch_test", True, "High", "Excluded patch row"),
        _mk_distill("k7", "root_cause_analysis", True, "High", "Excluded RCA row"),
        _mk_distill("k8", "telemetry_triage", False, "High", "Excluded unverified row"),
    ]

    assert adapt_distill_row(distill_rows[5]) is None
    assert adapt_distill_row(distill_rows[6]) is None
    assert adapt_distill_row(distill_rows[7]) is None

    adapted_high = adapt_distill_row(distill_rows[4])
    assert adapted_high is not None
    assert adapted_high["public_or_synthetic"] is True
    assert adapted_high["label"] == "high_priority_alert"
    ok_json, parsed, err = parse_and_validate_triage_json(
        adapted_high["messages"][-1]["content"]
    )
    assert ok_json, err
    assert set(parsed.keys()) == {
        "priority",
        "source_type",
        "mitre_hint",
        "escalate_to_human",
        "defensive_next_step",
    }
    assert parsed["priority"] == "high_priority_alert"
    assert parsed["escalate_to_human"] is True
    assert parsed["mitre_hint"] == "T1059.001"

    distill_path = tmp_path / "distill.jsonl"
    base_train_path = tmp_path / "l2_train.jsonl"
    out_path = tmp_path / "combined.jsonl"
    distill_path.write_text(
        "\n".join(json.dumps(r) for r in distill_rows) + "\n", encoding="utf-8"
    )
    base_row = {
        "group_id": "base-grp-1",
        "source": "cisa_kev",
        "label": "high_priority_alert",
        "public_or_synthetic": True,
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "Synthetic base row 192.0.2.9"},
            {
                "role": "assistant",
                "content": json.dumps(
                    {
                        "priority": "high_priority_alert",
                        "source_type": "cisa_kev",
                        "mitre_hint": "CISA-KEV",
                        "escalate_to_human": True,
                        "defensive_next_step": "Patch synthetic host.",
                    }
                ),
            },
        ],
    }
    base_train_path.write_text(json.dumps(base_row) + "\n", encoding="utf-8")

    summary = build_combined_l2_train(
        distill_input=distill_path,
        base_train=base_train_path,
        output_path=out_path,
        val_path=None,
        locked_test_path=None,
        seed=42,
    )
    assert summary["distill_input_rows"] == 8
    assert summary["distill_adapted_rows"] == 5
    assert summary["distill_skipped_rows"] == 3
    assert summary["base_train_rows"] == 1
    assert summary["combined_rows"] == 6
    assert summary["egress_block_verified"] is True
    assert summary["zero_leakage_verified"] is True
    assert summary["label_counts"] == {
        "high_priority_alert": 4,
        "routine_benign": 2,
    }

    # Inject a hard_soc_benchmark marker and confirm hard leakage rejection.
    leaked_path = tmp_path / "distill_leaked.jsonl"
    leaked_row = _mk_distill(
        "k_leak",
        "telemetry_triage",
        True,
        "High",
        "Alert containing OCSF-HARD-001 marker",
    )
    leaked_path.write_text(json.dumps(leaked_row) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="Benchmark marker"):
        build_combined_l2_train(
            distill_input=leaked_path,
            base_train=base_train_path,
            output_path=tmp_path / "combined_bad.jsonl",
            val_path=None,
            locked_test_path=None,
            seed=42,
        )


def test_l1_temperature_calibration_clamps_minimum_to_one() -> None:
    # Saturated val logits must never sharpen below T = 1.0.
    sat_y = [1, 0, 1, 0, 1, 0]
    sat_probs = [0.999999, 1e-6, 0.999999, 1e-6, 0.999999, 1e-6]
    sat_res = calibrate_l1_temperature(sat_y, sat_probs)
    assert sat_res["best_temperature"] == MIN_L1_TEMPERATURE == 1.0
    assert sat_res["min_temperature"] == 1.0

    # Overconfident miscalibrated val logits soften to T > 1.0 and lower NLL.
    mis_y = [1, 0, 1, 0, 1, 0]
    mis_probs = [0.95, 0.05, 0.95, 0.90, 0.95, 0.05]
    mis_res = calibrate_l1_temperature(mis_y, mis_probs)
    assert mis_res["best_temperature"] > 1.0
    assert mis_res["val_cal_nll"] < mis_res["val_raw_nll"]

    with pytest.raises(ValueError, match=">= 1.0"):
        calibrate_l1_temperature([1, 0], [0.9, 0.1], min_temperature=0.5)

    with pytest.raises(ValueError, match=">= 1.0"):
        run_hard_soc_eval(mode="dry-run", temperature=0.5)

    with pytest.raises(ValueError, match=">= 1.0"):
        compute_l1_metrics(
            [{"label": "high_priority_alert", "subset": "same_format_clean"}],
            ["high_priority_alert"],
            [0.9],
            temperature=0.5,
        )
