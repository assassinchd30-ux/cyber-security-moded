"""Layer 2 SOC triage QLoRA trainer targeting Colab Pro A100-40GB.

PROTOTYPE / LAB — strictly defensive SOC triage only.
Cloud Boundary & Egress Block: Google Colab is NOT air-gapped. Every split row
is validated via `gateway.rev_c_controls.EgressBlock` before training/eval.
Compute Policy: A100-40GB has NO native FP8 support. Use `bf16` + 4-bit QLoRA
(NF4 via bitsandbytes/peft/trl); FP8 is explicitly rejected.
Evaluation Integrity: `l2_train.jsonl` and `l2_val.jsonl` drive training and
model selection; `l2_locked_test.jsonl` is strictly eval-only after verifying
disjoint groups across all three splits.
"""

from __future__ import annotations

import argparse
import inspect
import json
import math
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from colab.train_l1_guardrail import assert_disjoint_splits
from data.build_l2_triage_dataset import (
    REQUIRED_TRIAGE_KEYS,
    defensive_next_step,
    extract_mitre_hint,
)
from gateway.rev_c_controls import EgressBlock
from pipeline.pre_model_gate import prepare_triage_messages

DEFAULT_MODEL_NAME = "Qwen/Qwen3.5-9B"
ALLOWED_A100_PRECISIONS: frozenset[str] = frozenset({"bf16", "fp32"})
ALLOWED_QUANTIZATIONS: frozenset[str] = frozenset({"4bit", "none"})
CANONICAL_PRIORITIES: tuple[str, str] = ("high_priority_alert", "routine_benign")
INVALID_LABEL = "__invalid__"

_FP8_NAMES: frozenset[str] = frozenset(
    {"fp8", "float8", "fp8_e4m3", "fp8_e5m2", "int8_fp8"}
)
_TOKEN_RE = re.compile(r"[a-z0-9_:-]+")


def validate_a100_precision(precision: str) -> str:
    """Allow bf16/fp32 only; explicitly block FP8 on A100-40GB."""
    if not isinstance(precision, str):
        raise TypeError(f"Precision must be a string, got {type(precision).__name__}")
    normalized = precision.strip().lower()
    if normalized in _FP8_NAMES or "fp8" in normalized or "float8" in normalized:
        raise ValueError(
            f"Precision {precision!r} is disallowed: A100 has no native FP8. "
            "Use bf16 + 4-bit QLoRA."
        )
    if normalized not in ALLOWED_A100_PRECISIONS:
        allowed = ", ".join(sorted(ALLOWED_A100_PRECISIONS))
        raise ValueError(
            f"Unsupported A100 precision {precision!r}; expected one of: {allowed}"
        )
    return normalized


def validate_quantization(quantization: str) -> str:
    """Allow 4bit (QLoRA/NF4) or none; explicitly reject FP8 quantization."""
    if not isinstance(quantization, str):
        raise TypeError(
            f"Quantization must be a string, got {type(quantization).__name__}"
        )
    normalized = quantization.strip().lower()
    if normalized in _FP8_NAMES or "fp8" in normalized or "float8" in normalized:
        raise ValueError(
            f"Quantization {quantization!r} is disallowed: A100 has no native FP8. "
            "Use 4bit (QLoRA/NF4) or none."
        )
    if normalized not in ALLOWED_QUANTIZATIONS:
        allowed = ", ".join(sorted(ALLOWED_QUANTIZATIONS))
        raise ValueError(
            f"Unsupported quantization {quantization!r}; expected one of: {allowed}"
        )
    return normalized


def format_l2_chat_messages(
    messages: Sequence[Mapping[str, Any]],
    *,
    drop_last_assistant: bool = False,
) -> list[dict[str, str]]:
    """Apply ignore-instructions system directive and untrusted telemetry delimiters."""
    return prepare_triage_messages(
        messages,
        drop_last_assistant=drop_last_assistant,
    )


def _extract_message_content(row: Mapping[str, Any], role: str) -> str:
    messages = row.get("messages")
    if not isinstance(messages, Sequence) or isinstance(messages, (str, bytes)):
        raise TypeError("L2 record missing 'messages' list")
    matches = [
        msg["content"]
        for msg in messages
        if isinstance(msg, Mapping)
        and msg.get("role") == role
        and isinstance(msg.get("content"), str)
        and msg["content"].strip()
    ]
    if matches:
        return matches[-1]
    raise ValueError(f"L2 record missing non-empty {role!r} message")


def load_l2_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load an L2 instruction JSONL file and enforce EgressBlock on every row."""
    if not path.is_file():
        raise FileNotFoundError(f"L2 split file not found: {path}")
    egress = EgressBlock()
    rows: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        line = raw_line.strip()
        if not line:
            continue
        item = json.loads(line)
        if not isinstance(item, dict):
            raise TypeError(f"Expected JSON object on line {line_no} of {path}")
        validated = egress.validate_record(item)
        _extract_message_content(validated, "system")
        _extract_message_content(validated, "user")
        _extract_message_content(validated, "assistant")
        rows.append(validated)
    return rows


def parse_and_validate_triage_json(
    raw_text: str,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Strictly parse and validate a model triage JSON response."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return False, None, "empty_response"
    try:
        parsed = json.loads(raw_text.strip())
    except json.JSONDecodeError as exc:
        return False, None, f"invalid_json:{exc.msg}"

    if not isinstance(parsed, dict):
        return False, None, "not_a_json_object"

    missing = [key for key in REQUIRED_TRIAGE_KEYS if key not in parsed]
    if missing:
        return False, None, f"missing_keys:{','.join(missing)}"

    priority = parsed["priority"]
    if not isinstance(priority, str) or priority not in CANONICAL_PRIORITIES:
        return False, None, f"invalid_priority:{priority!r}"

    for str_key in ("source_type", "mitre_hint", "defensive_next_step"):
        val = parsed[str_key]
        if not isinstance(val, str) or not val.strip():
            return False, None, f"invalid_{str_key}"

    if not isinstance(parsed["escalate_to_human"], bool):
        return False, None, "escalate_to_human_not_bool"

    if "cited_evidence" in parsed:
        ce = parsed["cited_evidence"]
        if not isinstance(ce, list):
            return False, None, "invalid_cited_evidence_not_list"
        if len(ce) > 64:
            return False, None, "invalid_cited_evidence_too_many_entries"
        for idx, entry in enumerate(ce):
            if not isinstance(entry, dict):
                return False, None, f"invalid_cited_evidence_entry_not_dict:{idx}"
            for key in ("field", "event_id"):
                val = entry.get(key)
                if not isinstance(val, str) or not val.strip():
                    return False, None, f"invalid_cited_evidence_entry_{key}:{idx}"
            ev_val = entry.get("value")
            valid_str = isinstance(ev_val, str) and bool(ev_val.strip())
            valid_int = isinstance(ev_val, int) and not isinstance(ev_val, bool)
            if not (valid_str or valid_int):
                return False, None, f"invalid_cited_evidence_entry_value:{idx}"

    return True, parsed, None


def evaluate_l2_predictions(
    gold_rows: Sequence[Mapping[str, Any]],
    raw_predictions: Sequence[str],
) -> dict[str, Any]:
    """Score JSON schema validity, priority accuracy/macro F1, and confusion matrix."""
    if len(gold_rows) != len(raw_predictions):
        raise ValueError(
            f"Length mismatch: gold={len(gold_rows)} vs preds={len(raw_predictions)}"
        )
    if not gold_rows:
        raise ValueError("Cannot evaluate empty L2 predictions")

    valid_count = 0
    escalate_matches = 0
    source_matches = 0
    invalid_reasons: Counter[str] = Counter()
    true_priorities: list[str] = []
    pred_priorities: list[str] = []

    for gold_row, raw_pred in zip(gold_rows, raw_predictions, strict=True):
        gold_text = _extract_message_content(gold_row, "assistant")
        ok_gold, gold_obj, gold_err = parse_and_validate_triage_json(gold_text)
        if not ok_gold or gold_obj is None:
            raise ValueError(f"Invalid gold target in dataset: {gold_err}")
        true_priorities.append(gold_obj["priority"])

        ok_pred, pred_obj, pred_err = parse_and_validate_triage_json(raw_pred)
        if ok_pred and pred_obj is not None:
            valid_count += 1
            pred_priorities.append(pred_obj["priority"])
            if pred_obj["escalate_to_human"] == gold_obj["escalate_to_human"]:
                escalate_matches += 1
            if pred_obj["source_type"] == gold_obj["source_type"]:
                source_matches += 1
        else:
            pred_priorities.append(INVALID_LABEL)
            invalid_reasons[pred_err or "unknown"] += 1

    total = len(gold_rows)
    invalid_count = total - valid_count
    labels = list(CANONICAL_PRIORITIES)
    cm_labels = [*labels, INVALID_LABEL] if invalid_count > 0 else list(labels)
    cm_idx = {lbl: idx for idx, lbl in enumerate(cm_labels)}
    matrix = [[0 for _ in cm_labels] for _ in cm_labels]

    correct = 0
    for truth, pred in zip(true_priorities, pred_priorities, strict=True):
        matrix[cm_idx[truth]][cm_idx[pred]] += 1
        if truth == pred:
            correct += 1

    per_class: dict[str, dict[str, float | int]] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    supports: list[int] = []
    for lbl in labels:
        idx = cm_idx[lbl]
        tp = matrix[idx][idx]
        support = sum(matrix[idx])
        pred_total = sum(matrix[r][idx] for r in range(len(cm_labels)))
        precision = tp / pred_total if pred_total else 0.0
        recall = tp / support if support else 0.0
        f1 = (
            (2.0 * precision * recall / (precision + recall))
            if (precision + recall)
            else 0.0
        )
        per_class[lbl] = {
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "support": support,
        }
        precisions.append(precision)
        recalls.append(recall)
        f1s.append(f1)
        supports.append(support)

    weighted_f1 = (
        sum(f1 * sup for f1, sup in zip(f1s, supports, strict=True)) / total
    )
    matrix_dict = {
        true_lbl: {
            pred_lbl: matrix[r][c] for c, pred_lbl in enumerate(cm_labels)
        }
        for r, true_lbl in enumerate(cm_labels)
    }

    return {
        "total_samples": total,
        "json_valid_count": valid_count,
        "json_invalid_count": invalid_count,
        "json_schema_validity_rate": round(valid_count / total, 6),
        "invalid_reasons": dict(sorted(invalid_reasons.items())),
        "labels": labels,
        "confusion_matrix_labels": cm_labels,
        "priority_accuracy": round(correct / total, 6),
        "priority_macro_precision": round(sum(precisions) / len(labels), 6),
        "priority_macro_recall": round(sum(recalls) / len(labels), 6),
        "priority_macro_f1": round(sum(f1s) / len(labels), 6),
        "priority_weighted_f1": round(weighted_f1, 6),
        "escalate_to_human_accuracy": round(escalate_matches / total, 6),
        "source_type_exact_match_rate": round(source_matches / total, 6),
        "per_class": per_class,
        "confusion_matrix": matrix,
        "confusion_matrix_dict": matrix_dict,
    }


def _infer_source_from_text(text: str) -> str:
    lowered = text.lower()
    if "source: cisa kev" in lowered:
        return "cisa_kev"
    if "source: synthetic kev" in lowered:
        return "synthetic_kev"
    if "source: sigma detection rule" in lowered:
        return "sigmahq"
    if "source: synthetic sigma" in lowered:
        return "synthetic_sigma"
    if "source: synthetic routine telemetry" in lowered:
        return "synthetic_benign"
    return "unknown"


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _fit_and_predict_dry_run(
    train_rows: Sequence[Mapping[str, Any]],
    eval_rows: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Fit a deterministic Naive Bayes priority baseline strictly on train_rows."""
    doc_counts: Counter[str] = Counter()
    token_counts: dict[str, Counter[str]] = defaultdict(Counter)
    vocab: set[str] = set()

    for row in train_rows:
        gold = json.loads(_extract_message_content(row, "assistant"))
        lbl = str(gold["priority"])
        doc_counts[lbl] += 1
        tokens = _tokenize(_extract_message_content(row, "user"))
        token_counts[lbl].update(tokens)
        vocab.update(tokens)

    total_docs = max(1, sum(doc_counts.values()))
    vocab_size = max(1, len(vocab))
    label_totals = {
        lbl: sum(token_counts[lbl].values()) for lbl in CANONICAL_PRIORITIES
    }

    predictions: list[str] = []
    for row in eval_rows:
        user_text = _extract_message_content(row, "user")
        tokens = _tokenize(user_text)
        best_label = CANONICAL_PRIORITIES[0]
        best_score = -math.inf
        for lbl in CANONICAL_PRIORITIES:
            prior = (doc_counts[lbl] + 1.0) / (total_docs + len(CANONICAL_PRIORITIES))
            score = math.log(prior)
            denom = label_totals[lbl] + vocab_size
            counts = token_counts[lbl]
            for tok in tokens:
                score += math.log((counts[tok] + 1.0) / denom)
            if score > best_score:
                best_score = score
                best_label = lbl

        source_type = _infer_source_from_text(user_text)
        pred_obj = {
            "priority": best_label,
            "source_type": source_type,
            "mitre_hint": extract_mitre_hint(user_text, source_type),
            "escalate_to_human": best_label == "high_priority_alert",
            "defensive_next_step": defensive_next_step(best_label, source_type),
        }
        predictions.append(json.dumps(pred_obj, sort_keys=True))
    return predictions


def _train_and_eval_qlora(
    *,
    train_rows: Sequence[Mapping[str, Any]],
    val_rows: Sequence[Mapping[str, Any]],
    locked_test_rows: Sequence[Mapping[str, Any]],
    model_name: str,
    output_dir: Path,
    precision: str,
    quantization: str,
    max_seq_len: int,
    epochs: int,
    batch_size: int,
    grad_accum: int,
    learning_rate: float,
    lora_r: int,
    lora_alpha: int,
    gradient_checkpointing: bool,
    seed: int,
    adapter_out: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Train L2 triage QLoRA adapter on A100-40GB (bf16 + 4-bit, no FP8)."""
    try:
        import torch
        from datasets import Dataset
        from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            BitsAndBytesConfig,
        )
        from trl import SFTConfig, SFTTrainer
    except ImportError as exc:
        raise RuntimeError(
            "Full A100 QLoRA training requires torch, datasets, transformers, "
            "peft, bitsandbytes, and trl. Use --dry-run on CPU without GPU packages."
        ) from exc

    torch.manual_seed(seed)
    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    def _render_chat(
        msgs: list[dict[str, Any]],
        *,
        add_generation_prompt: bool,
    ) -> str:
        try:
            return tokenizer.apply_chat_template(
                msgs,
                tokenize=False,
                add_generation_prompt=add_generation_prompt,
                enable_thinking=False,
            )
        except TypeError:
            return tokenizer.apply_chat_template(
                msgs,
                tokenize=False,
                add_generation_prompt=add_generation_prompt,
            )

    def _format_train(row: Mapping[str, Any]) -> dict[str, str]:
        msgs = format_l2_chat_messages(row["messages"], drop_last_assistant=False)
        text = _render_chat(msgs, add_generation_prompt=False)
        return {"text": text}

    train_ds = Dataset.from_list([_format_train(r) for r in train_rows])
    val_ds = Dataset.from_list([_format_train(r) for r in val_rows])

    compute_dtype = torch.bfloat16 if precision == "bf16" else torch.float32
    quant_config = None
    if quantization == "4bit":
        quant_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=compute_dtype,
        )

    load_params = inspect.signature(AutoModelForCausalLM.from_pretrained).parameters
    dtype_kwarg = (
        {"dtype": compute_dtype}
        if "dtype" in load_params
        else {"torch_dtype": compute_dtype}
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_name,
        quantization_config=quant_config,
        device_map="auto",
        trust_remote_code=False,
        **dtype_kwarg,
    )
    if gradient_checkpointing:
        model.config.use_cache = False
    if quantization == "4bit":
        model = prepare_model_for_kbit_training(
            model, use_gradient_checkpointing=gradient_checkpointing
        )

    lora_config = LoraConfig(
        r=lora_r,
        lora_alpha=lora_alpha,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=[
            "q_proj",
            "k_proj",
            "v_proj",
            "o_proj",
            "gate_proj",
            "up_proj",
            "down_proj",
        ],
    )
    model = get_peft_model(model, lora_config)

    sft_params = inspect.signature(SFTConfig.__init__).parameters
    sft_kwargs: dict[str, Any] = {
        "output_dir": str(output_dir),
        "num_train_epochs": epochs,
        "per_device_train_batch_size": batch_size,
        "per_device_eval_batch_size": batch_size,
        "gradient_accumulation_steps": grad_accum,
        "learning_rate": learning_rate,
        "bf16": precision == "bf16",
        "fp16": False,
        "gradient_checkpointing": gradient_checkpointing,
        "eval_strategy": "epoch",
        "save_strategy": "epoch",
        "load_best_model_at_end": True,
        "metric_for_best_model": "eval_loss",
        "seed": seed,
        "report_to": "none",
        "dataset_text_field": "text",
    }
    if "max_length" in sft_params:
        sft_kwargs["max_length"] = max_seq_len
    elif "max_seq_length" in sft_params:
        sft_kwargs["max_seq_length"] = max_seq_len
    if gradient_checkpointing and "gradient_checkpointing_kwargs" in sft_params:
        sft_kwargs["gradient_checkpointing_kwargs"] = {"use_reentrant": False}

    sft_config = SFTConfig(**sft_kwargs)
    trainer_params = inspect.signature(SFTTrainer.__init__).parameters
    tok_kwarg = (
        {"processing_class": tokenizer}
        if "processing_class" in trainer_params
        else {"tokenizer": tokenizer}
    )
    trainer = SFTTrainer(
        model=model,
        args=sft_config,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        **tok_kwarg,
    )
    trainer.train()

    from pipeline.artifact_guard import (
        verify_safetensors_artifact,
        write_sha256_manifest,
    )

    adapter_dir = adapter_out if adapter_out is not None else (output_dir / "adapter")
    adapter_dir.mkdir(parents=True, exist_ok=True)
    trainer.model.save_pretrained(str(adapter_dir), safe_serialization=True)
    tokenizer.save_pretrained(str(adapter_dir))
    write_sha256_manifest(adapter_dir)
    verify_safetensors_artifact(adapter_dir)

    model_for_eval = trainer.model
    model_for_eval.eval()
    if gradient_checkpointing:
        model_for_eval.config.use_cache = True
    if getattr(model_for_eval, "generation_config", None) is not None:
        model_for_eval.generation_config.temperature = None
        model_for_eval.generation_config.top_p = None
        model_for_eval.generation_config.top_k = None

    def _generate_split(
        rows: Sequence[Mapping[str, Any]],
        eval_batch_size: int = 8,
    ) -> list[str]:
        outputs: list[str] = []
        orig_padding_side = tokenizer.padding_side
        tokenizer.padding_side = "left"
        try:
            for start in range(0, len(rows), eval_batch_size):
                batch_rows = rows[start : start + eval_batch_size]
                prompts = [
                    _render_chat(
                        format_l2_chat_messages(
                            row["messages"],
                            drop_last_assistant=True,
                        ),
                        add_generation_prompt=True,
                    )
                    for row in batch_rows
                ]
                encoded = tokenizer(
                    prompts,
                    return_tensors="pt",
                    padding=True,
                    truncation=True,
                    max_length=max_seq_len,
                ).to(model_for_eval.device)
                prompt_len = encoded["input_ids"].shape[1]
                with torch.no_grad():
                    generated = model_for_eval.generate(
                        **encoded,
                        max_new_tokens=256,
                        do_sample=False,
                        pad_token_id=tokenizer.pad_token_id,
                    )
                for seq in generated:
                    decoded = tokenizer.decode(
                        seq[prompt_len:], skip_special_tokens=True
                    ).strip()
                    outputs.append(decoded)
        finally:
            tokenizer.padding_side = orig_padding_side
        return outputs

    val_preds = _generate_split(val_rows)
    # locked_test is evaluated strictly once after training completes.
    test_preds = _generate_split(locked_test_rows)
    return val_preds, test_preds


def run_l2_training(
    *,
    data_dir: Path,
    output_dir: Path,
    metrics_out: Path | None = None,
    adapter_out: Path | None = None,
    model_name: str = DEFAULT_MODEL_NAME,
    group_key: str = "group_id",
    precision: str = "bf16",
    quantization: str = "4bit",
    max_seq_len: int = 1024,
    epochs: int = 1,
    batch_size: int = 2,
    grad_accum: int = 4,
    learning_rate: float = 2e-4,
    lora_r: int = 16,
    lora_alpha: int = 32,
    gradient_checkpointing: bool = True,
    seed: int = 42,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate L2 splits, enforce disjoint groups + no FP8, train/dry-run, score."""
    resolved_precision = validate_a100_precision(precision)
    resolved_quant = validate_quantization(quantization)

    train_rows = load_l2_jsonl(data_dir / "l2_train.jsonl")
    val_rows = load_l2_jsonl(data_dir / "l2_val.jsonl")
    locked_test_rows = load_l2_jsonl(data_dir / "l2_locked_test.jsonl")

    if not train_rows or not val_rows or not locked_test_rows:
        raise ValueError(
            "l2_train.jsonl, l2_val.jsonl, and l2_locked_test.jsonl must be non-empty"
        )

    group_counts = assert_disjoint_splits(
        train_rows,
        val_rows,
        locked_test_rows,
        group_key=group_key,
    )

    if dry_run:
        val_preds = _fit_and_predict_dry_run(train_rows, val_rows)
        test_preds = _fit_and_predict_dry_run(train_rows, locked_test_rows)
    else:
        val_preds, test_preds = _train_and_eval_qlora(
            train_rows=train_rows,
            val_rows=val_rows,
            locked_test_rows=locked_test_rows,
            model_name=model_name,
            output_dir=output_dir,
            adapter_out=adapter_out,
            precision=resolved_precision,
            quantization=resolved_quant,
            max_seq_len=max_seq_len,
            epochs=epochs,
            batch_size=batch_size,
            grad_accum=grad_accum,
            learning_rate=learning_rate,
            lora_r=lora_r,
            lora_alpha=lora_alpha,
            gradient_checkpointing=gradient_checkpointing,
            seed=seed,
        )

    report = {
        "schema": "l2_triage_eval_v1",
        "model_name": model_name,
        "precision": resolved_precision,
        "quantization": resolved_quant,
        "max_seq_len": max_seq_len,
        "epochs": epochs,
        "gradient_checkpointing": gradient_checkpointing,
        "dry_run": dry_run,
        "group_key": group_key,
        "egress_block_verified": True,
        "disjoint_groups_verified": True,
        "locked_test_eval_only": True,
        "split_counts": {
            "train_records": len(train_rows),
            "val_records": len(val_rows),
            "locked_test_records": len(locked_test_rows),
            **group_counts,
        },
        "val_metrics": evaluate_l2_predictions(val_rows, val_preds),
        "locked_test_metrics": evaluate_l2_predictions(locked_test_rows, test_preds),
    }

    target_metrics = (
        metrics_out
        if metrics_out is not None
        else output_dir / "l2_locked_test_metrics.json"
    )
    target_metrics.parent.mkdir(parents=True, exist_ok=True)
    target_metrics.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Train Layer 2 SOC triage QLoRA model on Colab A100-40GB "
            "(bf16 + 4-bit, no FP8) or run a local CPU --dry-run."
        )
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        required=True,
        help="Directory holding l2_train.jsonl, l2_val.jsonl, l2_locked_test.jsonl",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("models/l2_triage"),
        help="Adapter checkpoint / metrics output directory",
    )
    parser.add_argument(
        "--metrics-out",
        type=Path,
        default=None,
        help="Output JSON path (default: <output-dir>/l2_locked_test_metrics.json)",
    )
    parser.add_argument(
        "--adapter-out",
        type=Path,
        default=None,
        help="Optional directory to save .safetensors QLoRA adapter + SHA-256 manifest",
    )
    parser.add_argument(
        "--model-name",
        default=DEFAULT_MODEL_NAME,
        help=f"Hugging Face causal LM ID (default: {DEFAULT_MODEL_NAME})",
    )
    parser.add_argument(
        "--group-key",
        default="group_id",
        help="Group key asserted disjoint across splits (default: group_id)",
    )
    parser.add_argument(
        "--precision",
        default="bf16",
        help="Compute precision: bf16 or fp32 (FP8 explicitly rejected on A100)",
    )
    parser.add_argument(
        "--quantization",
        default="4bit",
        help="Quantization mode: 4bit (QLoRA/NF4) or none (FP8 rejected)",
    )
    parser.add_argument("--max-seq-len", type=int, default=1024)
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--batch-size", type=int, default=2)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=2e-4)
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--lora-alpha", type=int, default=32)
    parser.add_argument("--no-gradient-checkpointing", action="store_true")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run local CPU validation and baseline JSON scoring (no GPU deps)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_l2_training(
        data_dir=args.data_dir,
        output_dir=args.output_dir,
        metrics_out=args.metrics_out,
        adapter_out=args.adapter_out,
        model_name=args.model_name,
        group_key=args.group_key,
        precision=args.precision,
        quantization=args.quantization,
        max_seq_len=args.max_seq_len,
        epochs=args.epochs,
        batch_size=args.batch_size,
        grad_accum=args.grad_accum,
        learning_rate=args.learning_rate,
        lora_r=args.lora_r,
        lora_alpha=args.lora_alpha,
        gradient_checkpointing=not args.no_gradient_checkpointing,
        seed=args.seed,
        dry_run=args.dry_run,
    )
    lm = report["locked_test_metrics"]
    sys.stdout.write(
        json.dumps(
            {
                "dry_run": report["dry_run"],
                "disjoint_groups_verified": report["disjoint_groups_verified"],
                "json_schema_validity_rate": lm["json_schema_validity_rate"],
                "priority_accuracy": lm["priority_accuracy"],
                "priority_macro_f1": lm["priority_macro_f1"],
            },
            sort_keys=True,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
