"""Layer 1 defensive guardrail encoder trainer (Colab L4 + local CPU dry-run).

PROTOTYPE / LAB — strictly defensive classification only.
Cloud Boundary & Egress Block: Google Colab is NOT air-gapped. Never upload or
train on customer alerts, tenant telemetry, PII, secrets, or proprietary logs.
Compute Policy: Layer 1 targets a Colab L4 (24 GB) GPU using bf16 or fp16
precision. FP8 is explicitly rejected.
Evaluation Integrity: `train.jsonl` and `val.jsonl` drive training and model
selection; `locked_test.jsonl` is strictly eval-only after disjoint-group checks.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

DEFAULT_MODEL_NAME = "answerdotai/ModernBERT-large"
ALLOWED_PRECISIONS: frozenset[str] = frozenset({"bf16", "fp16", "fp32"})
_TOKEN_RE = re.compile(r"[a-z0-9_:-]+")


def validate_precision(precision: str) -> str:
    """Validate precision policy (bf16/fp16/fp32 only; FP8 explicitly blocked)."""
    if not isinstance(precision, str):
        raise TypeError(f"Precision must be a string, got {type(precision).__name__}")
    normalized = precision.strip().lower()
    if normalized in {"fp8", "float8", "fp8_e4m3", "fp8_e5m2"}:
        raise ValueError(
            f"Precision {precision!r} is disallowed; use bf16 or fp16 "
            "(no FP8 policy on L4/A100 lab configs)."
        )
    if normalized not in ALLOWED_PRECISIONS:
        allowed = ", ".join(sorted(ALLOWED_PRECISIONS))
        raise ValueError(
            f"Unsupported precision {precision!r}; expected one of: {allowed}"
        )
    return normalized


def load_split_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load a split JSONL file and validate required `text` and `label` fields."""
    if not path.is_file():
        raise FileNotFoundError(f"Split file not found: {path}")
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
        if "text" not in item or "label" not in item:
            raise ValueError(
                f"Record on line {line_no} of {path} missing 'text' or 'label'"
            )
        rows.append(item)
    return rows


def _group_set(
    rows: Sequence[Mapping[str, Any]],
    split_name: str,
    group_key: str,
) -> set[str]:
    groups: set[str] = set()
    for idx, row in enumerate(rows):
        if group_key not in row:
            raise ValueError(
                f"{split_name} record {idx} missing group key {group_key!r}"
            )
        raw_val = row[group_key]
        if raw_val is None:
            raise ValueError(
                f"{split_name} record {idx} has None for group key {group_key!r}"
            )
        gid = str(raw_val).strip()
        if not gid:
            raise ValueError(
                f"{split_name} record {idx} has blank group key {group_key!r}"
            )
        groups.add(gid)
    return groups


def assert_disjoint_splits(
    train_rows: Sequence[Mapping[str, Any]],
    val_rows: Sequence[Mapping[str, Any]],
    locked_test_rows: Sequence[Mapping[str, Any]],
    group_key: str = "group_id",
) -> dict[str, int]:
    """Assert zero group overlap across train, val, and eval-only locked_test."""
    train_groups = _group_set(train_rows, "train", group_key)
    val_groups = _group_set(val_rows, "val", group_key)
    test_groups = _group_set(locked_test_rows, "locked_test", group_key)

    pairs = (
        ("train", train_groups, "val", val_groups),
        ("train", train_groups, "locked_test", test_groups),
        ("val", val_groups, "locked_test", test_groups),
    )
    conflicts: list[str] = []
    for name_a, groups_a, name_b, groups_b in pairs:
        overlap = sorted(groups_a & groups_b)
        if overlap:
            sample = ", ".join(overlap[:5])
            conflicts.append(
                f"{name_a}&{name_b} share {len(overlap)} groups ({sample})"
            )
    if conflicts:
        raise AssertionError(
            "Split group leakage detected: " + "; ".join(conflicts)
        )

    return {
        "train_groups": len(train_groups),
        "val_groups": len(val_groups),
        "locked_test_groups": len(test_groups),
    }


def compute_classification_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    labels: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compute precision, recall, F1, accuracy, and confusion matrix (stdlib)."""
    if len(y_true) != len(y_pred):
        raise ValueError(
            f"Length mismatch: len(y_true)={len(y_true)} vs len(y_pred)={len(y_pred)}"
        )
    if not y_true:
        raise ValueError("Cannot compute metrics on empty predictions")

    resolved_labels = (
        list(labels) if labels is not None else sorted(set(y_true) | set(y_pred))
    )
    label_to_idx = {label: idx for idx, label in enumerate(resolved_labels)}
    size = len(resolved_labels)
    matrix = [[0 for _ in range(size)] for _ in range(size)]

    for truth, pred in zip(y_true, y_pred, strict=True):
        if truth not in label_to_idx or pred not in label_to_idx:
            raise ValueError(
                f"Label ({truth!r}, {pred!r}) missing from label list {resolved_labels}"
            )
        matrix[label_to_idx[truth]][label_to_idx[pred]] += 1

    per_class: dict[str, dict[str, float | int]] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    supports: list[int] = []
    correct = 0

    for idx, label in enumerate(resolved_labels):
        tp = matrix[idx][idx]
        correct += tp
        row_sum = sum(matrix[idx])
        col_sum = sum(matrix[r][idx] for r in range(size))
        precision = tp / col_sum if col_sum else 0.0
        recall = tp / row_sum if row_sum else 0.0
        f1 = (
            (2.0 * precision * recall / (precision + recall))
            if (precision + recall)
            else 0.0
        )
        per_class[label] = {
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "support": row_sum,
        }
        precisions.append(precision)
        recalls.append(recall)
        f1s.append(f1)
        supports.append(row_sum)

    total = len(y_true)
    weighted_f1 = (
        sum(f1 * sup for f1, sup in zip(f1s, supports, strict=True)) / total
    )
    matrix_dict = {
        true_label: {
            pred_label: matrix[r][c]
            for c, pred_label in enumerate(resolved_labels)
        }
        for r, true_label in enumerate(resolved_labels)
    }

    return {
        "labels": resolved_labels,
        "total_samples": total,
        "accuracy": round(correct / total, 6),
        "macro_precision": round(sum(precisions) / size, 6),
        "macro_recall": round(sum(recalls) / size, 6),
        "macro_f1": round(sum(f1s) / size, 6),
        "weighted_f1": round(weighted_f1, 6),
        "per_class": per_class,
        "confusion_matrix": matrix,
        "confusion_matrix_dict": matrix_dict,
    }


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _fit_and_predict_dry_run(
    train_rows: Sequence[Mapping[str, Any]],
    eval_rows: Sequence[Mapping[str, Any]],
    labels: Sequence[str],
) -> list[str]:
    """Fit a lightweight Laplace-smoothed Naive Bayes model strictly on train_rows."""
    doc_counts: Counter[str] = Counter()
    token_counts: dict[str, Counter[str]] = defaultdict(Counter)
    vocab: set[str] = set()

    for row in train_rows:
        lbl = str(row["label"])
        doc_counts[lbl] += 1
        tokens = _tokenize(str(row["text"]))
        token_counts[lbl].update(tokens)
        vocab.update(tokens)

    total_docs = max(1, sum(doc_counts.values()))
    vocab_size = max(1, len(vocab))
    label_totals = {lbl: sum(token_counts[lbl].values()) for lbl in labels}

    predictions: list[str] = []
    for row in eval_rows:
        tokens = _tokenize(str(row["text"]))
        best_label = labels[0]
        best_score = -math.inf
        for lbl in labels:
            prior = (doc_counts[lbl] + 1.0) / (total_docs + len(labels))
            score = math.log(prior)
            denom = label_totals[lbl] + vocab_size
            counts = token_counts[lbl]
            for tok in tokens:
                score += math.log((counts[tok] + 1.0) / denom)
            if score > best_score:
                best_score = score
                best_label = lbl
        predictions.append(best_label)
    return predictions


def _train_hf_encoder(
    *,
    train_rows: Sequence[Mapping[str, Any]],
    val_rows: Sequence[Mapping[str, Any]],
    locked_test_rows: Sequence[Mapping[str, Any]],
    labels: Sequence[str],
    model_name: str,
    output_dir: Path,
    precision: str,
    epochs: int,
    batch_size: int,
    learning_rate: float,
    max_length: int,
    seed: int,
    save_model_dir: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Train a Hugging Face encoder on Colab L4 (bf16/fp16) and predict locked_test."""
    try:
        import torch
        from transformers import (
            AutoModelForSequenceClassification,
            AutoTokenizer,
            DataCollatorWithPadding,
            Trainer,
            TrainingArguments,
        )
    except ImportError as exc:
        raise RuntimeError(
            "Full GPU training requires torch and transformers installed "
            "(intended for Colab L4). Use --dry-run on CPU without GPU packages."
        ) from exc

    torch.manual_seed(seed)
    label_to_id = {lbl: idx for idx, lbl in enumerate(labels)}
    id_to_label = dict(enumerate(labels))

    tokenizer = AutoTokenizer.from_pretrained(model_name)

    class _EncodedDataset(torch.utils.data.Dataset):
        def __init__(self, rows: Sequence[Mapping[str, Any]]) -> None:
            texts = [str(r["text"]) for r in rows]
            self.encodings = tokenizer(
                texts,
                truncation=True,
                max_length=max_length,
            )
            self.labels = [label_to_id[str(r["label"])] for r in rows]

        def __len__(self) -> int:
            return len(self.labels)

        def __getitem__(self, idx: int) -> dict[str, Any]:
            item = {k: v[idx] for k, v in self.encodings.items()}
            item["labels"] = self.labels[idx]
            return item

    train_ds = _EncodedDataset(train_rows)
    val_ds = _EncodedDataset(val_rows)
    # locked_test is never passed to training or model selection.
    locked_test_ds = _EncodedDataset(locked_test_rows)

    model = AutoModelForSequenceClassification.from_pretrained(
        model_name,
        num_labels=len(labels),
        id2label=id_to_label,
        label2id=label_to_id,
    )

    training_args = TrainingArguments(
        output_dir=str(output_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        bf16=(precision == "bf16"),
        fp16=(precision == "fp16"),
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        seed=seed,
        report_to="none",
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        data_collator=DataCollatorWithPadding(tokenizer=tokenizer),
    )
    trainer.train()

    val_logits = trainer.predict(val_ds).predictions
    val_preds = [id_to_label[int(row.argmax())] for row in val_logits]

    test_logits = trainer.predict(locked_test_ds).predictions
    test_preds = [id_to_label[int(row.argmax())] for row in test_logits]

    from pipeline.artifact_guard import (
        verify_safetensors_artifact,
        write_sha256_manifest,
    )

    checkpoint_dir = save_model_dir if save_model_dir is not None else (
        output_dir / "checkpoint"
    )
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    export_model = trainer.model
    if precision == "bf16":
        export_model = export_model.to(torch.bfloat16)
    export_model.save_pretrained(str(checkpoint_dir), safe_serialization=True)
    tokenizer.save_pretrained(str(checkpoint_dir))
    write_sha256_manifest(checkpoint_dir)
    verify_safetensors_artifact(checkpoint_dir)
    return val_preds, test_preds


def run_training(
    *,
    data_dir: Path,
    output_dir: Path,
    metrics_out: Path | None = None,
    save_model_dir: Path | None = None,
    model_name: str = DEFAULT_MODEL_NAME,
    group_key: str = "group_id",
    precision: str = "bf16",
    epochs: int = 3,
    batch_size: int = 16,
    learning_rate: float = 2e-5,
    max_length: int = 512,
    seed: int = 42,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Load grouped splits, assert disjoint groups, train/dry-run, and save metrics."""
    resolved_precision = validate_precision(precision)
    train_rows = load_split_jsonl(data_dir / "train.jsonl")
    val_rows = load_split_jsonl(data_dir / "val.jsonl")
    locked_test_rows = load_split_jsonl(data_dir / "locked_test.jsonl")

    if not train_rows or not val_rows or not locked_test_rows:
        raise ValueError(
            "train.jsonl, val.jsonl, and locked_test.jsonl must all be non-empty"
        )

    group_counts = assert_disjoint_splits(
        train_rows,
        val_rows,
        locked_test_rows,
        group_key=group_key,
    )
    labels = sorted({str(row["label"]) for row in train_rows})
    if len(labels) < 2:
        raise ValueError(f"Expected at least 2 classes in train.jsonl, got {labels}")

    if dry_run:
        val_preds = _fit_and_predict_dry_run(train_rows, val_rows, labels)
        test_preds = _fit_and_predict_dry_run(train_rows, locked_test_rows, labels)
    else:
        val_preds, test_preds = _train_hf_encoder(
            train_rows=train_rows,
            val_rows=val_rows,
            locked_test_rows=locked_test_rows,
            labels=labels,
            model_name=model_name,
            output_dir=output_dir,
            save_model_dir=save_model_dir,
            precision=resolved_precision,
            epochs=epochs,
            batch_size=batch_size,
            learning_rate=learning_rate,
            max_length=max_length,
            seed=seed,
        )

    val_true = [str(r["label"]) for r in val_rows]
    test_true = [str(r["label"]) for r in locked_test_rows]

    report = {
        "schema": "l1_guardrail_eval_v1",
        "model_name": model_name,
        "precision": resolved_precision,
        "dry_run": dry_run,
        "group_key": group_key,
        "disjoint_groups_verified": True,
        "locked_test_eval_only": True,
        "split_counts": {
            "train_records": len(train_rows),
            "val_records": len(val_rows),
            "locked_test_records": len(locked_test_rows),
            **group_counts,
        },
        "val_metrics": compute_classification_metrics(
            val_true, val_preds, labels=labels
        ),
        "locked_test_metrics": compute_classification_metrics(
            test_true, test_preds, labels=labels
        ),
    }

    target_metrics_path = (
        metrics_out if metrics_out is not None else output_dir / "locked_test_metrics.json"
    )
    target_metrics_path.parent.mkdir(parents=True, exist_ok=True)
    target_metrics_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Train Layer 1 guardrail encoder on Colab L4 (bf16/fp16, no FP8) "
            "or run a CPU --dry-run check with disjoint-group verification."
        )
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        required=True,
        help="Directory holding train.jsonl, val.jsonl, and locked_test.jsonl",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("models/l1_guardrail"),
        help="Model checkpoint / report output directory",
    )
    parser.add_argument(
        "--metrics-out",
        type=Path,
        default=None,
        help="Path for locked_test metrics JSON (default: <output-dir>/locked_test_metrics.json)",
    )
    parser.add_argument(
        "--save-model-dir",
        type=Path,
        default=None,
        help="Optional directory to save final .safetensors model + SHA-256 manifest",
    )
    parser.add_argument(
        "--model-name",
        default=DEFAULT_MODEL_NAME,
        help=f"Hugging Face encoder ID (default: {DEFAULT_MODEL_NAME})",
    )
    parser.add_argument(
        "--group-key",
        default="group_id",
        help="Group identifier field checked for zero overlap (default: group_id)",
    )
    parser.add_argument(
        "--precision",
        default="bf16",
        help="Training precision: bf16, fp16, or fp32 (FP8 is rejected)",
    )
    parser.add_argument("--epochs", type=int, default=3, help="Training epochs")
    parser.add_argument("--batch-size", type=int, default=16, help="Batch size")
    parser.add_argument(
        "--learning-rate", type=float, default=2e-5, help="Learning rate"
    )
    parser.add_argument("--max-length", type=int, default=512, help="Max token length")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify data loading, disjoint groups, and metrics locally on CPU",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_training(
        data_dir=args.data_dir,
        output_dir=args.output_dir,
        metrics_out=args.metrics_out,
        save_model_dir=args.save_model_dir,
        model_name=args.model_name,
        group_key=args.group_key,
        precision=args.precision,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        seed=args.seed,
        dry_run=args.dry_run,
    )
    sys.stdout.write(
        json.dumps(
            {
                "dry_run": report["dry_run"],
                "disjoint_groups_verified": report["disjoint_groups_verified"],
                "locked_test_macro_f1": report["locked_test_metrics"]["macro_f1"],
                "locked_test_accuracy": report["locked_test_metrics"]["accuracy"],
            },
            sort_keys=True,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
