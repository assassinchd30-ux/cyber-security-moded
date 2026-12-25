"""Build EgressBlock-verified Layer 2 SOC triage instruction splits.

PROTOTYPE / LAB — strictly defensive SOC triage formatting only.
Reads `data/splits/{train,val,locked_test}.jsonl`, validates every row through
`gateway.rev_c_controls.EgressBlock` before writing any output, emits strict
JSON assistant targets with `priority`, `source_type`, `mitre_hint`,
`escalate_to_human`, and `defensive_next_step`, and asserts zero group overlap.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from data.build_splits import SPLIT_NAMES, assert_zero_overlap, load_records
from gateway.rev_c_controls import EgressBlock

APPROVED_PUBLIC_SOURCES: frozenset[str] = frozenset(
    {
        "cisa_kev",
        "sigmahq",
        "synthetic_kev",
        "synthetic_sigma",
        "synthetic_benign",
        "synthetic_lab",
    }
)
REQUIRED_TRIAGE_KEYS: tuple[str, ...] = (
    "priority",
    "source_type",
    "mitre_hint",
    "escalate_to_human",
    "defensive_next_step",
)
OPTIONAL_TRIAGE_KEYS: tuple[str, ...] = ("cited_evidence",)
CITED_EVIDENCE_ENTRY_KEYS: tuple[str, ...] = ("field", "value", "event_id")
L2_SYSTEM_PROMPT = (
    "You are a strictly defensive SOC triage assistant (PROTOTYPE / LAB). "
    "Analyze the provided public security advisory or detection rule metadata "
    "and respond ONLY with a single valid JSON object containing the exact keys: "
    "priority, source_type, mitre_hint, escalate_to_human, defensive_next_step. "
    "Never generate exploit payloads or offensive instructions."
)

_MITRE_TECHNIQUE_RE = re.compile(r"\battack\.(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_MITRE_TACTIC_RE = re.compile(r"\battack\.([a-z0-9-]+)\b", re.IGNORECASE)


def _prepare_for_egress(row: Mapping[str, Any]) -> dict[str, Any]:
    """Attach public_or_synthetic=True only when absent AND source is approved."""
    candidate = dict(row)
    source = str(candidate.get("source", "")).strip().lower()
    if "public_or_synthetic" not in candidate and source in APPROVED_PUBLIC_SOURCES:
        candidate["public_or_synthetic"] = True
    return candidate


def extract_mitre_hint(text: str, source: str) -> str:
    """Extract a deterministic MITRE ATT&CK hint or advisory classification."""
    tech_match = _MITRE_TECHNIQUE_RE.search(text)
    if tech_match is not None:
        return tech_match.group(1).upper()
    tactic_match = _MITRE_TACTIC_RE.search(text)
    if tactic_match is not None:
        return tactic_match.group(1).lower()
    if source in {"cisa_kev", "synthetic_kev"}:
        return "CISA-KEV"
    return "unmapped"


def defensive_next_step(priority: str, source_type: str) -> str:
    """Return a concise defensive remediation/triage action."""
    if priority == "high_priority_alert":
        if source_type in {"cisa_kev", "synthetic_kev"}:
            return (
                "Check asset exposure, apply vendor patch or mitigation, "
                "and route to Analyst Queue for human review."
            )
        return (
            "Correlate matching telemetry via OCSF and DuckDB subgraph, "
            "and route to Analyst Queue for human review."
        )
    return "Log normalized OCSF event for baseline monitoring; no immediate escalation."


def format_l2_record(
    validated_row: Mapping[str, Any],
    *,
    group_key: str = "group_id",
) -> dict[str, Any]:
    """Format an EgressBlock-validated row into a defensive L2 chat JSONL item."""
    if "text" not in validated_row or "label" not in validated_row:
        raise ValueError("Row missing required 'text' or 'label' field")
    if group_key not in validated_row or not str(validated_row[group_key]).strip():
        raise ValueError(f"Row missing non-blank group key {group_key!r}")

    text = str(validated_row["text"]).strip()
    priority = str(validated_row["label"]).strip()
    source_type = str(validated_row.get("source", "unknown")).strip() or "unknown"
    mitre_hint = extract_mitre_hint(text, source_type.lower())
    next_step = defensive_next_step(priority, source_type.lower())
    gid = str(validated_row[group_key]).strip()

    target: dict[str, Any] = {
        "priority": priority,
        "source_type": source_type,
        "mitre_hint": mitre_hint,
        "escalate_to_human": priority == "high_priority_alert",
        "defensive_next_step": next_step,
    }
    messages = [
        {"role": "system", "content": L2_SYSTEM_PROMPT},
        {"role": "user", "content": text},
        {"role": "assistant", "content": json.dumps(target, sort_keys=True)},
    ]

    record: dict[str, Any] = {
        "group_id": gid,
        "source": source_type,
        "label": priority,
        "public_or_synthetic": True,
        "target": target,
        "messages": messages,
    }
    if group_key != "group_id":
        record[group_key] = gid
    return record


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_l2_splits(
    splits_dir: Path,
    output_dir: Path | None = None,
    *,
    group_key: str = "group_id",
) -> dict[str, Any]:
    """Validate splits via EgressBlock, format L2 JSONL, and assert zero overlap."""
    target_dir = output_dir if output_dir is not None else splits_dir
    egress = EgressBlock()

    # Validate and format every split atomically before writing any file.
    l2_splits: dict[str, list[dict[str, Any]]] = {}
    for split_name in SPLIT_NAMES:
        raw_rows = load_records(splits_dir / f"{split_name}.jsonl")
        formatted_rows: list[dict[str, Any]] = []
        for row in raw_rows:
            validated = egress.validate_record(_prepare_for_egress(row))
            formatted_rows.append(format_l2_record(validated, group_key=group_key))
        l2_splits[split_name] = formatted_rows

    assert_zero_overlap(l2_splits, group_key)

    target_dir.mkdir(parents=True, exist_ok=True)
    manifest_splits: dict[str, dict[str, Any]] = {}
    for split_name in SPLIT_NAMES:
        rows = l2_splits[split_name]
        out_path = target_dir / f"l2_{split_name}.jsonl"
        with out_path.open("w", encoding="utf-8") as handle:
            for item in rows:
                handle.write(json.dumps(item, sort_keys=True) + "\n")
        label_counts = dict(sorted(Counter(r["label"] for r in rows).items()))
        source_counts = dict(sorted(Counter(r["source"] for r in rows).items()))
        manifest_splits[split_name] = {
            "path": out_path.name,
            "record_count": len(rows),
            "group_count": len({r[group_key] for r in rows}),
            "label_counts": label_counts,
            "source_counts": source_counts,
            "sha256": _sha256_file(out_path),
        }

    manifest = {
        "schema": "l2_triage_splits_manifest_v1",
        "group_key": group_key,
        "egress_block_verified": True,
        "zero_overlap_verified": True,
        "splits": manifest_splits,
    }
    manifest_path = target_dir / "l2_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Convert EgressBlock-verified grouped splits into Layer 2 SOC triage "
            "instruction JSONL splits."
        )
    )
    parser.add_argument(
        "--splits-dir",
        type=Path,
        default=Path("data/splits"),
        help="Directory holding train.jsonl, val.jsonl, and locked_test.jsonl",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Output directory for l2_*.jsonl (default: same as --splits-dir)",
    )
    parser.add_argument(
        "--group-key",
        default="group_id",
        help="Group key used for zero-overlap enforcement (default: group_id)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    manifest = build_l2_splits(
        args.splits_dir,
        output_dir=args.output_dir,
        group_key=args.group_key,
    )
    sys.stdout.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
