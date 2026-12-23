"""Deterministic SHA-256 grouped 80/10/10 dataset splitter.

All records sharing the same group key value are assigned to a single split
(`train`, `val`, or `locked_test`) using SHA-256 ordering over group IDs, and
a hard zero-overlap assertion is enforced before returning or writing outputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SPLIT_NAMES: tuple[str, str, str] = ("train", "val", "locked_test")
DEFAULT_RATIOS: tuple[float, float, float] = (0.8, 0.1, 0.1)


def group_digest(group_id: str, salt: str = "") -> str:
    """Return the SHA-256 hex digest used to order a group deterministically."""
    payload = f"{salt}:{group_id}" if salt else group_id
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _extract_group_id(record: Mapping[str, Any], group_key: str) -> str:
    if group_key not in record:
        raise ValueError(f"Record missing required group key {group_key!r}")
    value = record[group_key]
    if value is None:
        raise ValueError(f"Record has None value for group key {group_key!r}")
    group_id = str(value).strip()
    if not group_id:
        raise ValueError(f"Record has blank value for group key {group_key!r}")
    return group_id


def assert_zero_overlap(
    splits: Mapping[str, Sequence[Mapping[str, Any]]],
    group_key: str,
) -> None:
    """Raise AssertionError if any group ID appears in more than one split."""
    seen: dict[str, str] = {}
    overlaps: list[tuple[str, str, str]] = []
    for split_name, records in splits.items():
        for rec in records:
            gid = _extract_group_id(rec, group_key)
            prev_split = seen.get(gid)
            if prev_split is not None and prev_split != split_name:
                overlaps.append((gid, prev_split, split_name))
            else:
                seen[gid] = split_name
    if overlaps:
        sample = ", ".join(
            f"{gid} ({a} vs {b})" for gid, a, b in sorted(set(overlaps))[:5]
        )
        raise AssertionError(
            f"Group overlap detected across splits ({len(set(overlaps))} "
            f"conflicts): {sample}"
        )


def _compute_split_counts(
    num_groups: int,
    ratios: tuple[float, float, float],
) -> tuple[int, int, int]:
    train_ratio, val_ratio, test_ratio = ratios
    if num_groups == 0:
        return (0, 0, 0)
    if num_groups >= 3 and val_ratio > 0.0 and test_ratio > 0.0:
        n_val = max(1, int(num_groups * val_ratio))
        n_test = max(1, int(num_groups * test_ratio))
        n_train = num_groups - n_val - n_test
        if n_train < 1:
            raise ValueError(
                f"Ratios {ratios} leave no train groups for {num_groups} groups"
            )
        return (n_train, n_val, n_test)
    train_end = round(num_groups * train_ratio)
    val_end = round(num_groups * (train_ratio + val_ratio))
    return (train_end, val_end - train_end, num_groups - val_end)


def build_grouped_splits(
    records: Sequence[Mapping[str, Any]],
    group_key: str = "group_id",
    ratios: tuple[float, float, float] = DEFAULT_RATIOS,
    salt: str = "",
) -> dict[str, list[dict[str, Any]]]:
    """Split records into deterministic SHA-256 grouped train/val/locked_test sets."""
    if len(ratios) != 3:
        raise ValueError(f"Expected 3 ratios (train, val, locked_test), got {ratios}")
    if any(r < 0.0 for r in ratios) or abs(sum(ratios) - 1.0) > 1e-9:
        raise ValueError(f"Ratios must be non-negative and sum to 1.0, got {ratios}")

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        gid = _extract_group_id(rec, group_key)
        grouped[gid].append(dict(rec))

    ordered_groups = sorted(
        grouped.keys(),
        key=lambda gid: (group_digest(gid, salt), gid),
    )
    n_train, n_val, _ = _compute_split_counts(len(ordered_groups), ratios)

    group_buckets = {
        "train": ordered_groups[:n_train],
        "val": ordered_groups[n_train : n_train + n_val],
        "locked_test": ordered_groups[n_train + n_val :],
    }

    splits: dict[str, list[dict[str, Any]]] = {name: [] for name in SPLIT_NAMES}
    for split_name in SPLIT_NAMES:
        for gid in group_buckets[split_name]:
            splits[split_name].extend(grouped[gid])

    assert_zero_overlap(splits, group_key)
    return splits


def load_records(path: Path) -> list[dict[str, Any]]:
    """Load records from a `.jsonl` file or a JSON array file."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        records: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise TypeError(f"Expected JSON object on line {line_no} of {path}")
            records.append(item)
        return records

    payload = json.loads(text)
    if not isinstance(payload, list) or not all(isinstance(x, dict) for x in payload):
        raise ValueError(f"Expected a JSON array of objects in {path}")
    return payload


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_splits(
    splits: Mapping[str, Sequence[Mapping[str, Any]]],
    output_dir: Path,
    group_key: str,
) -> dict[str, Any]:
    """Write train/val/locked_test JSONL files and a SHA-256 manifest."""
    assert_zero_overlap(splits, group_key)
    output_dir.mkdir(parents=True, exist_ok=True)

    manifest_splits: dict[str, dict[str, Any]] = {}
    for split_name in SPLIT_NAMES:
        rows = splits.get(split_name, [])
        out_path = output_dir / f"{split_name}.jsonl"
        with out_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
        unique_groups = {_extract_group_id(row, group_key) for row in rows}
        manifest_splits[split_name] = {
            "path": out_path.name,
            "record_count": len(rows),
            "group_count": len(unique_groups),
            "sha256": _sha256_file(out_path),
        }

    manifest = {
        "schema": "grouped_splits_manifest_v1",
        "group_key": group_key,
        "zero_overlap_verified": True,
        "splits": manifest_splits,
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def _parse_ratios(raw: str) -> tuple[float, float, float]:
    parts = [part.strip() for part in raw.split(",")]
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("ratios must be three comma-separated floats")
    try:
        values = tuple(float(p) for p in parts)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid ratio value: {exc}") from exc
    return (values[0], values[1], values[2])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build deterministic SHA-256 grouped train/val/locked_test splits."
    )
    parser.add_argument("--input", type=Path, required=True, help="JSON or JSONL input")
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Destination directory for split JSONL files and manifest.json",
    )
    parser.add_argument("--group-key", default="group_id", help="Field to group by")
    parser.add_argument("--salt", default="", help="Optional SHA-256 salt prefix")
    parser.add_argument(
        "--ratios",
        type=_parse_ratios,
        default=DEFAULT_RATIOS,
        help="Comma-separated train,val,locked_test ratios (default: 0.8,0.1,0.1)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    records = load_records(args.input)
    splits = build_grouped_splits(
        records,
        group_key=args.group_key,
        ratios=args.ratios,
        salt=args.salt,
    )
    manifest = write_splits(splits, args.output_dir, args.group_key)
    sys.stdout.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
