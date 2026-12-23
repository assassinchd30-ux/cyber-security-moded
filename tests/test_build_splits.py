"""Unit tests for data.build_splits (synthetic fixtures only)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from data.build_splits import (
    SPLIT_NAMES,
    assert_zero_overlap,
    build_grouped_splits,
    group_digest,
    write_splits,
)


def _synthetic_records(num_groups: int = 100, per_group: int = 2) -> list[dict]:
    records: list[dict] = []
    for g in range(num_groups):
        gid = f"case-{g:04d}"
        for i in range(per_group):
            records.append(
                {
                    "id": f"{gid}-evt-{i}",
                    "group_id": gid,
                    "label": "benign_lab" if g % 2 == 0 else "suspicious_lab",
                }
            )
    return records


def test_deterministic_and_order_invariant() -> None:
    records = _synthetic_records(num_groups=40, per_group=3)
    shuffled = list(records)
    random.Random(42).shuffle(shuffled)

    splits_a = build_grouped_splits(records, group_key="group_id")
    splits_b = build_grouped_splits(shuffled, group_key="group_id")

    for name in SPLIT_NAMES:
        groups_a = {r["group_id"] for r in splits_a[name]}
        groups_b = {r["group_id"] for r in splits_b[name]}
        assert groups_a == groups_b


def test_exact_80_10_10_proportions_and_group_integrity() -> None:
    records = _synthetic_records(num_groups=100, per_group=2)
    splits = build_grouped_splits(records, group_key="group_id")

    group_sets = {name: {r["group_id"] for r in splits[name]} for name in SPLIT_NAMES}
    assert len(group_sets["train"]) == 80
    assert len(group_sets["val"]) == 10
    assert len(group_sets["locked_test"]) == 10

    assert len(splits["train"]) == 160
    assert len(splits["val"]) == 20
    assert len(splits["locked_test"]) == 20

    assert group_sets["train"].isdisjoint(group_sets["val"])
    assert group_sets["train"].isdisjoint(group_sets["locked_test"])
    assert group_sets["val"].isdisjoint(group_sets["locked_test"])


def test_assert_zero_overlap_detects_leakage() -> None:
    splits = build_grouped_splits(_synthetic_records(num_groups=10, per_group=1))
    assert_zero_overlap(splits, "group_id")

    leaked = {k: list(v) for k, v in splits.items()}
    leaked["val"].append(dict(leaked["train"][0]))
    with pytest.raises(AssertionError, match="overlap"):
        assert_zero_overlap(leaked, "group_id")


def test_salt_changes_assignment_deterministically() -> None:
    records = _synthetic_records(num_groups=50, per_group=1)
    assert group_digest("case-0001", "a") != group_digest("case-0001", "b")

    s_a1 = build_grouped_splits(records, salt="salt-a")
    s_a2 = build_grouped_splits(records, salt="salt-a")
    s_b = build_grouped_splits(records, salt="salt-b")

    val_a1 = {r["group_id"] for r in s_a1["val"]}
    val_a2 = {r["group_id"] for r in s_a2["val"]}
    val_b = {r["group_id"] for r in s_b["val"]}
    assert val_a1 == val_a2
    assert val_a1 != val_b


def test_validation_errors() -> None:
    records = _synthetic_records(num_groups=5, per_group=1)
    with pytest.raises(ValueError, match="sum to 1.0"):
        build_grouped_splits(records, ratios=(0.7, 0.2, 0.2))

    with pytest.raises(ValueError, match="missing required group key"):
        build_grouped_splits([{"id": "x"}], group_key="group_id")

    with pytest.raises(ValueError, match="blank"):
        build_grouped_splits([{"id": "x", "group_id": "   "}], group_key="group_id")


def test_write_splits_outputs_jsonl_and_manifest(tmp_path: Path) -> None:
    records = _synthetic_records(num_groups=10, per_group=2)
    splits = build_grouped_splits(records, group_key="group_id")
    manifest = write_splits(splits, tmp_path, "group_id")

    assert manifest["zero_overlap_verified"] is True
    manifest_file = tmp_path / "manifest.json"
    assert manifest_file.is_file()
    loaded_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert loaded_manifest == manifest

    for name, expected_groups in (("train", 8), ("val", 1), ("locked_test", 1)):
        split_file = tmp_path / f"{name}.jsonl"
        assert split_file.is_file()
        lines = split_file.read_text(encoding="utf-8").splitlines()
        assert len(lines) == expected_groups * 2
        assert manifest["splits"][name]["group_count"] == expected_groups
        assert len(manifest["splits"][name]["sha256"]) == 64
