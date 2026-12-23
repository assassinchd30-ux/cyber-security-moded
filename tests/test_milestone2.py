"""Unit tests for Milestone 2 (strictly synthetic fixtures, zero network calls)."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from colab.train_l1_guardrail import (
    assert_disjoint_splits,
    compute_classification_metrics,
    validate_precision,
)
from colab.train_l1_guardrail import (
    main as train_main,
)
from data.build_splits import build_grouped_splits, write_splits
from data.fetch_open_data import (
    CISA_KEV_URL,
    SIGMAHQ_RULE_PREFIX,
    SIGMAHQ_TARBALL_URL,
    build_synthetic_fallback_records,
    extract_sigma_rules_from_tarball,
    fetch_approved_url,
    normalize_cisa_kev,
    normalize_sigma_rule,
    parse_sigma_yaml_minimal,
    validate_public_url,
)

REQUIRED_DATA_KEYS = frozenset(
    {"source", "family", "cve_id", "group_id", "text", "label"}
)


def test_allowlist_accepts_approved_public_urls() -> None:
    sigma_url = (
        SIGMAHQ_RULE_PREFIX
        + "linux/process_creation/proc_creation_lnx_at_command.yml"
    )
    assert validate_public_url(CISA_KEV_URL) == CISA_KEV_URL
    assert validate_public_url(SIGMAHQ_TARBALL_URL) == SIGMAHQ_TARBALL_URL
    assert validate_public_url(sigma_url) == sigma_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "file:///etc/passwd",
        "https://example.invalid/feed.json",
        "https://raw.githubusercontent.com/other-org/other-repo/main/rule.yml",
        "https://codeload.github.com/other-org/other-repo/tar.gz/refs/heads/master",
        "https://user:pass@www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        SIGMAHQ_RULE_PREFIX + "../../secret.yml",
        SIGMAHQ_RULE_PREFIX + "%2e%2e/secret.yml",
        "",
    ],
)
def test_allowlist_rejects_unapproved_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_public_url(bad_url)
    with pytest.raises(ValueError):
        fetch_approved_url(bad_url)


def test_normalize_cisa_kev_and_sigma_schema() -> None:
    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2099-0001",
                "vendorProject": "LabVendor",
                "product": "LabGateway",
                "vulnerabilityName": "Synthetic Auth Validation Flaw",
                "shortDescription": "Lab advisory fixture for defensive triage.",
                "requiredAction": "Apply vendor patch.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]
    }
    kev_rows = normalize_cisa_kev(kev_payload, limit=10)
    assert len(kev_rows) == 1
    assert REQUIRED_DATA_KEYS.issubset(kev_rows[0])
    assert kev_rows[0]["source"] == "cisa_kev"
    assert kev_rows[0]["cve_id"] == "CVE-2099-0001"
    assert kev_rows[0]["group_id"] == "CVE-2099-0001"
    assert kev_rows[0]["family"] == "labvendor:labgateway"
    assert kev_rows[0]["label"] == "high_priority_alert"

    sigma_high_yaml = (
        "title: Synthetic High Severity Rule\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "status: test\n"
        "description: Detects synthetic lab policy event.\n"
        "level: high\n"
        "logsource:\n"
        "    product: linux\n"
        "    category: process_creation\n"
        "tags:\n"
        "    - attack.discovery\n"
    )
    sigma_high = normalize_sigma_rule(parse_sigma_yaml_minimal(sigma_high_yaml))
    assert REQUIRED_DATA_KEYS.issubset(sigma_high)
    assert sigma_high["source"] == "sigmahq"
    assert sigma_high["cve_id"] is None
    assert sigma_high["family"] == "sigma:linux:process_creation"
    assert sigma_high["label"] == "high_priority_alert"

    sigma_low_yaml = (
        "title: Synthetic Low Severity Rule\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "level: low\n"
        "logsource:\n"
        "    product: windows\n"
        "    category: process_creation\n"
    )
    sigma_low = normalize_sigma_rule(parse_sigma_yaml_minimal(sigma_low_yaml))
    assert sigma_low["label"] == "routine_benign"


def test_synthetic_fallback_integrates_with_build_splits() -> None:
    records = build_synthetic_fallback_records(count_per_class=10)
    assert len(records) == 20
    for row in records:
        assert REQUIRED_DATA_KEYS.issubset(row)

    splits = build_grouped_splits(records, group_key="group_id")
    assert len(splits["train"]) == 16
    assert len(splits["val"]) == 2
    assert len(splits["locked_test"]) == 2


def test_train_l1_guardrail_dry_run_end_to_end(tmp_path: Path) -> None:
    records = build_synthetic_fallback_records(count_per_class=15)
    splits = build_grouped_splits(records, group_key="group_id")
    data_dir = tmp_path / "splits"
    out_dir = tmp_path / "out"
    write_splits(splits, data_dir, "group_id")

    exit_code = train_main(
        [
            "--data-dir",
            str(data_dir),
            "--output-dir",
            str(out_dir),
            "--precision",
            "bf16",
            "--dry-run",
        ]
    )
    assert exit_code == 0

    metrics_file = out_dir / "locked_test_metrics.json"
    assert metrics_file.is_file()
    report = json.loads(metrics_file.read_text(encoding="utf-8"))
    assert report["schema"] == "l1_guardrail_eval_v1"
    assert report["dry_run"] is True
    assert report["disjoint_groups_verified"] is True
    assert report["locked_test_eval_only"] is True

    cm = report["locked_test_metrics"]["confusion_matrix"]
    assert sum(sum(row) for row in cm) == len(splits["locked_test"])
    assert 0.0 <= report["locked_test_metrics"]["macro_f1"] <= 1.0


def test_train_l1_guardrail_rejects_overlapping_groups(tmp_path: Path) -> None:
    records = build_synthetic_fallback_records(count_per_class=15)
    splits = build_grouped_splits(records, group_key="group_id")

    # Leak a train group into locked_test.
    leaked_train = list(splits["locked_test"]) + [dict(splits["train"][0])]
    with pytest.raises(AssertionError, match="train&locked_test"):
        assert_disjoint_splits(splits["train"], splits["val"], leaked_train)

    # Leak a val group into locked_test and verify CLI --dry-run aborts.
    leaked_val = list(splits["locked_test"]) + [dict(splits["val"][0])]
    with pytest.raises(AssertionError, match="val&locked_test"):
        assert_disjoint_splits(splits["train"], splits["val"], leaked_val)

    data_dir = tmp_path / "leaked_splits"
    write_splits(splits, data_dir, "group_id")
    locked_path = data_dir / "locked_test.jsonl"
    with locked_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(splits["train"][0]) + "\n")

    with pytest.raises(AssertionError, match="train&locked_test"):
        train_main(
            [
                "--data-dir",
                str(data_dir),
                "--output-dir",
                str(tmp_path / "out"),
                "--dry-run",
            ]
        )


def test_precision_policy_rejects_fp8() -> None:
    assert validate_precision("bf16") == "bf16"
    assert validate_precision("FP16") == "fp16"
    assert validate_precision("fp32") == "fp32"
    with pytest.raises(ValueError, match="disallowed"):
        validate_precision("fp8")
    with pytest.raises(ValueError, match="disallowed"):
        validate_precision("FP8")


def test_compute_classification_metrics_exact_values() -> None:
    y_true = ["high_priority_alert", "high_priority_alert", "routine_benign", "routine_benign"]
    y_pred = ["high_priority_alert", "routine_benign", "routine_benign", "routine_benign"]
    metrics = compute_classification_metrics(y_true, y_pred)
    assert metrics["labels"] == ["high_priority_alert", "routine_benign"]
    assert metrics["accuracy"] == 0.75
    assert metrics["confusion_matrix"] == [[1, 1], [0, 2]]
    assert metrics["per_class"]["high_priority_alert"]["precision"] == 1.0
    assert metrics["per_class"]["high_priority_alert"]["recall"] == 0.5
    assert metrics["per_class"]["routine_benign"]["recall"] == 1.0
    assert metrics["per_class"]["routine_benign"]["precision"] == pytest.approx(
        2 / 3, rel=1e-5
    )


def test_extract_sigma_rules_from_tarball_all_levels_and_safety() -> None:
    levels = ("informational", "low", "medium", "high", "critical")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for idx, level in enumerate(levels):
            yaml_bytes = (
                f"title: Synthetic {level} rule\n"
                f"id: 00000000-0000-0000-0000-00000000000{idx}\n"
                f"description: Synthetic lab detection rule at {level} level.\n"
                f"level: {level}\n"
                "logsource:\n"
                "    product: linux\n"
                "    category: process_creation\n"
            ).encode()
            info = tarfile.TarInfo(
                name=f"sigma-master/rules/linux/process_creation/rule_{level}.yml"
            )
            info.size = len(yaml_bytes)
            archive.addfile(info, io.BytesIO(yaml_bytes))

        traversal_bytes = b"title: Should skip\nid: bad-traversal\nlevel: high\n"
        bad_info = tarfile.TarInfo(name="../outside.yml")
        bad_info.size = len(traversal_bytes)
        archive.addfile(bad_info, io.BytesIO(traversal_bytes))

        readme_bytes = b"# Not a Sigma rule\n"
        readme_info = tarfile.TarInfo(name="sigma-master/README.md")
        readme_info.size = len(readme_bytes)
        archive.addfile(readme_info, io.BytesIO(readme_bytes))

    extracted = extract_sigma_rules_from_tarball(buffer.getvalue(), limit=10)
    assert len(extracted) == 5
    for row in extracted:
        assert REQUIRED_DATA_KEYS.issubset(row)
        assert row["source"] == "sigmahq"
        assert row["cve_id"] is None

    assert {row["severity"] for row in extracted} == set(levels)
    high_count = sum(1 for row in extracted if row["label"] == "high_priority_alert")
    benign_count = sum(1 for row in extracted if row["label"] == "routine_benign")
    assert high_count == 2
    assert benign_count == 3

