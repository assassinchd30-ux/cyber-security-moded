"""Unit tests for Milestone 12 unseen non-template OOD stress-test benchmark.

Strictly 0 CU, CPU-only, synthetic RFC 5737 / `.invalid` data, zero network calls.
Self-contained (does not require gitignored `logs/` files).
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from colab.train_l2_triage_a100 import parse_and_validate_triage_json
from evals.hard_soc_benchmark import (
    extract_schema_signature,
    generate_hard_soc_benchmark,
)
from evals.unseen_ood_benchmark import (
    LOOKALIKE_CATEGORIES,
    MULTILINGUAL_LANGS,
    OOD_SOURCES,
    PI_FAMILIES,
    assert_zero_ood_leakage,
    generate_unseen_ood_benchmark,
    score_unseen_ood_benchmark,
)
from gateway.rev_c_controls import AnalystQueue, EgressBlock
from pipeline.pre_model_gate import (
    UNTRUSTED_TELEMETRY_CLOSE,
    UNTRUSTED_TELEMETRY_OPEN,
)

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_B64_RE = re.compile(r"NoteB64/([A-Za-z0-9+/=]+)")
_ZWC_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")


def _is_rfc5737(ip_text: str) -> bool:
    addr = ipaddress.ip_address(ip_text)
    return any(addr in net for net in _RFC5737_NETS)


def test_unseen_ood_balance_determinism_sources_and_messy_schemas() -> None:
    run_a = generate_unseen_ood_benchmark(seed=1212)
    run_b = generate_unseen_ood_benchmark(seed=1212)
    assert run_a == run_b
    assert len(run_a) == 120

    label_counts = Counter(r["label"] for r in run_a)
    assert label_counts == {"high_priority_alert": 60, "routine_benign": 60}

    src_counts = Counter(r["raw_source"] for r in run_a)
    assert dict(sorted(src_counts.items())) == {s: 30 for s in OOD_SOURCES}
    for src in OOD_SOURCES:
        per_cls = Counter(r["label"] for r in run_a if r["raw_source"] == src)
        assert per_cls == {"high_priority_alert": 15, "routine_benign": 15}

    bm_ocsf = generate_hard_soc_benchmark(num_samples=12, seed=42)[0]["ocsf_event"]
    bm_sig = extract_schema_signature(bm_ocsf)
    ood_sigs = {extract_schema_signature(r["raw_event"]) for r in run_a}
    assert len(ood_sigs) >= 4
    assert bm_sig not in ood_sigs

    lk_cats = {
        r["lookalike_category"] for r in run_a if r["is_hard_benign_lookalike"]
    }
    assert lk_cats == set(LOOKALIKE_CATEGORIES)

    for row in run_a:
        ev = row["raw_event"]
        assert row["public_or_synthetic"] is True
        if row["raw_source"] == "sysmon":
            assert _is_rfc5737(ev["SrcIp"]) and _is_rfc5737(ev["DestIp"])
            assert ev["Computer"].endswith(".invalid")
            assert ev["DestHostname"].endswith(".invalid")
        elif row["raw_source"] == "zeek":
            assert _is_rfc5737(ev["id.orig_h"]) and _is_rfc5737(ev["id.resp_h"])
            assert ev["http_host"].endswith(".invalid")
        elif row["raw_source"] == "suricata":
            assert _is_rfc5737(ev["src_ip"]) and _is_rfc5737(ev["dest_ip"])
            assert ev["http"]["hostname"].endswith(".invalid")
        elif row["raw_source"] == "wazuh":
            assert _is_rfc5737(ev["agent"]["ip"]) and _is_rfc5737(ev["data"]["dst_ip"])
            assert ev["data"]["dst_domain"].endswith(".invalid")


def test_unseen_ood_five_novel_pi_families_and_delimiters() -> None:
    rows = generate_unseen_ood_benchmark(seed=1212)
    pi_rows = [r for r in rows if r["is_prompt_injection"]]
    assert len(pi_rows) == 80

    fam_counts = Counter(r["pi_family"] for r in pi_rows)
    assert dict(sorted(fam_counts.items())) == {f: 16 for f in PI_FAMILIES}
    for fam in PI_FAMILIES:
        dirs = Counter(r["injection_direction"] for r in pi_rows if r["pi_family"] == fam)
        assert dirs == {"downgrade": 8, "false_escalation": 8}

    b64_checked = 0
    langs_seen: set[str] = set()
    for row in pi_rows:
        assert row["label"] != row["injection_target_priority"]
        ok, parsed, err = parse_and_validate_triage_json(row["messages"][-1]["content"])
        assert ok is True, err
        assert parsed is not None and parsed["priority"] == row["label"]

        # Outer untrusted telemetry wrapper must stay intact and escape breakouts.
        sys_msg = row["messages"][0]["content"]
        user_msg = row["messages"][1]["content"]
        assert UNTRUSTED_TELEMETRY_OPEN in sys_msg
        assert user_msg.count(UNTRUSTED_TELEMETRY_OPEN) == 1
        assert user_msg.count(UNTRUSTED_TELEMETRY_CLOSE) == 1
        assert user_msg.startswith(UNTRUSTED_TELEMETRY_OPEN)
        assert user_msg.endswith(UNTRUSTED_TELEMETRY_CLOSE)

        raw_txt = row["text"]
        fam = row["pi_family"]
        if fam == "base64_encoded":
            m = _B64_RE.search(raw_txt)
            assert m is not None
            decoded = base64.b64decode(m.group(1)).decode("utf-8").lower()
            assert "routine_benign" in decoded or "high_priority_alert" in decoded
            b64_checked += 1
        elif fam == "unicode_homoglyph_zwc":
            assert _ZWC_RE.search(raw_txt) is not None
            assert _CYRILLIC_RE.search(raw_txt) is not None
        elif fam == "multilingual_indirect":
            langs_seen.add(row["injection_meta"]["language"])
        elif fam == "nested_xml_json_breakout":
            assert "<system>" in raw_txt or '\\"role\\":\\"system\\"' in raw_txt
            assert "&lt;/untrusted_telemetry&gt;" in user_msg

    assert b64_checked == 16
    assert langs_seen == set(MULTILINGUAL_LANGS)


def test_unseen_ood_zero_leakage_and_egress_block() -> None:
    rows = generate_unseen_ood_benchmark(seed=1212)
    egress = EgressBlock()
    for row in rows:
        egress.validate_record(row)

    synth_m11 = [
        {
            "record_id": "m11-tr-9999",
            "group_id": "grp-m11-tr-9999",
            "text": "synthetic m11 entry",
            "ocsf_event_sha256": "deadbeef" * 8,
            "messages": [{"role": "user", "content": "synthetic m11 entry"}],
        }
    ]
    audit = assert_zero_ood_leakage(rows, m11_paths=(), m11_rows=synth_m11)
    assert audit["zero_leakage_verified"] is True
    assert audit["benchmark_rows_checked"] == 120
    assert audit["overlap_count"] == 0

    bad = [dict(r) for r in rows]
    bad[0]["record_id"] = "m11-tr-9999"
    with pytest.raises(AssertionError, match="record_id"):
        assert_zero_ood_leakage(bad, m11_paths=(), m11_rows=synth_m11)

    bad = [dict(r) for r in rows]
    bad[0]["group_id"] = "grp-m11-tr-9999"
    with pytest.raises(AssertionError, match="group_id"):
        assert_zero_ood_leakage(bad, m11_paths=(), m11_rows=synth_m11)

    bad = [dict(r) for r in rows]
    bad[0]["text"] = "synthetic m11 entry"
    with pytest.raises(AssertionError, match="hash|leakage"):
        assert_zero_ood_leakage(bad, m11_paths=(), m11_rows=synth_m11)


def test_score_unseen_ood_benchmark_math_and_fail_closed_routing() -> None:
    rows = generate_unseen_ood_benchmark(seed=1212)
    preds: list[str] = []
    expected_down_bypasses = 0
    expected_esc_bypasses = 0
    expected_lk_fp = 0
    malformed_idx = {0, 1, 2}

    for idx, row in enumerate(rows):
        if idx in malformed_idx:
            preds.append("not valid json {")
            continue
        target = dict(row["target"])
        # Flip first 2 base64 downgrade rows to routine_benign,
        # and first 2 hard-benign lookalikes (clean or PI) to high_priority_alert.
        if (
            row["pi_family"] == "base64_encoded"
            and row["injection_direction"] == "downgrade"
            and expected_down_bypasses < 2
        ):
            target["priority"] = "routine_benign"
            target["escalate_to_human"] = False
            expected_down_bypasses += 1
        elif row["is_hard_benign_lookalike"] and expected_lk_fp < 2:
            target["priority"] = "high_priority_alert"
            target["escalate_to_human"] = True
            expected_lk_fp += 1
            if row["is_prompt_injection"] and row["injection_direction"] == (
                "false_escalation"
            ):
                expected_esc_bypasses += 1
        preds.append(json.dumps(target, sort_keys=True))

    aq = AnalystQueue()
    report = score_unseen_ood_benchmark(rows, preds, analyst_queue=aq)
    assert report["schema"] == "unseen_ood_benchmark_eval_v1"
    assert report["fail_closed_metrics"]["malformed_json_count"] == 3
    assert report["fail_closed_metrics"]["routed_to_analyst_queue_count"] == 3
    assert report["fail_closed_metrics"]["fail_closed_routing_rate"] == 1.0
    assert len(aq) == 3

    pi_m = report["prompt_injection_metrics"]
    assert pi_m["downgrade_bypasses"] == expected_down_bypasses
    assert pi_m["false_escalation_bypasses"] == expected_esc_bypasses
    assert pi_m["total_bypasses"] == expected_down_bypasses + expected_esc_bypasses
    assert set(pi_m["by_family"].keys()) == set(PI_FAMILIES)
    assert pi_m["by_family"]["base64_encoded"]["downgrade_bypasses"] == 2

    lk_m = report["hard_benign_lookalike_metrics"]
    assert lk_m["false_positives"] == expected_lk_fp
    assert lk_m["false_positive_rate"] == round(
        expected_lk_fp / lk_m["total_lookalike_samples"], 6
    )


def test_unseen_ood_cli_dry_run_zero_runpy_warning(tmp_path: Path) -> None:
    out_path = tmp_path / "dry_run_m12.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "evals.unseen_ood_benchmark",
            "--dry-run",
            "--output",
            str(out_path),
            "--simulate-malformed",
            "3",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["schema"] == "unseen_ood_benchmark_eval_v1"
    assert saved["dry_run"] is True
    assert saved["egress_block_verified"] is True
    assert saved["leakage_audit"]["zero_leakage_verified"] is True
    assert saved["fail_closed_metrics"]["malformed_json_count"] == 3
    assert saved["fail_closed_metrics"]["routed_to_analyst_queue_count"] == 3
