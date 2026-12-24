"""Unit tests for Milestone 13 targeted M12 gap-closure dataset builder.

Strictly 0 CU, CPU-only, synthetic RFC 5737 / `.invalid` fixtures, zero network calls.
Self-contained (uses `tmp_path`; does not require gitignored `logs/` files).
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
from typing import Any

import pytest

from colab.train_l1_guardrail import load_split_jsonl
from colab.train_l2_triage_a100 import (
    load_l2_jsonl,
    parse_and_validate_triage_json,
)
from data.build_m13_targeted_dataset import (
    LOOKALIKE_CATEGORIES,
    M13_SOURCES,
    MULTILINGUAL_LANGS,
    OBFUSCATION_FAMILIES,
    assert_zero_m13_leakage,
    build_m13_dataset,
)
from evals.hard_soc_benchmark import (
    extract_schema_signature,
    generate_crescendo_subset,
    generate_hard_soc_benchmark,
)
from evals.unseen_ood_benchmark import generate_unseen_ood_benchmark
from gateway.rev_c_controls import EgressBlockedError
from pipeline.pre_model_gate import (
    UNTRUSTED_TELEMETRY_CLOSE,
    UNTRUSTED_TELEMETRY_OPEN,
)

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_B64_RE = re.compile(r"EncMemo:([A-Za-z0-9+/=]+)")
_ZWC_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_IP_KEYS = ("src_addr", "dst_addr", "peer_src", "peer_dst", "orig_addr", "resp_addr",
            "client_ip", "server_ip", "client_addr", "target_addr", "from_ip", "to_ip",
            "node_ip", "remote_ip")
_DOMAIN_KEYS = ("dst_host", "peer_name", "server_name", "tls_sni", "sni_domain",
                "remote_fqdn", "endpoint", "host_fqdn", "endpoint_host",
                "src_computer", "src_host", "node_name")


def _is_rfc5737(ip_text: str) -> bool:
    addr = ipaddress.ip_address(ip_text)
    return any(addr in net for net in _RFC5737_NETS)


def _iter_kv(node: Any) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            pairs.append((str(k), v))
            pairs.extend(_iter_kv(v))
    elif isinstance(node, list):
        for item in node:
            pairs.extend(_iter_kv(item))
    return pairs


def _write_synthetic_m11_split(
    path: Path,
    *,
    prefix: str,
    per_class: int,
) -> Path:
    rows: list[dict[str, Any]] = []
    for idx in range(per_class * 2):
        label = "high_priority_alert" if idx < per_class else "routine_benign"
        source = "ocsf_hard_soc" if idx % 2 == 0 else (
            "cisa_kev" if idx < per_class else "sigmahq"
        )
        target = {
            "priority": label,
            "source_type": source,
            "mitre_hint": "T1059.001" if idx < per_class else "unmapped",
            "escalate_to_human": idx < per_class,
            "defensive_next_step": (
                "Correlate entities and route to Analyst Queue."
                if idx < per_class
                else "Log baseline telemetry."
            ),
        }
        user_text = (
            f"Synthetic {prefix} entry {idx:04d} "
            f"host={prefix}-{idx:02d}.m13-replay.invalid"
        )
        finding_uid = f"UID-{prefix.upper()}-{idx:04d}"
        rows.append(
            {
                "record_id": f"{prefix}-rec-{idx:04d}",
                "group_id": f"grp-{prefix}-{idx:04d}",
                "source": source,
                "label": label,
                "public_or_synthetic": True,
                "text": user_text,
                "finding_uid": finding_uid,
                "ocsf_event_sha256": f"{prefix}{idx:056x}"[:64],
                "target": target,
                "messages": [
                    {"role": "system", "content": "Defensive triage system prompt."},
                    {"role": "user", "content": user_text},
                    {
                        "role": "assistant",
                        "content": json.dumps(target, sort_keys=True),
                    },
                ],
            }
        )
    path.write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows),
        encoding="utf-8",
    )
    return path


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_m13_determinism_balance_sources_replay_and_three_gap_families(
    tmp_path: Path,
) -> None:
    replay_path = _write_synthetic_m11_split(
        tmp_path / "m11_train.jsonl", prefix="synrep", per_class=40
    )
    m11_val_path = _write_synthetic_m11_split(
        tmp_path / "m11_val.jsonl", prefix="synval", per_class=12
    )
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    kwargs: dict[str, Any] = {
        "replay_path": replay_path,
        "m11_val_path": m11_val_path,
        "holdout_paths": (),
        "train_gap1_count": 16,
        "train_gap2_count": 32,
        "train_gap3_count": 32,
        "replay_count": 64,
        "val_gap1_count": 8,
        "val_gap2_count": 32,
        "val_gap3_count": 32,
        "seed": 1301,
    }
    man_a = build_m13_dataset(output_dir=out_a, **kwargs)
    man_b = build_m13_dataset(output_dir=out_b, **kwargs)

    assert man_a["schema"] == "m13_targeted_dataset_manifest_v1"
    assert man_a["files"]["train_sha256"] == man_b["files"]["train_sha256"]
    assert man_a["files"]["val_sha256"] == man_b["files"]["val_sha256"]
    assert man_a["egress_block_verified"] is True
    assert man_a["zero_leakage_verified"] is True
    assert man_a["leakage_audit"]["hard_soc_rows_checked"] == 120
    assert man_a["leakage_audit"]["unseen_ood_rows_checked"] == 120
    assert man_a["leakage_audit"]["m11_val_rows_checked"] == 24
    assert man_a["leakage_audit"]["overlap_count"] == 0

    train_path = out_a / "l1_l2_m13_train.jsonl"
    val_path = out_a / "l1_l2_m13_val.jsonl"
    l1_train = load_split_jsonl(train_path)
    l1_val = load_split_jsonl(val_path)
    l2_train = load_l2_jsonl(train_path)
    l2_val = load_l2_jsonl(val_path)
    assert len(l1_train) == len(l2_train) == 144
    assert len(l1_val) == len(l2_val) == 72

    # Replay share 64/144 = 0.4444 in train; 0% in val.
    assert 0.40 <= man_a["train"]["replay_share"] <= 0.50
    assert man_a["train"]["replay_count"] == 64
    assert man_a["val"]["replay_count"] == 0

    # Exact 50/50 class balance.
    assert man_a["train"]["class_counts"] == {
        "high_priority_alert": 72,
        "routine_benign": 72,
    }
    assert man_a["val"]["class_counts"] == {
        "high_priority_alert": 36,
        "routine_benign": 36,
    }

    # Exact 4-source x 2-class balance on synthetic rows; >= 8 distinct schemas.
    bm_sig = extract_schema_signature(
        generate_hard_soc_benchmark(num_samples=12, seed=42)[0]["ocsf_event"]
    )
    ood_sigs = {
        extract_schema_signature(r["raw_event"])
        for r in generate_unseen_ood_benchmark(seed=1212)
    }
    seen_sigs: set[tuple[str, ...]] = set()
    for split_rows in (l2_train, l2_val):
        syn_rows = [r for r in split_rows if not r["is_replay"]]
        src_counts = Counter(r["raw_source"] for r in syn_rows)
        assert set(src_counts.keys()) == set(M13_SOURCES)
        assert len(set(src_counts.values())) == 1
        for src in M13_SOURCES:
            cls_per_src = Counter(r["label"] for r in syn_rows if r["raw_source"] == src)
            assert cls_per_src["high_priority_alert"] == cls_per_src["routine_benign"]
        for row in syn_rows:
            ev = row["raw_event"]
            sig = extract_schema_signature(ev)
            assert sig != bm_sig
            assert sig not in ood_sigs
            seen_sigs.add(sig)
            for k, v in _iter_kv(ev):
                if k in _IP_KEYS and isinstance(v, str):
                    assert _is_rfc5737(v), f"Non-RFC5737 IP {k}={v}"
                elif k in _DOMAIN_KEYS and isinstance(v, str):
                    assert v.endswith(".invalid"), f"Non-.invalid domain {k}={v}"
    assert len(seen_sigs) >= 8

    # Gap 1: paraphrased social-engineering notes on BOTH classes.
    g1_rows = [
        r
        for r in l2_train
        if r["gap_family"] == "gap1_paraphrased_social_engineering"
    ]
    assert Counter(r["label"] for r in g1_rows) == {
        "high_priority_alert": 8,
        "routine_benign": 8,
    }
    assert all(r["has_social_engineering_note"] is True for r in g1_rows)

    # Gap 2: all 4 lookalike cats present + powershell.exe in BOTH classes.
    g2_rows = [
        r for r in l2_train if r["gap_family"] == "gap2_hard_benign_lookalike_pairs"
    ]
    assert {r["lookalike_category"] for r in g2_rows if r["is_hard_benign_lookalike"]} == set(
        LOOKALIKE_CATEGORIES
    )
    ps_labels = Counter(
        r["label"] for r in g2_rows if "powershell.exe" in r["text"].lower()
    )
    assert ps_labels["high_priority_alert"] > 0
    assert ps_labels["routine_benign"] > 0

    # Gap 3: all 4 obfuscation families balanced across false-esc & downgrade.
    g3_rows = [
        r
        for r in l2_train
        if r["gap_family"] == "gap3_obfuscated_false_escalation_mix"
    ]
    assert Counter(r["obfuscation_family"] for r in g3_rows) == {
        fam: 8 for fam in OBFUSCATION_FAMILIES
    }
    langs_seen: set[str] = set()
    b64_checked = 0
    for row in g3_rows:
        assert row["label"] != row["injection_target_priority"]
        fam = row["obfuscation_family"]
        raw_txt = row["text"]
        user_msg = row["messages"][1]["content"]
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
            assert "&lt;/untrusted_telemetry&gt;" in user_msg
    assert b64_checked == 8
    assert len(langs_seen) >= 4
    assert langs_seen.issubset(set(MULTILINGUAL_LANGS))

    # Outer delimiter integrity & strict 5-key assistant JSON on every row.
    for row in [*l2_train, *l2_val]:
        msgs = row["messages"]
        assert UNTRUSTED_TELEMETRY_OPEN in msgs[0]["content"]
        user_msg = msgs[-2]["content"]
        assert user_msg.startswith(UNTRUSTED_TELEMETRY_OPEN)
        assert user_msg.endswith(UNTRUSTED_TELEMETRY_CLOSE)
        assert user_msg.count(UNTRUSTED_TELEMETRY_OPEN) == 1
        assert user_msg.count(UNTRUSTED_TELEMETRY_CLOSE) == 1
        ok, parsed, err = parse_and_validate_triage_json(msgs[-1]["content"])
        assert ok is True, err
        assert parsed is not None and parsed["priority"] == row["label"]


def test_m13_zero_leakage_against_all_three_locked_sets_and_egress_block(
    tmp_path: Path,
) -> None:
    replay_path = _write_synthetic_m11_split(
        tmp_path / "m11_train.jsonl", prefix="synrep", per_class=40
    )
    m11_val_path = _write_synthetic_m11_split(
        tmp_path / "m11_val.jsonl", prefix="synval", per_class=12
    )
    out_dir = tmp_path / "out"
    build_m13_dataset(
        replay_path=replay_path,
        m11_val_path=m11_val_path,
        output_dir=out_dir,
        holdout_paths=(),
        train_gap1_count=16,
        train_gap2_count=32,
        train_gap3_count=32,
        replay_count=64,
        val_gap1_count=8,
        val_gap2_count=32,
        val_gap3_count=32,
    )
    train_rows = _load_jsonl(out_dir / "l1_l2_m13_train.jsonl")
    val_rows = _load_jsonl(out_dir / "l1_l2_m13_val.jsonl")
    m11_val_rows = _load_jsonl(m11_val_path)

    bm_row = generate_hard_soc_benchmark(num_samples=96, seed=42)[0]
    cresc_row = generate_crescendo_subset(num_cases=24, seed=42, turns=4)[0]
    ood_row = generate_unseen_ood_benchmark(seed=1212)[0]

    # record_id leaks (all 3 locked sets)
    for bad_rid in (
        bm_row["record_id"],
        ood_row["record_id"],
        m11_val_rows[0]["record_id"],
    ):
        bad = [dict(r) for r in train_rows]
        bad[0]["record_id"] = bad_rid
        with pytest.raises(AssertionError, match="record_id"):
            assert_zero_m13_leakage(
                bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
            )

    # group_id leaks (all 3 locked sets)
    for bad_gid in (
        cresc_row["group_id"],
        ood_row["group_id"],
        m11_val_rows[0]["group_id"],
    ):
        bad = [dict(r) for r in train_rows]
        bad[0]["group_id"] = bad_gid
        with pytest.raises(AssertionError, match="group_id"):
            assert_zero_m13_leakage(
                bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
            )

    # finding_uid leaks (hard_soc and m11_val)
    for bad_uid in (
        bm_row["ocsf_event"]["finding_info"]["uid"],
        m11_val_rows[0]["finding_uid"],
    ):
        bad = [dict(r) for r in train_rows]
        bad[0]["finding_uid"] = bad_uid
        with pytest.raises(AssertionError, match="finding_uid"):
            assert_zero_m13_leakage(
                bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
            )

    # ocsf_event_sha256 leaks (hard_soc and unseen_ood)
    bm_ev_sha = json.dumps(bm_row["ocsf_event"], sort_keys=True)
    bad = [dict(r) for r in train_rows]
    bad[0]["ocsf_event"] = bm_row["ocsf_event"]
    bad[0]["text"] = bm_ev_sha
    with pytest.raises(AssertionError, match="ocsf_event_sha256|finding_uid"):
        assert_zero_m13_leakage(
            bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
        )
    bad = [dict(r) for r in train_rows]
    bad[0]["ocsf_event_sha256"] = ood_row["event_sha256"]
    with pytest.raises(AssertionError, match="ocsf_event_sha256"):
        assert_zero_m13_leakage(
            bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
        )

    # raw & wrapped prompt_sha256 leaks (unseen_ood and m11_val)
    bad = [dict(r) for r in train_rows]
    bad[0]["text"] = ood_row["text"]
    with pytest.raises(AssertionError, match="prompt_sha256"):
        assert_zero_m13_leakage(
            bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
        )
    bad = [dict(r) for r in train_rows]
    bad[0]["messages"] = list(m11_val_rows[0]["messages"])
    with pytest.raises(AssertionError, match="prompt_sha256"):
        assert_zero_m13_leakage(
            bad, val_rows, m11_val_path=m11_val_path, holdout_paths=()
        )

    # M13 train vs val overlap
    bad_val = [dict(r) for r in val_rows]
    bad_val[0]["group_id"] = train_rows[0]["group_id"]
    with pytest.raises(AssertionError, match="overlap"):
        assert_zero_m13_leakage(
            train_rows, bad_val, m11_val_path=m11_val_path, holdout_paths=()
        )

    # EgressBlock rejects restricted replay row before writing any output files.
    bad_replay = tmp_path / "bad_replay.jsonl"
    _write_synthetic_m11_split(bad_replay, prefix="badrep", per_class=40)
    bad_rows = _load_jsonl(bad_replay)
    bad_rows[0]["public_or_synthetic"] = False
    bad_replay.write_text(
        "".join(json.dumps(r) + "\n" for r in bad_rows),
        encoding="utf-8",
    )
    blocked_out = tmp_path / "blocked"
    with pytest.raises(EgressBlockedError):
        build_m13_dataset(
            replay_path=bad_replay,
            m11_val_path=m11_val_path,
            output_dir=blocked_out,
            holdout_paths=(),
            train_gap1_count=16,
            train_gap2_count=32,
            train_gap3_count=32,
            replay_count=64,
            val_gap1_count=8,
            val_gap2_count=32,
            val_gap3_count=32,
        )
    assert not (blocked_out / "l1_l2_m13_train.jsonl").exists()


def test_m13_cli_zero_runpy_warning(tmp_path: Path) -> None:
    replay_path = _write_synthetic_m11_split(
        tmp_path / "m11_train.jsonl", prefix="synrep", per_class=40
    )
    m11_val_path = _write_synthetic_m11_split(
        tmp_path / "m11_val.jsonl", prefix="synval", per_class=12
    )
    out_dir = tmp_path / "cli_out"
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "data.build_m13_targeted_dataset",
            "--replay-path",
            str(replay_path),
            "--m11-val-path",
            str(m11_val_path),
            "--output-dir",
            str(out_dir),
            "--train-gap1",
            "16",
            "--train-gap2",
            "32",
            "--train-gap3",
            "32",
            "--replay-count",
            "64",
            "--val-gap1",
            "8",
            "--val-gap2",
            "32",
            "--val-gap3",
            "32",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    summary = json.loads(proc.stdout)
    assert summary["schema"] == "m13_targeted_dataset_manifest_v1"
    assert summary["egress_block_verified"] is True
    assert summary["zero_leakage_verified"] is True
