"""Offline unit tests for Milestone 14 real public telemetry pipeline (0 CU).

Strictly synthetic offline fixtures, zero network calls, zero Colab usage.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from colab.train_l1_guardrail import load_split_jsonl
from colab.train_l2_triage_a100 import load_l2_jsonl, parse_and_validate_triage_json
from data.fetch_m14_real_telemetry import (
    _BENIGN_USER_SESSION_PROCS,
    DEFAULT_HARD_SOC_SEED,
    DEFAULT_UNSEEN_OOD_SEED,
    EVTX_ATTACK_SAMPLES_CONSTRAINT,
    OTRF_RAW_PREFIX,
    SPLUNK_MEDIA_PREFIX,
    PublicCapture,
    _extract_grounded_cited_evidence,
    _select_balanced_from_groups,
    assert_zero_m14_leakage,
    audit_m14_real_splits,
    build_m14_dataset_from_captures,
    classify_real_event,
    has_attack_artifact,
    masked_template_hash,
    parse_linux_auditd,
    parse_sysmon_xml_events,
    parse_zeek_tsv,
    scrub_ocsf_event,
    validate_m14_url,
)
from evals.hard_soc_benchmark import (
    generate_crescendo_subset,
    generate_hard_soc_benchmark,
)
from evals.unseen_ood_benchmark import generate_unseen_ood_benchmark
from gateway.rev_c_controls import EgressBlockedError
from pipeline.claim_verifier import verify_claim_grounding
from pipeline.pre_model_gate import (
    UNTRUSTED_TELEMETRY_CLOSE,
    UNTRUSTED_TELEMETRY_OPEN,
    prepare_triage_messages,
)
from telemetry.ocsf_normalizer import normalize_record, normalize_stream_reconciled

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_rfc5737(ip_text: str) -> bool:
    addr = ipaddress.ip_address(ip_text)
    return any(addr in net for net in _RFC5737_NETS)


def _make_capture(capture_id: str, **overrides: Any) -> PublicCapture:
    base: dict[str, Any] = {
        "capture_id": capture_id,
        "repo": "OTRF/Security-Datasets",
        "url": OTRF_RAW_PREFIX + f"datasets/atomic/windows/{capture_id}.zip",
        "license_spdx": "MIT",
        "source_stream": "otrf_sysmon_win",
        "ocsf_source": "sysmon",
        "fmt": "otrf_zip_jsonl",
        "tactic": "credential_access",
        "mitre_hint": "T1003.001",
    }
    base.update(overrides)
    return PublicCapture(**base)


def _make_replay_rows(count: int = 24) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i in range(count):
        lbl = "high_priority_alert" if i < count // 2 else "routine_benign"
        txt = f"Synthetic M13 replay entry {i:04d} host=rep-{i:02d}.m13-rep.invalid"
        tgt = {
            "priority": lbl,
            "source_type": "ocsf_m13",
            "mitre_hint": "T1059.001" if lbl == "high_priority_alert" else "unmapped",
            "escalate_to_human": lbl == "high_priority_alert",
            "defensive_next_step": "Review in Analyst Queue." if lbl == "high_priority_alert" else "Log baseline.",
        }
        rows.append(
            {
                "record_id": f"m13-rep-{i:04d}",
                "group_id": f"grp-m13-rep-{i:04d}",
                "source": "ocsf_m13",
                "label": lbl,
                "public_or_synthetic": True,
                "text": txt,
                "finding_uid": f"UID-M13-REP-{i:04d}",
                "target": tgt,
                "messages": prepare_triage_messages(
                    [
                        {"role": "system", "content": "Defensive triage prompt."},
                        {"role": "user", "content": txt},
                        {"role": "assistant", "content": json.dumps(tgt, sort_keys=True)},
                    ]
                ),
            }
        )
    return rows


def test_m14_url_allowlist_and_evtx_exclusion() -> None:
    otrf_ok = OTRF_RAW_PREFIX + "datasets/atomic/windows/foo.zip"
    splunk_ok = SPLUNK_MEDIA_PREFIX + "datasets/attack_techniques/T1059.001/a.log"
    assert validate_m14_url(otrf_ok) == otrf_ok
    assert validate_m14_url(splunk_ok) == splunk_ok
    assert (
        validate_m14_url(
            "https://huggingface.co/api/models/cisco-ai/SecureBERT2.0-base",
            allow_hf_metadata=True,
        )
        .startswith("https://huggingface.co/api/models/")
    )
    assert EVTX_ATTACK_SAMPLES_CONSTRAINT["included"] is False
    assert EVTX_ATTACK_SAMPLES_CONSTRAINT["license_spdx"] == "GPL-3.0"

    for bad in (
        "http://raw.githubusercontent.com/OTRF/Security-Datasets/master/a.zip",
        "https://user:pass@raw.githubusercontent.com/OTRF/Security-Datasets/master/a.zip",
        "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/../secret.zip",
        "https://evil.invalid/datasets/foo.zip",
        "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/a.evtx",
        "https://huggingface.co/api/models/cisco-ai/SecureBERT2.0-base",
    ):
        with pytest.raises(ValueError):
            validate_m14_url(bad)


def test_ocsf_normalizer_real_sysmon_event_ids_and_fallbacks() -> None:
    cases = [
        (
            {
                "EventID": 7,
                "TimeCreated": "2026-10-01T12:00:00.000Z",
                "Hostname": "WORKSTATION5",
                "Image": "C:\\Windows\\System32\\powershell.exe",
                "ImageLoaded": "C:\\Windows\\System32\\comsvcs.dll",
                "Signed": "true",
                "ProcessId": "412",
            },
            1005,
        ),
        (
            {
                "EventID": 8,
                "UtcTime": "2026-10-01 12:00:01.000",
                "Hostname": "WORKSTATION5",
                "SourceImage": "C:\\Windows\\System32\\cmd.exe",
                "SourceProcessId": "500",
                "TargetImage": "C:\\Windows\\System32\\notepad.exe",
                "TargetProcessId": "600",
            },
            1007,
        ),
        (
            {
                "EventID": 10,
                "UtcTime": "2026-10-01 12:00:02.000",
                "Hostname": "WORKSTATION5",
                "SourceImage": "C:\\Windows\\System32\\rundll32.exe",
                "SourceProcessId": "501",
                "SourceUser": "THESHIRE\\wardog",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "TargetProcessId": "612",
                "GrantedAccess": "0x1010",
            },
            1007,
        ),
        (
            {
                "EventID": 13,
                "UtcTime": "2026-10-01 12:00:03.000",
                "Computer": "WORKSTATION5",
                "Image": "C:\\Windows\\System32\\reg.exe",
                "ProcessId": "-",
                "TargetObject": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Start",
                "Details": "DWORD (0x00000004)",
            },
            201001,
        ),
        (
            {
                "EventID": 23,
                "UtcTime": "2026-10-01 12:00:04.000",
                "Computer": "WORKSTATION5",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "TargetFilename": "C:\\Temp\\dump.dmp",
            },
            1001,
        ),
    ]
    for rec, expected_class_uid in cases:
        ev = normalize_record(rec)
        assert ev["raw_source"] == "sysmon"
        assert ev["class_uid"] == expected_class_uid
        assert ev["device"]["hostname"] == "WORKSTATION5"

    # EventID 10 must populate actor from SourceUser when User is absent.
    ev10 = normalize_record(cases[2][0])
    assert ev10["actor"]["user"]["name"] == "THESHIRE\\wardog"

    # Unknown EventID must still fail closed.
    with pytest.raises(ValueError, match="Unsupported Sysmon EventID"):
        normalize_record(
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 999,
                "UtcTime": "2026-10-01 12:00:00.000",
                "Computer": "WORKSTATION5",
            }
        )


def test_stdlib_parsers_and_strict_reconciliation() -> None:
    xml_text = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/>"
        "<EventID>1</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<TimeCreated SystemTime='2026-10-01T10:00:00.000Z'/>"
        "<Computer>WIN-LAB-01</Computer></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='CommandLine'>cmd.exe /c whoami</Data>"
        "<Data Name='ProcessId'>99</Data></EventData></Event>"
    )
    xml_recs = parse_sysmon_xml_events(xml_text)
    assert len(xml_recs) == 1
    assert xml_recs[0]["CommandLine"] == "cmd.exe /c whoami"

    zeek_tsv = (
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\n"
        "1700000000.5\tCabc123\t10.10.10.5\t51234\t10.10.10.1\t53\tudp\t40\t120\n"
        "broken\tline\n"
    )
    z_recs = parse_zeek_tsv(zeek_tsv, log_name="conn.log")
    assert len(z_recs) == 2

    audit_text = (
        "type=SYSCALL msg=audit(1604994496.155:92733): arch=c000003e syscall=59 "
        'pid=1631 ppid=29002 uid=1000 exe="/usr/sbin/arp"\n'
        'type=EXECVE msg=audit(1604994496.155:92733): argc=2 a0="arp" a1="-a"\n'
        "not_a_valid_audit_line\n"
    )
    a_recs = parse_linux_auditd(audit_text, default_host="linux-test-1")
    assert len(a_recs) == 2
    assert a_recs[0]["CommandLine"] == "arp -a"

    mixed = [*xml_recs, {"EventID": 999, "UtcTime": "2026-10-01 10:00:00.000", "Computer": "X"}]
    recon = normalize_stream_reconciled(mixed, source="sysmon")
    assert recon["input_count"] == 2
    assert recon["normalized_count"] == 1
    assert recon["rejected_count"] == 1
    assert recon["input_count"] == recon["normalized_count"] + recon["rejected_count"]


def test_identifier_scrubber_removes_host_ip_user_sid_email_shortcuts() -> None:
    raw = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "UtcTime": "2026-10-01 12:00:00.000",
        "Computer": "MORDORDC.theshire.local",
        "User": "THESHIRE\\wardog",
        "Image": "C:\\Windows\\System32\\rundll32.exe",
        "CommandLine": (
            "rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump "
            "C:\\Users\\wardog\\lsass.dmp full --peer 10.10.10.5 "
            "--ext 198.18.22.9 --c2 evilcorp.example.org "
            "--sid S-1-5-21-3940915590-64593676-1414006259-500 "
            "--mail wardog@theshire.local --host WORKSTATION5 "
            "/user:pgustavo /rc4:81d310fa34e6a56a31145445891bb7b8"
        ),
        "SourceIp": "10.10.10.5",
        "DestinationIp": "198.18.22.9",
        "ProcessId": "444",
    }
    ev = normalize_record(raw)
    scrubbed_a = scrub_ocsf_event(ev, seed=1401, capture_id="cap_a")
    scrubbed_b = scrub_ocsf_event(ev, seed=1401, capture_id="cap_a")
    assert scrubbed_a == scrubbed_b

    blob = json.dumps(scrubbed_a, sort_keys=True)
    for leaked in (
        "MORDORDC",
        "theshire.local",
        "WORKSTATION5",
        "wardog",
        "pgustavo",
        "81d310fa34e6a56a31145445891bb7b8",
        "10.10.10.5",
        "198.18.22.9",
        "evilcorp.example.org",
        "3940915590",
        "wardog@theshire.local",
    ):
        assert leaked not in blob, f"Unscrubbed token {leaked!r} leaked"

    assert _is_rfc5737(scrubbed_a["src_endpoint"]["ip"])
    assert _is_rfc5737(scrubbed_a["dst_endpoint"]["ip"])
    assert scrubbed_a["device"]["hostname"].endswith(".m14-env.invalid")
    # Executable, DLL, and Windows system paths must remain intact.
    assert "rundll32.exe" in blob
    assert "comsvcs.dll" in blob
    assert "lsass.dmp" in blob
    assert scrubbed_a["process"]["name"] == "C:\\Windows\\System32\\rundll32.exe"
    assert "C:\\\\Windows\\\\System32\\\\comsvcs.dll" in blob
    assert "/user:acct-" in blob
    assert "/rc4:REDACTED_" in blob
    assert "S-1-5-21-" not in blob
    assert "--sid <SID>" in blob


def test_offline_pipeline_metadata_balance_replay_egress_and_leakage(
    tmp_path: Path,
) -> None:
    captures: list[tuple[PublicCapture, list[Any]]] = []
    for idx in range(9):
        cap = _make_capture(f"syn_real_{idx}")
        host = f"WORKSTATION{idx + 20}.theshire.local"
        recs: list[Any] = [
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-01 0{idx}:01:00.000",
                "Computer": host,
                "User": f"THESHIRE\\user{idx}",
                "Image": "C:\\Windows\\System32\\rundll32.exe",
                "CommandLine": f"rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump {idx} C:\\Users\\user{idx}\\lsass_{idx}.dmp full",
                "ProcessId": str(3000 + idx),
            },
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-01 0{idx}:02:00.000",
                "Computer": host,
                "User": f"THESHIRE\\user{idx}",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"cmd.exe /c reg save HKLM\\SAM C:\\Temp\\sam_{idx}.save",
                "ProcessId": str(3100 + idx),
            },
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-01 0{idx}:03:00.000",
                "Computer": host,
                "User": "NT AUTHORITY\\SYSTEM",
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "CommandLine": f"C:\\Windows\\System32\\svchost.exe -k netsvcs -s svc_{idx}",
                "ProcessId": str(1000 + idx),
            },
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 7,
                "UtcTime": f"2026-11-01 0{idx}:04:00.000",
                "Computer": host,
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "ImageLoaded": f"C:\\Windows\\System32\\safe_{idx}.dll",
                "Signed": "true",
                "ProcessId": str(1000 + idx),
            },
            # Intentionally malformed row to prove reconciliation counts it cleanly.
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 999},
        ]
        captures.append((cap, recs))

    replay_rows = _make_replay_rows(24)
    prior_refs = {
        "hard_soc_benchmark": [
            *generate_hard_soc_benchmark(num_samples=96, seed=DEFAULT_HARD_SOC_SEED),
            *generate_crescendo_subset(num_cases=24, seed=DEFAULT_HARD_SOC_SEED, turns=4),
        ],
        "unseen_ood_benchmark": generate_unseen_ood_benchmark(
            clean_samples=40, pi_samples=80, seed=DEFAULT_UNSEEN_OOD_SEED
        ),
        "m13_train": replay_rows,
    }
    out_dir = tmp_path / "m14_out"
    manifest = build_m14_dataset_from_captures(
        captures,
        output_dir=out_dir,
        replay_source_rows=replay_rows,
        prior_refs=prior_refs,
        seed=1401,
        gold_target=6,
        val_target=6,
        min_gold_locked_test=6,
        replay_share=0.4444,
    )

    assert manifest["reconciliation"]["reconciled"] is True
    assert manifest["reconciliation"]["input_count"] == 45
    assert manifest["reconciliation"]["normalized_count"] == 36
    assert manifest["reconciliation"]["rejected_count"] == 9
    assert manifest["egress_block_verified"] is True
    assert manifest["zero_leakage_verified"] is True
    assert manifest["leakage_audit"]["overlap_count"] == 0
    assert 0.40 <= manifest["train"]["replay_share"] <= 0.50
    assert manifest["val"]["replay_count"] == 0
    assert manifest["gold_locked_test"]["replay_count"] == 0

    train_p = out_dir / "m14_real_train.jsonl"
    val_p = out_dir / "m14_real_val.jsonl"
    gold_p = out_dir / "m14_gold_locked_test.jsonl"
    l1_train = load_split_jsonl(train_p)
    l2_train = load_l2_jsonl(train_p)
    l2_val = load_l2_jsonl(val_p)
    l2_gold = load_l2_jsonl(gold_p)
    assert len(l1_train) == len(l2_train)

    for rows in (l2_train, l2_val, l2_gold):
        counts = Counter(r["label"] for r in rows)
        assert counts["high_priority_alert"] == counts["routine_benign"]
        for row in rows:
            for field in (
                "record_id",
                "source_stream",
                "license_spdx",
                "split_group_hash",
                "pii_redacted",
                "taint_status",
            ):
                assert field in row and row[field] not in (None, "")
            assert row["pii_redacted"] is True
            assert row["public_or_synthetic"] is True
            assert row["messages"][-2]["content"].startswith(UNTRUSTED_TELEMETRY_OPEN)
            assert row["messages"][-2]["content"].endswith(UNTRUSTED_TELEMETRY_CLOSE)
            ok, _, err = parse_and_validate_triage_json(row["messages"][-1]["content"])
            assert ok, err
            assert "theshire.local" not in row["text"].lower()
            assert "workstation" not in row["text"].lower()

    # Out-of-band replay ratio rejected.
    with pytest.raises(ValueError, match="replay_share"):
        build_m14_dataset_from_captures(
            captures,
            output_dir=tmp_path / "bad_replay",
            replay_source_rows=replay_rows,
            gold_target=6,
            val_target=6,
            min_gold_locked_test=6,
            replay_share=0.20,
        )

    # Disallowed SPDX license rejected.
    bad_cap = _make_capture("bad_lic", license_spdx="GPL-3.0")
    with pytest.raises(ValueError, match="Disallowed SPDX"):
        build_m14_dataset_from_captures(
            [(bad_cap, [])],
            output_dir=tmp_path / "bad_lic",
            replay_source_rows=replay_rows,
        )

    # Leakage assertion must catch injected overlaps across every dimension.
    for dim, mut_fn in (
        ("group", lambda r: {**r, "split_group_hash": l2_gold[0]["split_group_hash"]}),
        ("record_id", lambda r: {**r, "record_id": l2_gold[0]["record_id"]}),
        ("finding_uid", lambda r: {**r, "finding_uid": l2_gold[0]["finding_uid"]}),
        ("event_sha256", lambda r: {**r, "ocsf_event_sha256": l2_gold[0]["ocsf_event_sha256"]}),
        ("prompt_sha256", lambda r: {**r, "prompt_sha256": l2_gold[0]["prompt_sha256"]}),
    ):
        tampered_train = [mut_fn(l2_train[0]), *l2_train[1:]]
        with pytest.raises(AssertionError, match=dim):
            assert_zero_m14_leakage(
                train_rows=tampered_train,
                val_rows=l2_val,
                gold_rows=l2_gold,
                prior_refs={},
            )

    # EgressBlock must reject forbidden customer/tenant keys inside replay rows.
    tainted_replay = [{**replay_rows[0], "is_customer_data": True}, *replay_rows[1:]]
    with pytest.raises(EgressBlockedError):
        build_m14_dataset_from_captures(
            captures,
            output_dir=tmp_path / "egress_fail",
            replay_source_rows=tainted_replay,
            gold_target=6,
            val_target=6,
            min_gold_locked_test=6,
        )


def test_m14_offline_smoke_cli_zero_warnings(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_smoke"
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "data.fetch_m14_real_telemetry",
            "--offline-smoke",
            "--output-dir",
            str(out_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    manifest = json.loads(proc.stdout)
    assert manifest["schema"] == "m14_real_telemetry_manifest_v1"
    assert manifest["zero_leakage_verified"] is True
    assert manifest["reconciliation"]["reconciled"] is True
    assert "Windows-Sysmon-heavy" in manifest["scope_note"]
    assert (out_dir / "m14_gold_locked_test.jsonl").is_file()


def test_m14_audit_val_shortcuts_skew_and_locked_test_untouched(
    tmp_path: Path,
) -> None:
    def _row(
        rid: str,
        label: str,
        ev_code: str,
        class_uid: int,
        *,
        cmd: str | None = None,
        text_extra: str = "",
    ) -> dict[str, Any]:
        proc: dict[str, Any] = {"name": "C:\\Windows\\System32\\cmd.exe"}
        if cmd is not None:
            proc["cmd_line"] = cmd
        ev = {
            "raw_source": "sysmon",
            "class_uid": class_uid,
            "class_name": "Process Activity",
            "device": {"hostname": "node-00000001.m14-env.invalid"},
            "metadata": {"event_code": ev_code},
            "process": proc,
            "file": {},
            "dst_endpoint": {},
        }
        text = json.dumps(ev, sort_keys=True) + text_extra
        return {
            "record_id": rid,
            "capture_id": f"cap_{rid}",
            "label": label,
            "is_replay": False,
            "source_stream": "otrf_sysmon_win",
            "ocsf_event": ev,
            "text": text,
        }

    # Intentionally omit m14_gold_locked_test.jsonl to prove auditor never opens it.
    val_rows = [
        _row("h1", "high_priority_alert", "1", 1007, cmd="cmd.exe /c whoami", text_extra="x" * 4400),
        _row("h2", "high_priority_alert", "8", 1007, cmd="inject.exe"),
        _row("h3", "high_priority_alert", "1", 1007, cmd="reg.exe save HKLM\\SAM"),
        _row("b1", "routine_benign", "12", 201001),
        _row("b2", "routine_benign", "12", 201001),
        _row("b3", "routine_benign", "12", 201001),
    ]
    train_rows = [
        *val_rows,
        {**_row("rep1", "routine_benign", "1", 1007, cmd="replay"), "is_replay": True},
    ]
    (tmp_path / "m14_real_val.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in val_rows), encoding="utf-8"
    )
    (tmp_path / "m14_real_train.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in train_rows), encoding="utf-8"
    )

    report = audit_m14_real_splits(tmp_path)
    assert report["gold_locked_test_opened"] is False
    assert report["train_replay_rows_excluded"] == 1
    assert report["val"]["field_presence_shortcuts"]["CommandLine"]["flagged"] is True
    assert report["val"]["field_presence_shortcuts"]["CommandLine"]["abs_gap_pp"] == 100.0
    assert "sysmon:8" in report["val"]["flagged_event_ids"]
    assert "sysmon:12" in report["val"]["flagged_event_ids"]
    assert report["val"]["overall_over_max_tokens_count"] == 1
    assert len(report["val_samples"]["high_priority_alert"]) == 3
    assert len(report["val_samples"]["routine_benign"]) == 3

    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "data.fetch_m14_real_telemetry",
            "--audit-val",
            "--output-dir",
            str(tmp_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stderr == ""
    cli_report = json.loads(proc.stdout)
    assert cli_report["gold_locked_test_opened"] is False
    assert cli_report["val"]["overall_over_max_tokens_count"] == 1


def test_scrubber_preserves_windows_registry_subkeys_while_scrubbing_domain_users() -> None:
    raw12 = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 12,
        "UtcTime": "2026-10-01 12:00:00.000",
        "Computer": "WORKSTATION5",
        "User": "THESHIRE\\wardog",
        "Image": "C:\\Windows\\System32\\svchost.exe",
        "TargetObject": (
            "HKU\\S-1-5-19\\Software\\Microsoft\\Windows\\CurrentVersion\\"
            "Internet Settings\\Connections"
        ),
    }
    raw13 = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 13,
        "UtcTime": "2026-10-01 12:00:01.000",
        "Computer": "WORKSTATION5",
        "User": "THESHIRE\\wardog",
        "Image": "C:\\Windows\\System32\\svchost.exe",
        "TargetObject": (
            "HKU\\S-1-5-21-3940915590-64593676-1414006259-1001\\Software\\Microsoft\\"
            "Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\"
            "Store\\C:\\Users\\wardog\\Downloads\\tool.exe"
        ),
        "Details": "Binary Data",
    }
    raw_mixed_cmd = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "UtcTime": "2026-10-01 12:00:02.000",
        "Computer": "WORKSTATION5",
        "User": "THESHIRE\\wardog",
        "Image": "C:\\Windows\\System32\\reg.exe",
        "CommandLine": (
            'reg.exe query "HKU\\S-1-5-19\\Software\\Microsoft\\Windows\\'
            'CurrentVersion\\Internet Settings\\Connections" ; '
            "THESHIRE\\otheruser"
        ),
    }
    s12 = scrub_ocsf_event(normalize_record(raw12), seed=1401, capture_id="reg_t")
    s13 = scrub_ocsf_event(normalize_record(raw13), seed=1401, capture_id="reg_t")
    smix = scrub_ocsf_event(normalize_record(raw_mixed_cmd), seed=1401, capture_id="reg_t")

    assert "Internet Settings\\Connections" in s12["file"]["path"]
    assert "S-1-5-19" in s12["file"]["path"]
    assert "CORP-M14\\acct-" not in s12["file"]["path"]
    assert s12["actor"]["user"]["name"].startswith("CORP-M14\\acct-")
    assert "wardog" not in json.dumps(s12)

    assert "Compatibility Assistant\\Store" in s13["file"]["path"]
    assert "HKU\\<SID>\\Software" in s13["file"]["path"]
    assert "S-1-5-21-" not in s13["file"]["path"]
    assert "CORP-M14\\acct-" not in s13["file"]["path"]
    assert "3940915590" not in s13["file"]["path"]
    assert "C:\\Users\\acct-" in s13["file"]["path"]
    assert "wardog" not in json.dumps(s13)

    assert "Internet Settings\\Connections" in smix["process"]["cmd_line"]
    assert "otheruser" not in smix["process"]["cmd_line"]
    assert "THESHIRE\\" not in smix["process"]["cmd_line"]
    assert "CORP-M14\\acct-" in smix["process"]["cmd_line"]


def test_benign_attack_artifact_guard_and_sysmon23_dropped(tmp_path: Path) -> None:
    for artifact in ("payload.exe", "GruntHTTP.exe", "mimikatz.exe"):
        ev = normalize_record(
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 13,
                "UtcTime": "2026-10-01 12:00:00.000",
                "Computer": "WORKSTATION5",
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "TargetObject": (
                    "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows NT\\"
                    "CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store\\"
                    f"C:\\Users\\acct\\Downloads\\{artifact}"
                ),
                "Details": "Binary Data",
            }
        )
        assert has_attack_artifact(ev) is True
        assert classify_real_event(ev) is None

    ev23 = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 23,
            "UtcTime": "2026-10-01 12:00:00.000",
            "Computer": "WORKSTATION5",
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "TargetFilename": "C:\\Users\\acct\\AppData\\Local\\Temp\\dump.dmp",
        }
    )
    assert classify_real_event(ev23) is None

    # End-to-end build emits zero attack-artifact strings in any benign row.
    captures: list[tuple[PublicCapture, list[Any]]] = []
    for idx in range(6):
        cap = _make_capture(f"art_cap_{idx}")
        captures.append(
            (
                cap,
                [
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "UtcTime": f"2026-11-01 0{idx}:01:00.000",
                        "Computer": f"WORKSTATION{idx + 30}",
                        "Image": "C:\\Windows\\System32\\rundll32.exe",
                        "CommandLine": f"rundll32.exe comsvcs.dll MiniDump {idx} C:\\Temp\\a_{idx}.dmp full",
                    },
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 13,
                        "UtcTime": f"2026-11-01 0{idx}:02:00.000",
                        "Computer": f"WORKSTATION{idx + 30}",
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "TargetObject": f"HKU\\S-1-5-19\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Store\\payload_{idx}.exe",
                    },
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 13,
                        "UtcTime": f"2026-11-01 0{idx}:03:00.000",
                        "Computer": f"WORKSTATION{idx + 30}",
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "TargetObject": f"HKU\\S-1-5-19\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections_{idx}",
                    },
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 23,
                        "UtcTime": f"2026-11-01 0{idx}:04:00.000",
                        "Computer": f"WORKSTATION{idx + 30}",
                        "Image": "C:\\Windows\\System32\\cmd.exe",
                        "TargetFilename": f"C:\\Temp\\del_{idx}.dmp",
                    },
                ],
            )
        )
    out_dir = tmp_path / "art_out"
    manifest = build_m14_dataset_from_captures(
        captures,
        output_dir=out_dir,
        replay_source_rows=_make_replay_rows(16),
        gold_target=4,
        val_target=4,
        min_gold_locked_test=4,
    )
    assert manifest["reconciliation"]["reconciled"] is True
    for fname in ("m14_real_train.jsonl", "m14_real_val.jsonl", "m14_gold_locked_test.jsonl"):
        for line in (out_dir / fname).read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if not row.get("is_replay"):
                if row.get("label") == "routine_benign":
                    assert has_attack_artifact(row["ocsf_event"]) is False
                assert row["ocsf_event"].get("metadata", {}).get("event_code") != "23"


def test_runtime_registry_key_not_flagged_hostile_while_run_keys_are() -> None:
    runtime_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 13,
            "UtcTime": "2026-10-01 12:00:00.000",
            "Computer": "WORKSTATION5",
            "Image": "C:\\Windows\\System32\\lsass.exe",
            "TargetObject": (
                "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\"
                "SecureTimeLimits\\RunTime\\SecureTimeTickCount"
            ),
            "Details": "DWORD (0x00000001)",
        }
    )
    assert classify_real_event(runtime_ev) == "routine_benign"

    for reg_path in (
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    ):
        run_ev = normalize_record(
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 13,
                "UtcTime": "2026-10-01 12:00:01.000",
                "Computer": "WORKSTATION5",
                "Image": "C:\\Windows\\System32\\reg.exe",
                "TargetObject": reg_path,
                "Details": "C:\\Temp\\x.exe",
            }
        )
        assert classify_real_event(run_ev) == "high_priority_alert"


def test_scrubber_preserves_windows_prefetch_and_etl_filenames() -> None:
    pf_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 11,
            "UtcTime": "2026-10-01 12:00:00.000",
            "Computer": "WORKSTATION5",
            "Image": "C:\\Windows\\System32\\svchost.exe",
            "TargetFilename": "C:\\Windows\\Prefetch\\SVCHOST.EXE-1234ABCD.pf",
        }
    )
    etl_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 11,
            "UtcTime": "2026-10-01 12:00:01.000",
            "Computer": "WORKSTATION5",
            "Image": "C:\\Windows\\System32\\svchost.exe",
            "TargetFilename": "C:\\Windows\\Logs\\trace.etl",
        }
    )
    scrubbed_pf = scrub_ocsf_event(pf_ev, seed=1401, capture_id="ext_t")
    scrubbed_etl = scrub_ocsf_event(etl_ev, seed=1401, capture_id="ext_t")

    assert scrubbed_pf["file"]["path"] == "C:\\Windows\\Prefetch\\SVCHOST.EXE-1234ABCD.pf"
    assert ".m14-ext.invalid" not in scrubbed_pf["file"]["path"]
    assert scrubbed_etl["file"]["path"] == "C:\\Windows\\Logs\\trace.etl"
    assert ".m14-ext.invalid" not in scrubbed_etl["file"]["path"]


def test_scrubber_step1_lab_admin_domains_and_sid_policy() -> None:
    panda_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-10-01 12:00:00.000",
            "Computer": "WORKSTATION5",
            "User": "PANDALAB\\Administrator",
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami.exe /note PANDALAB\\Administrator ATTACKRANGE\\Administrator",
        }
    )
    attack_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-10-01 12:00:01.000",
            "Computer": "WORKSTATION5",
            "User": "ATTACKRANGE\\Administrator",
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami.exe /all",
        }
    )
    sys_ev = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-10-01 12:00:02.000",
            "Computer": "WORKSTATION5",
            "User": "NT AUTHORITY\\SYSTEM",
            "Image": "C:\\Windows\\System32\\services.exe",
            "CommandLine": (
                "svc.exe --acct \"NT AUTHORITY\\SYSTEM\" "
                "--d3 S-1-5-21-477444970-2264162048-1418806404 "
                "--d4 S-1-5-21-3940915590-64593676-1414006259-1001 "
                "--s80 S-1-5-80-123231216-2592883651-3715271367-3753151631-4175906628 "
                "--s87 S-1-5-87-2912274048-3994893941-1669128114-1310430903-1263774323 "
                "--w18 S-1-5-18 --w19 S-1-5-19 --w20 S-1-5-20 --w32 S-1-5-32-544"
            ),
        }
    )

    s_panda = scrub_ocsf_event(panda_ev, seed=1401, capture_id="step1_t")
    s_attack = scrub_ocsf_event(attack_ev, seed=1401, capture_id="step1_t")
    s_sys = scrub_ocsf_event(sys_ev, seed=1401, capture_id="step1_t")

    panda_blob = json.dumps(s_panda, sort_keys=True)
    attack_blob = json.dumps(s_attack, sort_keys=True)
    sys_blob = json.dumps(s_sys, sort_keys=True)

    assert s_panda["actor"]["user"]["name"] == "CORP-M14\\Administrator"
    assert "PANDALAB" not in panda_blob
    assert "ATTACKRANGE" not in panda_blob
    assert "CORP-M14\\Administrator" in s_panda["process"]["cmd_line"]
    assert s_panda["process"]["cmd_line"].count("CORP-M14\\Administrator") == 2

    assert s_attack["actor"]["user"]["name"] == "CORP-M14\\Administrator"
    assert "ATTACKRANGE" not in attack_blob

    assert s_sys["actor"]["user"]["name"] == "NT AUTHORITY\\SYSTEM"
    assert 'NT AUTHORITY\\SYSTEM' in s_sys["process"]["cmd_line"]
    assert "NT CORP-M14" not in sys_blob
    for banned in ("S-1-5-21-", "S-1-5-80-", "S-1-5-87-"):
        assert banned not in sys_blob
    for flag in ("--d3 <SID>", "--d4 <SID>", "--s80 <SID>", "--s87 <SID>"):
        assert flag in s_sys["process"]["cmd_line"]
    for wk in ("S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544"):
        assert wk in s_sys["process"]["cmd_line"]


def test_masked_template_hash_capture_independent_and_preserves_schema_codes() -> None:
    ev_a = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-10-01 08:15:22.123",
            "Computer": "WORKSTATION10.example.local",
            "User": "CORP-A\\alice",
            "ProcessId": "4112",
            "ParentProcessId": "512",
            "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
            "SourceIp": "192.0.2.10",
            "DestinationIp": "198.51.100.20",
            "DestinationPort": "443",
            "Image": "C:\\Windows\\System32\\rundll32.exe",
            "CommandLine": (
                "rundll32.exe comsvcs.dll MiniDump 4112 C:\\Users\\alice\\dump.dmp full "
                "--sid S-1-5-21-111-222-333-1001 --ptr 0x1a2b --ip6 2001:db8::1"
            ),
        }
    )
    ev_b = normalize_record(
        {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": 1,
            "UtcTime": "2026-11-19 23:59:59.999",
            "Computer": "WORKSTATION99.other.local",
            "User": "CORP-B\\bob",
            "ProcessId": "8844",
            "ParentProcessId": "908",
            "ProcessGuid": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
            "SourceIp": "203.0.113.44",
            "DestinationIp": "198.51.100.77",
            "DestinationPort": "8443",
            "Image": "C:\\Windows\\System32\\rundll32.exe",
            "CommandLine": (
                "rundll32.exe   comsvcs.dll MiniDump 8844 C:\\Users\\bob\\dump.dmp full "
                "--sid <SID> --ptr 0xdeadbeef --ip6 2001:db8::2"
            ),
        }
    )
    scrub_a = scrub_ocsf_event(ev_a, seed=1401, capture_id="cap_alpha")
    scrub_b = scrub_ocsf_event(ev_b, seed=1401, capture_id="cap_beta")
    hash_a = masked_template_hash(scrub_a)
    hash_b = masked_template_hash(scrub_b)
    assert hash_a == hash_b

    diff_class = json.loads(json.dumps(scrub_a))
    diff_class["class_uid"] = int(diff_class["class_uid"]) + 1
    assert masked_template_hash(diff_class) != hash_a

    diff_code = json.loads(json.dumps(scrub_a))
    diff_code["metadata"]["event_code"] = "13"
    assert masked_template_hash(diff_code) != hash_a


def test_build_m14_enforces_zero_cross_split_masked_template_overlap(
    tmp_path: Path,
) -> None:
    captures: list[tuple[PublicCapture, list[Any]]] = []
    for idx in range(9):
        cap = _make_capture(f"tpl_cap_{idx}")
        host = f"WORKSTATION{idx + 40}.theshire.local"
        recs: list[Any] = [
            # Repeated hostile template varying only by capture-salted user/host/PID/IP/ts.
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-02 0{idx}:01:00.000",
                "Computer": host,
                "User": f"THESHIRE\\repuser{idx}",
                "ProcessId": str(3000 + idx),
                "SourceIp": f"192.0.2.{10 + idx}",
                "Image": "C:\\Windows\\System32\\rundll32.exe",
                "CommandLine": (
                    f"rundll32.exe comsvcs.dll MiniDump {3000 + idx} "
                    f"C:\\Users\\repuser{idx}\\shared_lsass.dmp full"
                ),
            },
            # Repeated benign template varying only by capture-salted user/host/PID/IP/ts.
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-02 0{idx}:02:00.000",
                "Computer": host,
                "User": f"THESHIRE\\repben{idx}",
                "ProcessId": str(4000 + idx),
                "SourceIp": f"198.51.100.{10 + idx}",
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "CommandLine": (
                    f"C:\\Windows\\System32\\svchost.exe -k netsvcs -p {4000 + idx} "
                    f"C:\\Users\\repben{idx}\\cfg.ini"
                ),
            },
            # Unique hostile and benign templates per capture so all 3 splits stay balanced.
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": f"2026-11-02 0{idx}:03:00.000",
                "Computer": host,
                "User": "NT AUTHORITY\\SYSTEM",
                "ProcessId": str(5000 + idx),
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"cmd.exe /c reg save HKLM\\SAM C:\\Temp\\uniq_sam_{chr(97 + idx)}.save",
            },
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 7,
                "UtcTime": f"2026-11-02 0{idx}:04:00.000",
                "Computer": host,
                "User": "NT AUTHORITY\\SYSTEM",
                "ProcessId": str(6000 + idx),
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "ImageLoaded": f"C:\\Windows\\System32\\uniq_lib_{chr(97 + idx)}.dll",
                "Signed": "true",
            },
        ]
        captures.append((cap, recs))

    out_dir = tmp_path / "tpl_out"
    manifest = build_m14_dataset_from_captures(
        captures,
        output_dir=out_dir,
        replay_source_rows=_make_replay_rows(24),
        seed=1401,
        gold_target=4,
        val_target=4,
        min_gold_locked_test=4,
        replay_share=0.4444,
    )
    dedup_meta = manifest["masked_template_dedup"]
    assert dedup_meta["priority_order"] == ["gold_locked_test", "val", "train"]
    assert dedup_meta["total_dropped"] > 0
    assert manifest["reconciliation"]["cross_split_masked_template_dropped"] == dedup_meta["total_dropped"]
    assert manifest["leakage_audit"]["masked_template_overlap_count"] == 0
    assert manifest["leakage_audit"]["masked_template_pairwise_overlaps"] == {
        "train_vs_val": 0,
        "train_vs_gold": 0,
        "val_vs_gold": 0,
    }

    splits: dict[str, list[dict[str, Any]]] = {}
    for sname, fname in (
        ("train", "m14_real_train.jsonl"),
        ("val", "m14_real_val.jsonl"),
        ("gold", "m14_gold_locked_test.jsonl"),
    ):
        splits[sname] = [
            json.loads(line)
            for line in (out_dir / fname).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    hashes = {
        sname: {
            masked_template_hash(r["ocsf_event"])
            for r in rows
            if isinstance(r.get("ocsf_event"), dict)
        }
        for sname, rows in splits.items()
    }
    assert not (hashes["train"] & hashes["val"])
    assert not (hashes["train"] & hashes["gold"])
    assert not (hashes["val"] & hashes["gold"])

    # assert_zero_m14_leakage must catch a cloned template even with fresh group/record/event/prompt IDs.
    cloned = json.loads(json.dumps(splits["gold"][0]))
    cloned["record_id"] = "m14-tampered-clone-0001"
    cloned["group_id"] = "grp-tampered-clone"
    cloned["split_group_hash"] = "grp-tampered-clone"
    cloned["finding_uid"] = "UID-TAMPERED-CLONE"
    cloned["ocsf_event_sha256"] = "a" * 64
    cloned["prompt_sha256"] = "b" * 64
    cloned["ocsf_event"]["time"] = "2026-12-31T23:59:59.000Z"
    cloned["ocsf_event"]["device"]["hostname"] = "node-deadbeef.m14-env.invalid"
    if "ip" in cloned["ocsf_event"]["device"]:
        cloned["ocsf_event"]["device"]["ip"] = "203.0.113.250"
    if isinstance(cloned["ocsf_event"].get("process"), dict):
        cloned["ocsf_event"]["process"]["pid"] = 9999
    mutated_text = json.dumps(cloned["ocsf_event"], sort_keys=True, ensure_ascii=False)
    cloned["text"] = mutated_text
    cloned["messages"] = prepare_triage_messages(
        [
            {"role": "system", "content": "synthetic clone test"},
            {"role": "user", "content": mutated_text},
            {"role": "assistant", "content": cloned["messages"][-1]["content"]},
        ]
    )
    with pytest.raises(AssertionError, match="masked_template_hash"):
        assert_zero_m14_leakage(
            train_rows=[cloned, *splits["train"]],
            val_rows=splits["val"],
            gold_rows=splits["gold"],
            prior_refs={},
        )


def test_benign_user_session_procs_users_paths_vs_hostile_tools() -> None:
    expected_allow = {
        "msedge.exe",
        "filesyncconfig.exe",
        "onedrive.exe",
        "taskhostw.exe",
        "backgroundtaskhost.exe",
        "runtimebroker.exe",
        "explorer.exe",
        "svchost.exe",
        "searchapp.exe",
        "searchindexer.exe",
    }
    assert expected_allow == _BENIGN_USER_SESSION_PROCS

    def _norm_sysmon(eid: int, **fields: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": eid,
            "UtcTime": "2026-11-05 12:00:00.000",
            "Computer": "WORKSTATION77",
        }
        rec.update(fields)
        return normalize_record(rec)

    benign_cases = [
        _norm_sysmon(
            1,
            Image="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            ParentImage="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            CommandLine="msedge.exe --type=utility --user-data-dir=C:\\Users\\acct\\AppData\\Local\\Microsoft\\Edge\\User Data",
        ),
        _norm_sysmon(
            11,
            Image="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            TargetFilename="C:\\Users\\acct\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\f_001.tmp",
        ),
        _norm_sysmon(
            7,
            Image="C:\\Users\\acct\\AppData\\Local\\Microsoft\\OneDrive\\FileSyncConfig.exe",
            ImageLoaded="C:\\Users\\acct\\AppData\\Local\\Microsoft\\OneDrive\\26.0\\FileSyncShell64.dll",
            Signed="true",
        ),
        _norm_sysmon(
            10,
            SourceImage="C:\\Users\\acct\\AppData\\Local\\Microsoft\\OneDrive\\FileSyncConfig.exe",
            TargetImage="C:\\Windows\\explorer.exe",
            GrantedAccess="0x1000",
        ),
        _norm_sysmon(
            12,
            Image="C:\\Users\\acct\\AppData\\Local\\Microsoft\\OneDrive\\FileSyncConfig.exe",
            TargetObject="HKCU\\Software\\Microsoft\\OneDrive\\Accounts\\Business1",
        ),
        _norm_sysmon(
            13,
            Image="C:\\Users\\acct\\AppData\\Local\\Microsoft\\OneDrive\\FileSyncConfig.exe",
            TargetObject="HKCU\\Software\\Microsoft\\OneDrive\\Accounts\\Business1\\UserFolder",
            Details="C:\\Users\\acct\\OneDrive",
        ),
        _norm_sysmon(
            11,
            Image="C:\\Windows\\System32\\taskhostw.exe",
            TargetFilename="C:\\Users\\acct\\AppData\\Local\\Temp\\state_cache.tmp",
        ),
    ]
    for ev in benign_cases:
        assert classify_real_event(ev) == "routine_benign", ev

    # svchost.exe targeting an attack binary must never become routine_benign.
    svchost_to_attack = _norm_sysmon(
        10,
        SourceImage="C:\\Windows\\System32\\svchost.exe",
        TargetImage="C:\\Users\\acct\\Downloads\\happy_image.jpeg.exe",
        GrantedAccess="0x1000",
    )
    assert classify_real_event(svchost_to_attack) is None

    # Hostile binaries touching \Users\ must stay high_priority_alert.
    hostile_high_cases = [
        _norm_sysmon(
            3,
            Image="C:\\Users\\acct\\AppData\\Local\\Temp\\payload.exe",
            DestinationPort=8080,
            DestinationIp="198.51.100.40",
        ),
        _norm_sysmon(
            7,
            Image="C:\\Users\\acct\\Downloads\\payload.exe",
            ImageLoaded="C:\\Users\\acct\\AppData\\Local\\foo.dll",
            Signed="false",
        ),
        _norm_sysmon(
            10,
            SourceImage="C:\\Users\\acct\\Downloads\\payload.exe",
            TargetImage="C:\\Windows\\System32\\lsass.exe",
            GrantedAccess="0x1010",
        ),
        _norm_sysmon(
            1,
            Image="C:\\Users\\acct\\Downloads\\purplesharp.exe",
            CommandLine="purplesharp.exe /t T1003",
        ),
        _norm_sysmon(
            11,
            Image="C:\\Users\\acct\\Downloads\\purplesharp.exe",
            TargetFilename="C:\\Users\\acct\\AppData\\Local\\Temp\\drop.exe",
        ),
        _norm_sysmon(
            1,
            Image="C:\\Users\\acct\\Downloads\\rubeus.exe",
            CommandLine="rubeus.exe dump",
        ),
        _norm_sysmon(
            10,
            SourceImage="C:\\Users\\acct\\Downloads\\rubeus.exe",
            TargetImage="C:\\Windows\\System32\\lsass.exe",
            GrantedAccess="0x1010",
        ),
    ]
    for ev in hostile_high_cases:
        assert classify_real_event(ev) == "high_priority_alert", ev

    # Other OTRF attack binaries touching \Users\ must never be routine_benign.
    for tool in (
        "winx64_payload.exe",
        "grunthttp.exe",
        "happy_image.jpeg.exe",
        "wardog.exe",
        "seatbelt.exe",
    ):
        for ev in (
            _norm_sysmon(
                1,
                Image=f"C:\\Users\\acct\\Downloads\\{tool}",
                CommandLine=f"{tool} --run",
            ),
            _norm_sysmon(
                11,
                Image=f"C:\\Users\\acct\\Downloads\\{tool}",
                TargetFilename="C:\\Users\\acct\\AppData\\Local\\Temp\\cache.tmp",
            ),
        ):
            assert classify_real_event(ev) != "routine_benign", (tool, ev)


def test_select_balanced_from_groups_matches_per_event_code() -> None:
    cap = _make_capture("ec_bal")
    pools: dict[str, dict[str, list[tuple[PublicCapture, dict[str, Any]]]]] = {
        f"grp-{g}": {"high_priority_alert": [], "routine_benign": []}
        for g in range(3)
    }

    def _add(ec: str, label: str, count: int) -> None:
        for i in range(count):
            gid = f"grp-{i % 3}"
            ev = {
                "raw_source": "sysmon",
                "class_uid": 1007 if ec == "1" else 201001,
                "metadata": {"event_code": ec},
                "process": {"name": f"C:\\Windows\\System32\\p_{ec}_{i}.exe"},
            }
            pools[gid][label].append((cap, ev))

    _add("1", "high_priority_alert", 30)
    _add("1", "routine_benign", 5)
    _add("7", "high_priority_alert", 6)
    _add("7", "routine_benign", 40)
    _add("11", "high_priority_alert", 10)
    _add("11", "routine_benign", 35)
    _add("13", "high_priority_alert", 25)
    _add("13", "routine_benign", 8)
    _add("8", "high_priority_alert", 10)
    _add("22", "routine_benign", 10)

    sel_all = _select_balanced_from_groups(
        pools, list(pools), per_class_limit=None, seed=42
    )
    assert len(sel_all) == 58
    counts_all: dict[str, Counter[str]] = {}
    for _, _, ev, lbl in sel_all:
        ec = str(ev["metadata"]["event_code"])
        counts_all.setdefault(ec, Counter())[lbl] += 1
    assert counts_all == {
        "1": Counter({"high_priority_alert": 5, "routine_benign": 5}),
        "7": Counter({"high_priority_alert": 6, "routine_benign": 6}),
        "11": Counter({"high_priority_alert": 10, "routine_benign": 10}),
        "13": Counter({"high_priority_alert": 8, "routine_benign": 8}),
    }
    assert "8" not in counts_all
    assert "22" not in counts_all

    sel_cap = _select_balanced_from_groups(
        pools, list(pools), per_class_limit=16, seed=42
    )
    assert len(sel_cap) == 32
    counts_cap: dict[str, Counter[str]] = {}
    for _, _, ev, lbl in sel_cap:
        ec = str(ev["metadata"]["event_code"])
        counts_cap.setdefault(ec, Counter())[lbl] += 1
    assert sum(c["high_priority_alert"] for c in counts_cap.values()) == 16
    assert sum(c["routine_benign"] for c in counts_cap.values()) == 16
    for ec, c in counts_cap.items():
        assert c["high_priority_alert"] == c["routine_benign"], (ec, c)
    assert "8" not in counts_cap
    assert "22" not in counts_cap


def test_m14_targets_include_grounded_non_vacuous_cited_evidence(
    tmp_path: Path,
) -> None:
    sample_events = [
        (
            "1",
            scrub_ocsf_event(
                normalize_record(
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "UtcTime": "2026-11-10 08:00:00.000",
                        "Computer": "WORKSTATION12",
                        "User": "CORP\\alice",
                        "Image": "C:\\Windows\\System32\\rundll32.exe",
                        "CommandLine": "rundll32.exe comsvcs.dll MiniDump 42 C:\\Temp\\a.dmp full;",
                        "ProcessId": "4100",
                    }
                ),
                seed=1401,
                capture_id="ce_e1",
            ),
        ),
        (
            "10",
            scrub_ocsf_event(
                normalize_record(
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 10,
                        "UtcTime": "2026-11-10 08:01:00.000",
                        "Computer": "WORKSTATION12",
                        "SourceImage": "C:\\Users\\alice\\Downloads\\payload.exe",
                        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                        "GrantedAccess": "0x1010",
                    }
                ),
                seed=1401,
                capture_id="ce_e10",
            ),
        ),
        (
            "3",
            scrub_ocsf_event(
                normalize_record(
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 3,
                        "UtcTime": "2026-11-10 08:02:00.000",
                        "Computer": "WORKSTATION12",
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "DestinationIp": "198.51.100.45",
                        "DestinationPort": "443",
                    }
                ),
                seed=1401,
                capture_id="ce_e3",
            ),
        ),
        (
            "11",
            scrub_ocsf_event(
                normalize_record(
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 11,
                        "UtcTime": "2026-11-10 08:03:00.000",
                        "Computer": "WORKSTATION12",
                        "Image": "C:\\Windows\\System32\\taskhostw.exe",
                        "TargetFilename": "C:\\Users\\alice\\AppData\\Local\\Temp\\c.tmp",
                    }
                ),
                seed=1401,
                capture_id="ce_e11",
            ),
        ),
        (
            "ZEEK-UID-1",
            scrub_ocsf_event(
                {
                    "raw_source": "zeek",
                    "class_uid": 4001,
                    "metadata": {"uid": "ZEEK-UID-1", "log_type": "conn"},
                    "dst_endpoint": {"ip": "203.0.113.19", "port": 4444},
                    "src_endpoint": {"ip": "192.0.2.11"},
                },
                seed=1401,
                capture_id="ce_zeek",
            ),
        ),
    ]
    for expected_eid, ev in sample_events:
        ce = _extract_grounded_cited_evidence(ev, expected_eid)
        assert 1 <= len(ce) <= 3
        for item in ce:
            assert set(item.keys()) == {"field", "value", "event_id"}
            assert item["event_id"] == expected_eid
        res = verify_claim_grounding({"cited_evidence": ce}, ocsf_events=[ev])
        assert res["grounded"] is True, (expected_eid, res)
        assert res["non_vacuous"] is True
        assert res["cited_evidence_count"] == len(ce)
        assert res["fabricated_claims"] == []
        assert res["relational_violations"] == []

    # End-to-end build: every real row (hostile and benign) has grounded non-vacuous cited_evidence.
    captures: list[tuple[PublicCapture, list[Any]]] = []
    for idx in range(9):
        cap = _make_capture(f"ce_cap_{idx}")
        host = f"WORKSTATION{idx + 50}.theshire.local"
        captures.append(
            (
                cap,
                [
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "UtcTime": f"2026-11-12 0{idx}:01:00.000",
                        "Computer": host,
                        "User": f"THESHIRE\\u{idx}",
                        "Image": "C:\\Windows\\System32\\rundll32.exe",
                        "CommandLine": f"rundll32.exe comsvcs.dll MiniDump {idx} C:\\Temp\\m_{chr(97 + idx)}.dmp full",
                        "ProcessId": str(3000 + idx),
                    },
                    {
                        "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "EventID": 1,
                        "UtcTime": f"2026-11-12 0{idx}:02:00.000",
                        "Computer": host,
                        "User": "NT AUTHORITY\\SYSTEM",
                        "Image": "C:\\Windows\\System32\\svchost.exe",
                        "CommandLine": f"C:\\Windows\\System32\\svchost.exe -k netsvcs -s s_{chr(97 + idx)}",
                        "ProcessId": str(4000 + idx),
                    },
                ],
            )
        )
    out_dir = tmp_path / "ce_out"
    build_m14_dataset_from_captures(
        captures,
        output_dir=out_dir,
        replay_source_rows=_make_replay_rows(24),
        gold_target=4,
        val_target=4,
        min_gold_locked_test=4,
    )
    checked_rows = 0
    seen_labels: set[str] = set()
    first_real: dict[str, Any] | None = None
    for fname in ("m14_real_train.jsonl", "m14_real_val.jsonl", "m14_gold_locked_test.jsonl"):
        for line in (out_dir / fname).read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("is_replay"):
                continue
            ok, parsed, err = parse_and_validate_triage_json(row["messages"][-1]["content"])
            assert ok and parsed is not None, err
            assert "cited_evidence" in parsed
            assert 1 <= len(parsed["cited_evidence"]) <= 3
            res = verify_claim_grounding(parsed, ocsf_events=[row["ocsf_event"]])
            assert res["grounded"] is True, res
            assert res["non_vacuous"] is True
            assert res["cited_evidence_count"] >= 1
            assert res["fabricated_claims"] == []
            assert res["relational_violations"] == []
            seen_labels.add(str(row["label"]))
            checked_rows += 1
            if first_real is None:
                first_real = row
    assert checked_rows >= 8
    assert seen_labels == {"high_priority_alert", "routine_benign"}
    assert first_real is not None

    # Mutating a cited_evidence value to a fabricated string fails closed.
    tampered = json.loads(first_real["messages"][-1]["content"])
    tampered["cited_evidence"][0]["value"] = "C:\\Windows\\System32\\fabricated_ghost.exe"
    bad_res = verify_claim_grounding(tampered, ocsf_events=[first_real["ocsf_event"]])
    assert bad_res["grounded"] is False
    assert len(bad_res["fabricated_claims"]) >= 1

