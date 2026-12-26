"""Offline 0-CU tests for Step 8c (M17c): Windows Security EVTX AD normalizer,
deterministic Sigma/YARA-lite rule engine, and posture audit normalizer.

Uses strictly synthetic RFC 5737 IPs (192.0.2.x, 198.51.100.x, 203.0.113.x)
and .invalid domains only.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from gateway.durable_gateway import DurableGateway, generate_ed25519_keypair
from pipeline import (
    BUILTIN_AD_AND_CORE_RULES,
    DeterministicRuleEngine,
    RuleEvalResult,
    RuleMatch,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
)
from telemetry import (
    DCSYNC_REPLICATION_GUIDS,
    POSTURE_AUDIT_EVENT_SOURCE,
    SUPPORTED_WIN_SECURITY_EVENT_IDS,
    WIN_SECURITY_EVENT_SOURCE,
    normalize_auditd,
    normalize_posture_audit,
    normalize_posture_audit_report,
    normalize_posture_audit_stream,
    normalize_win_security_evtx,
    normalize_win_security_evtx_stream,
    parse_posture_audit_safe,
    parse_win_security_evtx_safe,
)
from telemetry.ocsf_normalizer import (
    detect_source,
    normalize_record,
    normalize_stream_reconciled,
)


def _evtx_base(event_id: int, **event_data: Any) -> dict[str, Any]:
    return {
        "Channel": "Security",
        "EventID": event_id,
        "TimeCreated": "2026-12-25T19:00:00.1234567Z",
        "Computer": "dc01.corp.invalid",
        **event_data,
    }


def _build_runner(
    tmp_path: Path,
    *,
    rule_engine: DeterministicRuleEngine | None = None,
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    gw = DurableGateway(tmp_path / "gw.sqlite")
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-ad", c_pk)
    gw.register_approver(a1_pk, "alice")
    gw.register_approver(a2_pk, "bob")
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=CollectorCredentials("col-ad", c_sk),
        approvers=(
            ApproverCredentials(a1_pk, "alice", a1_sk),
            ApproverCredentials(a2_pk, "bob", a2_sk),
        ),
        rule_engine=rule_engine,
    )
    return runner, gw


def _resolve_raw_field(event: dict[str, Any], field_path: str) -> str:
    node: Any = event
    for part in field_path.split("."):
        if "[" in part and part.endswith("]"):
            name, idx_str = part[:-1].split("[", 1)
            node = node[name][int(idx_str)] if name else node[int(idx_str)]
        else:
            node = node[part]
    return str(node)


def _assert_verbatim_evidence(event: dict[str, Any], match: RuleMatch) -> None:
    assert match.cited_evidence, f"Expected non-empty cited_evidence for {match.rule_id}"
    for item in match.cited_evidence:
        raw_field = _resolve_raw_field(event, item["field"])
        assert item["value"] in raw_field, (
            f"Evidence {item!r} not verbatim in {raw_field!r}"
        )


# ---------------------------------------------------------------------------
# 1. Windows Security EVTX Normalizer & Sysmon Auto-Detection Safety
# ---------------------------------------------------------------------------


def test_win_security_evtx_all_nine_event_ids() -> None:
    assert SUPPORTED_WIN_SECURITY_EVENT_IDS == {
        4624,
        4625,
        4662,
        4672,
        4688,
        4768,
        4769,
        4776,
        5136,
    }
    records: list[dict[str, Any]] = [
        _evtx_base(
            4624,
            TargetUserName="jdoe",
            TargetDomainName="CORP",
            TargetUserSid="S-1-5-21-100-200-300-1101",
            LogonType="3",
            AuthenticationPackageName="Kerberos",
            IpAddress="192.0.2.15",
            IpPort="54321",
        ),
        _evtx_base(
            4625,
            TargetUserName="jdoe",
            TargetDomainName="CORP",
            LogonType="3",
            Status="0xc000006d",
            SubStatus="0xc000006a",
            FailureReason="%%2313",
            IpAddress="198.51.100.44",
        ),
        _evtx_base(
            4662,
            SubjectUserName="svc_audit",
            SubjectDomainName="CORP",
            ObjectServer="DS",
            ObjectType="domainDNS",
            ObjectName="%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
            OperationType="Object Access",
            AccessMask="0x100",
            Properties=(
                "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} "
                "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
            ),
        ),
        _evtx_base(
            4672,
            SubjectUserName="admin_lab",
            SubjectDomainName="CORP",
            PrivilegeList="SeDebugPrivilege SeBackupPrivilege",
        ),
        _evtx_base(
            4688,
            SubjectUserName="jdoe",
            SubjectDomainName="CORP",
            NewProcessName="C:\\Windows\\System32\\cmd.exe",
            NewProcessId="0x10a4",
            CommandLine="cmd.exe /c whoami",
            ParentProcessName="C:\\Windows\\explorer.exe",
            ProcessId="0x0400",
        ),
        _evtx_base(
            4768,
            TargetUserName="asrep_user",
            TargetDomainName="CORP.INVALID",
            ServiceName="krbtgt",
            TicketEncryptionType="0x17",
            PreAuthType="0",
            Status="0x0",
            IpAddress="203.0.113.20",
        ),
        _evtx_base(
            4769,
            TargetUserName="jdoe@CORP.INVALID",
            TargetDomainName="CORP.INVALID",
            ServiceName="svc_sql",
            TicketEncryptionType="0x17",
            TicketOptions="0x40810000",
            Status="0x0",
            IpAddress="192.0.2.50",
            IpPort=55100,
        ),
        _evtx_base(
            4776,
            PackageName="MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
            TargetUserName="jdoe",
            Workstation="WS-LAB-01",
            Status="0x0",
        ),
        _evtx_base(
            5136,
            SubjectUserName="gpo_editor",
            SubjectDomainName="CORP",
            DSName="corp.invalid",
            ObjectDN="CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,DC=corp,DC=invalid",
            ObjectClass="groupPolicyContainer",
            AttributeLDAPDisplayName="gPCFileSysPath",
            AttributeValue="\\\\corp.invalid\\sysvol\\corp.invalid\\Policies\\{31B2}",
            OperationType="%%14674",
        ),
    ]

    for rec in records:
        assert detect_source(rec) == WIN_SECURITY_EVENT_SOURCE
        ocsf = normalize_record(rec)
        assert ocsf["ocsf_version"] == "1.1.0"
        assert ocsf["event_source"] == WIN_SECURITY_EVENT_SOURCE
        assert ocsf["raw_source"] == WIN_SECURITY_EVENT_SOURCE
        assert ocsf["metadata"]["event_code"] == f"win_security:{rec['EventID']}"
        assert ocsf["time"].endswith("Z")

    # Verify nested EVTX format, alias dispatch, and JSON string input.
    nested = {
        "Event": {
            "System": {
                "Channel": "Security",
                "EventID": {"#text": 4662},
                "TimeCreated": {"SystemTime": "2026-12-25T19:05:00.000Z"},
                "Computer": "dc02.corp.invalid",
            },
            "EventData": {
                "Data": [
                    {"@Name": "SubjectUserName", "#text": "compromised_acct"},
                    {"@Name": "SubjectDomainName", "#text": "CORP"},
                    {
                        "@Name": "Properties",
                        "#text": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
                    },
                ]
            },
        }
    }
    assert detect_source(nested) == WIN_SECURITY_EVENT_SOURCE
    n_ocsf = normalize_record(json.dumps(nested), source="windows_security")
    assert n_ocsf["metadata"]["is_dcsync_guid"] is True
    assert n_ocsf["metadata"]["replication_guids"] == [
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    ]
    assert set(n_ocsf["metadata"]["replication_guids"]).issubset(DCSYNC_REPLICATION_GUIDS)
    assert n_ocsf["device"]["hostname"] == "dc02.corp.invalid"


def test_sysmon_auto_detection_untouched_for_all_event_ids() -> None:
    sysmon_eids = [1, 3, 7, 8, 10, 11, 12, 13, 14, 15, 22, 23]
    for eid in sysmon_eids:
        rec = {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": eid,
            "UtcTime": "2026-12-25 19:00:00.000",
            "Computer": "ws-lab-01.corp.invalid",
            "CommandLine": "powershell.exe -NoProfile",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        }
        assert detect_source(rec) == "sysmon"
        ocsf = normalize_record(rec)
        assert ocsf["raw_source"] == "sysmon"
        # Also verify channel-less Sysmon hint record stays sysmon.
        no_chan = {k: v for k, v in rec.items() if k != "Channel"}
        assert detect_source(no_chan) == "sysmon"


def test_win_security_evtx_fail_closed_and_reconciliation() -> None:
    assert parse_win_security_evtx_safe("not-json")["dropped"] is True
    assert parse_win_security_evtx_safe(_evtx_base(9999))["dropped"] is True
    assert parse_win_security_evtx_safe(_evtx_base(True))["dropped"] is True
    assert (
        parse_win_security_evtx_safe(
            {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1}
        )["dropped"]
        is True
    )

    mixed = [
        _evtx_base(4624, TargetUserName="alice", IpAddress="192.0.2.10"),
        {"Channel": "Security", "EventID": 4624},  # missing timestamp
        _evtx_base(4625, TargetUserName="bob", Status="0xc000006d"),
        _evtx_base(5999),  # unsupported EventID
    ]
    stream_res = normalize_win_security_evtx_stream(mixed)
    assert stream_res["reconciled"] is True
    assert stream_res["input_count"] == 4
    assert stream_res["normalized_count"] == 2
    assert stream_res["dropped_count"] == 2

    rec_res = normalize_stream_reconciled(mixed)
    assert rec_res["reconciled"] is True
    assert rec_res["input_count"] == rec_res["normalized_count"] + rec_res["rejected_count"]
    assert rec_res["normalized_count"] == 2
    assert rec_res["rejected_count"] == 2


# ---------------------------------------------------------------------------
# 2. DeterministicRuleEngine (Built-ins + Custom Sigma + YARA-lite + ReDoS)
# ---------------------------------------------------------------------------


def test_builtin_rules_fire_with_mitre_and_verbatim_evidence() -> None:
    assert len(BUILTIN_AD_AND_CORE_RULES) == 5
    engine = DeterministicRuleEngine()

    kerberoast = normalize_win_security_evtx(
        _evtx_base(
            4769,
            TargetUserName="jdoe@CORP.INVALID",
            TargetDomainName="CORP.INVALID",
            ServiceName="svc_mssql",
            TicketEncryptionType="0x17",
            Status="0x0",
            IpAddress="192.0.2.11",
        )
    )
    asrep = normalize_win_security_evtx(
        _evtx_base(
            4768,
            TargetUserName="no_preauth_user",
            TargetDomainName="CORP.INVALID",
            ServiceName="krbtgt",
            TicketEncryptionType="0x17",
            PreAuthType="0",
            Status="0x0",
            IpAddress="192.0.2.12",
        )
    )
    dcsync = normalize_win_security_evtx(
        _evtx_base(
            4662,
            SubjectUserName="compromised_user",
            SubjectDomainName="CORP",
            ObjectName="%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
            Properties="%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
        )
    )
    gpo_mod = normalize_win_security_evtx(
        _evtx_base(
            5136,
            SubjectUserName="rogue_admin",
            SubjectDomainName="CORP",
            ObjectDN="CN={GPO-ID},CN=Policies,DC=corp,DC=invalid",
            ObjectClass="groupPolicyContainer",
            AttributeLDAPDisplayName="nTSecurityDescriptor",
            AttributeValue="D:(A;;GA;;;SY)",
        )
    )
    audit_tamper = normalize_auditd(
        {
            "lines": [
                (
                    "type=SYSCALL msg=audit(1766689200.123:42): arch=c000003e syscall=59 "
                    'success=yes exit=0 pid=2024 ppid=1010 uid=0 exe="/usr/sbin/auditctl" '
                    'comm="auditctl" key="audit_tamper"'
                ),
                'type=EXECVE msg=audit(1766689200.123:42): argc=2 a0="auditctl" a1="-D"',
            ]
        }
    )

    cases = [
        (kerberoast, "RULE-AD-KERBEROASTING", "T1558.003", "high"),
        (asrep, "RULE-AD-ASREP-ROASTING", "T1558.004", "high"),
        (dcsync, "RULE-AD-DCSYNC", "T1003.006", "critical"),
        (gpo_mod, "RULE-AD-GPO-ACL-MOD", "T1484.001", "high"),
        (audit_tamper, "RULE-LINUX-AUDIT-TAMPER", "T1562.001", "critical"),
    ]
    for ev, exp_id, exp_mitre, exp_sev in cases:
        hits = engine.evaluate_event(ev)
        assert len(hits) == 1, f"Expected 1 hit for {exp_id}, got {hits}"
        hit = hits[0]
        assert hit.rule_id == exp_id
        assert hit.mitre_attack == exp_mitre
        assert exp_mitre in hit.mitre_tags
        assert hit.severity == exp_sev
        _assert_verbatim_evidence(ev, hit)

    batch: RuleEvalResult = engine.evaluate_batch([c[0] for c in cases])
    assert batch.matched is True
    assert batch.match_count == 5
    assert batch.high_severity_match_count == 5
    assert batch.max_severity == "critical"
    assert set(batch.mitre_tags) == {
        "T1558.003",
        "T1558.004",
        "T1003.006",
        "T1484.001",
        "T1562.001",
    }


def test_benign_ad_and_linux_suite_zero_false_positives() -> None:
    engine = DeterministicRuleEngine()
    benign_events = [
        normalize_win_security_evtx(
            _evtx_base(
                4769,
                TargetUserName="jdoe",
                ServiceName="svc_sql",
                TicketEncryptionType="0x12",  # AES256
                Status="0x0",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4769,
                TargetUserName="jdoe",
                ServiceName="WS01$",  # machine account
                TicketEncryptionType="0x17",
                Status="0x0",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4769,
                TargetUserName="jdoe",
                ServiceName="krbtgt",  # krbtgt filtered
                TicketEncryptionType="0x17",
                Status="0x0",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4768,
                TargetUserName="jdoe",
                ServiceName="krbtgt",
                TicketEncryptionType="0x12",
                PreAuthType="2",  # normal pre-auth
                Status="0x0",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4662,
                SubjectUserName="DC01$",  # normal DC replication
                SubjectDomainName="CORP",
                Properties="{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4662,
                SubjectUserName="SYSTEM",
                Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(4624, TargetUserName="jdoe", LogonType="3", IpAddress="192.0.2.5")
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4625,
                TargetUserName="jdoe",
                LogonType="3",
                Status="0xc000006d",
                IpAddress="192.0.2.5",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(4672, SubjectUserName="admin", PrivilegeList="SeBackupPrivilege")
        ),
        normalize_win_security_evtx(
            _evtx_base(
                4688,
                SubjectUserName="jdoe",
                NewProcessName="C:\\Windows\\System32\\notepad.exe",
                CommandLine="notepad.exe notes.txt",
            )
        ),
        normalize_win_security_evtx(
            _evtx_base(4776, TargetUserName="jdoe", Workstation="WS01", Status="0x0")
        ),
        normalize_win_security_evtx(
            _evtx_base(
                5136,
                SubjectUserName="hr_sync",
                ObjectClass="user",
                AttributeLDAPDisplayName="description",
                AttributeValue="Updated department",
            )
        ),
        normalize_auditd(
            {
                "lines": [
                    (
                        "type=SYSCALL msg=audit(1766689201.000:43): arch=c000003e syscall=59 "
                        'success=yes exit=0 pid=2025 ppid=1 uid=0 exe="/usr/sbin/auditctl"'
                    ),
                    'type=EXECVE msg=audit(1766689201.000:43): argc=2 a0="auditctl" a1="-l"',
                ]
            }
        ),
        normalize_auditd(
            {
                "lines": [
                    (
                        "type=SYSCALL msg=audit(1766689202.000:44): arch=c000003e syscall=59 "
                        'success=yes exit=0 pid=2026 ppid=1 uid=0 exe="/usr/bin/systemctl"'
                    ),
                    'type=EXECVE msg=audit(1766689202.000:44): argc=3 a0="systemctl" a1="status" a2="sshd"',
                ]
            }
        ),
    ]
    res = engine.evaluate_batch(benign_events)
    assert res.matched is False, f"Unexpected FPs: {res.to_dict()}"
    assert res.match_count == 0


def test_custom_sigma_yara_lite_and_redos_guards() -> None:
    custom_rules = [
        {
            "rule_id": "CUST-SIGMA-ENC",
            "title": "Custom Sigma Encoded Command",
            "rule_type": "sigma",
            "severity": "medium",
            "mitre_attack": "T1059.001",
            "selection": {
                "process.name|endswith": "powershell.exe",
                "process.cmd_line|contains|all": ["-enc", "hidden"],
            },
            "filter": {"actor.user.name|startswith": "CORP\\approved_"},
        },
        {
            "rule_id": "CUST-YARA-HEX-STR",
            "title": "Custom YARA-lite MZ Hex and Marker",
            "rule_type": "yara_lite",
            "severity": "high",
            "mitre_attack": "T1027",
            "fields": ["process.cmd_line", "file.path"],
            "strings": [
                {"type": "literal", "value": "LabStub", "nocase": True},
                {"type": "hex", "value": "4D 5A ?? 00"},
            ],
            "condition": "all",
        },
        {
            "rule_id": "CUST-YARA-UTF8-HEX",
            "title": "Custom YARA-lite UTF-8 Hex Pattern",
            "rule_type": "yara_lite",
            "severity": "low",
            "mitre_attack": "T1059",
            "strings": [{"type": "hex", "value": "63 6d 64 2e ?? 78 65"}],
            "condition": "any",
        },
    ]
    engine = DeterministicRuleEngine(rules=custom_rules, include_builtins=False)
    ev = {
        "raw_source": "win_security_evtx",
        "actor": {"user": {"name": "CORP\\user1"}},
        "process": {
            "name": "C:\\Windows\\System32\\powershell.exe",
            "cmd_line": "powershell.exe -WindowStyle Hidden -enc labstub 4D 5A 90 00 cmd.exe",
        },
        "file": {"path": "C:\\Temp\\sample.bin"},
    }
    hits = engine.evaluate_event(ev)
    assert {h.rule_id for h in hits} == {
        "CUST-SIGMA-ENC",
        "CUST-YARA-HEX-STR",
        "CUST-YARA-UTF8-HEX",
    }
    for hit in hits:
        _assert_verbatim_evidence(ev, hit)

    # Filter suppresses Sigma rule for approved user.
    ev_filtered = {**ev, "actor": {"user": {"name": "CORP\\approved_bot"}}}
    assert "CUST-SIGMA-ENC" not in {
        h.rule_id for h in engine.evaluate_event(ev_filtered)
    }

    # ReDoS unsafe regex rejected at init.
    with pytest.raises(ValueError, match="ReDoS guard"):
        DeterministicRuleEngine(
            rules=[
                {
                    "rule_id": "BAD-REDOS",
                    "rule_type": "sigma",
                    "selection": {"process.cmd_line|regex": r"(a+)+$"},
                }
            ],
            include_builtins=False,
        )

    # Bounded scan latency on 50k-char pathological input.
    safe_engine = DeterministicRuleEngine()
    huge_ev = {
        "raw_source": "linux_auditd",
        "process": {"cmd_line": "x" * 50000 + " auditctl -D"},
    }
    t0 = time.perf_counter()
    safe_engine.evaluate_event(huge_ev)
    assert (time.perf_counter() - t0) < 0.5


# ---------------------------------------------------------------------------
# 3. Posture Audit Normalizer (4 scanner families + Trivy regression guard)
# ---------------------------------------------------------------------------


def test_posture_audit_normalizer_all_four_families() -> None:
    trivy_misconfig = {
        "SchemaVersion": 2,
        "ArtifactName": "infra/Dockerfile.invalid",
        "CreatedAt": "2026-12-25T19:10:00Z",
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "AVDID": "AVD-DS-0002",
                        "Title": "Image user should not be root",
                        "Message": "Specify USER directive",
                        "Resolution": "Add non-root USER",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                    }
                ],
            }
        ],
    }
    # Trivy vulnerability-only report MUST remain source="trivy".
    trivy_vuln_only = {
        "SchemaVersion": 2,
        "ArtifactName": "app.invalid:1.0",
        "CreatedAt": "2026-12-25T19:10:00Z",
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-9999",
                        "PkgName": "pkg",
                        "Severity": "HIGH",
                    }
                ],
            }
        ],
    }
    assert detect_source(trivy_vuln_only) == "trivy"

    prowler_rec = {
        "Timestamp": "2026-12-25T19:11:00Z",
        "CheckID": "s3_bucket_public_access",
        "CheckTitle": "Ensure S3 buckets block public access",
        "Status": "FAIL",
        "StatusExtended": "Bucket lab-logs.invalid allows public read",
        "Severity": "critical",
        "Provider": "aws",
        "ServiceName": "s3",
        "Region": "us-east-1",
        "AccountId": "111122223333",
        "ResourceArn": "arn:aws:s3:::lab-logs.invalid",
        "Remediation": {"Recommendation": {"Text": "Enable Block Public Access"}},
    }
    dns_dmarc_rec = {
        "timestamp": "2026-12-25T19:12:00Z",
        "audit_type": "dns_tls_dmarc",
        "domain": "mail.corp.invalid",
        "dmarc_policy": "v=DMARC1; p=none",
        "dangling_cname": True,
        "cname_target": "stale.cloud.invalid",
        "remediation": "Set DMARC p=reject and remove dangling CNAME",
    }
    ad_acl_rec = {
        "timestamp": "2026-12-25T19:13:00Z",
        "audit_type": "ad_acl",
        "object_dn": "DC=corp,DC=invalid",
        "principal": "CORP\\helpdesk",
        "ace_rights": ["WriteDacl", "GenericAll"],
        "delegation_type": "unconstrained",
        "domain_controller": "dc01.corp.invalid",
        "severity": "CRITICAL",
    }

    for rec, expected_scanner in [
        (trivy_misconfig, "trivy_misconfig"),
        (prowler_rec, "prowler"),
        (dns_dmarc_rec, "dns_tls_dmarc"),
        (ad_acl_rec, "ad_acl_delegation"),
    ]:
        assert detect_source(rec) == POSTURE_AUDIT_EVENT_SOURCE
        ev = normalize_record(rec)
        assert ev["class_uid"] == 2001
        assert ev["class_name"] == "Security Finding"
        assert ev["event_source"] == POSTURE_AUDIT_EVENT_SOURCE
        assert ev["raw_source"] == POSTURE_AUDIT_EVENT_SOURCE
        assert ev["metadata"]["scanner"] == expected_scanner

    report_items = normalize_posture_audit_report(trivy_misconfig)
    assert len(report_items) == 1
    assert report_items[0]["finding_info"]["uid"] == "AVD-DS-0002"

    # Malformed records fail closed with reconciled stream math.
    assert parse_posture_audit_safe("bad-json")["dropped"] is True
    assert parse_posture_audit_safe({"foo": "bar"})["dropped"] is True
    p_stream = normalize_posture_audit_stream(
        [prowler_rec, {"foo": "bar"}, dns_dmarc_rec]
    )
    assert p_stream["reconciled"] is True
    assert p_stream["input_count"] == 3
    assert p_stream["normalized_count"] == 2
    assert p_stream["dropped_count"] == 1
    assert normalize_posture_audit(json.dumps(ad_acl_rec))["severity_id"] == 5


# ---------------------------------------------------------------------------
# 4. End-to-End OfflinePipelineRunner Live Wiring
# ---------------------------------------------------------------------------


def test_e2e_offline_runner_with_rule_engine(tmp_path: Path) -> None:
    engine = DeterministicRuleEngine()

    # Kerberoasting + DCSync trigger Layer-0 AnalystQueue alerts.
    for run_id, ev, exp_rule in [
        (
            "run-ad-kerberoast",
            _evtx_base(
                4769,
                TargetUserName="jdoe@CORP.INVALID",
                ServiceName="svc_api",
                TicketEncryptionType="0x17",
                Status="0x0",
                IpAddress="192.0.2.88",
            ),
            "RULE-AD-KERBEROASTING",
        ),
        (
            "run-ad-dcsync",
            _evtx_base(
                4662,
                SubjectUserName="attacker_user",
                SubjectDomainName="CORP",
                Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
            ),
            "RULE-AD-DCSYNC",
        ),
    ]:
        runner, _ = _build_runner(tmp_path / run_id, rule_engine=engine)
        res = runner.run([ev], run_id=run_id, proposal_mode="action")
        assert "rule_engine" in res["stage_order"]
        assert res["rule_engine"]["matched"] is True
        assert exp_rule in res["rule_engine"]["matched_rule_ids"]
        assert any(
            item["reason"].startswith("rule_engine_detected:")
            and exp_rule in item["reason"]
            for item in runner.analyst_queue.list_items()
        )

    # Benign AD batch produces 0 rule hits and executes cleanly.
    clean_runner, _ = _build_runner(tmp_path / "clean", rule_engine=engine)
    benign_res = clean_runner.run(
        [
            _evtx_base(4624, TargetUserName="jdoe", LogonType="3", IpAddress="192.0.2.9"),
            _evtx_base(
                4769,
                TargetUserName="jdoe",
                ServiceName="svc_web",
                TicketEncryptionType="0x12",
                Status="0x0",
            ),
        ],
        run_id="run-ad-benign",
        proposal_mode="action",
    )
    assert benign_res["status"] == "executed"
    assert benign_res["rule_engine"]["matched"] is False
    assert clean_runner.analyst_queue.list_items() == []

    # Default rule_engine=None remains 100% backward-compatible.
    def_runner, _ = _build_runner(tmp_path / "default", rule_engine=None)
    def_res = def_runner.run(
        [_evtx_base(4624, TargetUserName="jdoe", LogonType="3", IpAddress="192.0.2.9")],
        run_id="run-ad-default",
        proposal_mode="action",
    )
    assert def_res["status"] == "executed"
    assert "rule_engine" not in def_res
    assert "rule_engine" not in def_res["stage_order"]
