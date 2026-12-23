"""Unit tests for telemetry normalization and DuckDB entity correlation."""

from __future__ import annotations

import json

import pytest

from telemetry.correlate_graph import build_entity_subgraph
from telemetry.ocsf_normalizer import detect_source, normalize_record

SYNTHETIC_SYSMON_PROCESS = {
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "EventID": 1,
    "UtcTime": "2026-12-01 10:00:00.000",
    "Computer": "lab-host-01.lab.invalid",
    "User": "LAB\\analyst",
    "Image": "/usr/bin/python3",
    "ProcessId": 4242,
    "CommandLine": "python3 healthcheck.py",
    "ParentImage": "/bin/bash",
    "ParentProcessId": 1001,
    "Hashes": "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
}

SYNTHETIC_SYSMON_NETWORK = {
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "EventID": 3,
    "UtcTime": "2026-12-01 10:01:00.000",
    "Computer": "lab-host-01.lab.invalid",
    "User": "LAB\\analyst",
    "Image": "/usr/bin/python3",
    "ProcessId": 4242,
    "Protocol": "tcp",
    "SourceIp": "192.0.2.10",
    "SourcePort": 51000,
    "DestinationIp": "198.51.100.25",
    "DestinationPort": 443,
}

SYNTHETIC_ZEEK_CONN = {
    "ts": 1796119290.5,  # 2026-12-01T10:01:30.500Z
    "uid": "CZkLab0001",
    "id.orig_h": "192.0.2.10",
    "id.orig_p": 51000,
    "id.resp_h": "198.51.100.25",
    "id.resp_p": 443,
    "proto": "tcp",
    "service": "ssl",
    "orig_bytes": 512,
    "resp_bytes": 2048,
}

SYNTHETIC_ZEEK_DNS = {
    "ts": 1796119230.0,  # 2026-12-01T10:00:30.000Z
    "uid": "CZkLab0002",
    "id.orig_h": "192.0.2.10",
    "id.orig_p": 53000,
    "id.resp_h": "203.0.113.53",
    "id.resp_p": 53,
    "proto": "udp",
    "query": "telemetry-check.example.invalid",
}

SYNTHETIC_SURICATA_ALERT = {
    "timestamp": "2026-12-01T10:02:00.000Z",
    "flow_id": 90001,
    "event_type": "alert",
    "src_ip": "192.0.2.10",
    "src_port": 51000,
    "dest_ip": "198.51.100.25",
    "dest_port": 443,
    "proto": "TCP",
    "alert": {
        "signature_id": 2100001,
        "signature": "LAB Synthetic TLS Policy Check",
        "category": "Lab Test Notification",
        "severity": 2,
    },
}

SYNTHETIC_OUT_OF_WINDOW_ALERT = {
    "timestamp": "2026-12-01T11:02:00.000Z",  # +3600s after alert above
    "flow_id": 90002,
    "event_type": "alert",
    "src_ip": "192.0.2.10",
    "src_port": 52000,
    "dest_ip": "203.0.113.99",
    "dest_port": 8443,
    "proto": "TCP",
    "alert": {
        "signature_id": 2100999,
        "signature": "LAB Unrelated Later Check",
        "category": "Lab Test Notification",
        "severity": 3,
    },
}


def test_detect_source_and_unknown_error() -> None:
    assert detect_source(SYNTHETIC_SYSMON_PROCESS) == "sysmon"
    assert detect_source(SYNTHETIC_ZEEK_CONN) == "zeek"
    assert detect_source(SYNTHETIC_SURICATA_ALERT) == "suricata"
    with pytest.raises(ValueError, match="Unable to detect"):
        detect_source({"foo": "bar"})


def test_sysmon_ocsf_normalization() -> None:
    proc_evt = normalize_record(SYNTHETIC_SYSMON_PROCESS)
    assert proc_evt["class_uid"] == 1007
    assert proc_evt["class_name"] == "Process Activity"
    assert proc_evt["device"]["hostname"] == "lab-host-01.lab.invalid"
    assert proc_evt["actor"]["user"]["name"] == "LAB\\analyst"
    assert proc_evt["process"]["pid"] == 4242
    assert proc_evt["process"]["file"]["hashes"][0]["algorithm"] == "SHA-256"

    net_evt = normalize_record(SYNTHETIC_SYSMON_NETWORK)
    assert net_evt["class_uid"] == 4001
    assert net_evt["src_endpoint"]["ip"] == "192.0.2.10"
    assert net_evt["dst_endpoint"]["ip"] == "198.51.100.25"
    assert net_evt["network"]["protocol"] == "tcp"


def test_zeek_and_suricata_ocsf_normalization() -> None:
    conn_evt = normalize_record(SYNTHETIC_ZEEK_CONN)
    assert conn_evt["class_uid"] == 4001
    assert conn_evt["network"]["bytes_out"] == 512
    assert conn_evt["network"]["bytes_in"] == 2048
    assert conn_evt["src_endpoint"]["ip"] == "192.0.2.10"

    dns_evt = normalize_record(SYNTHETIC_ZEEK_DNS)
    assert dns_evt["class_uid"] == 4003
    assert dns_evt["dst_endpoint"]["domain"] == "telemetry-check.example.invalid"

    alert_evt = normalize_record(SYNTHETIC_SURICATA_ALERT)
    assert alert_evt["class_uid"] == 2004
    assert alert_evt["class_name"] == "Detection Finding"
    assert alert_evt["severity_id"] == 3
    assert alert_evt["finding_info"]["uid"] == "2100001"


def test_duckdb_entity_subgraph_time_window_filtering() -> None:
    ocsf_events = [
        normalize_record(rec)
        for rec in (
            SYNTHETIC_SYSMON_PROCESS,
            SYNTHETIC_SYSMON_NETWORK,
            SYNTHETIC_ZEEK_DNS,
            SYNTHETIC_ZEEK_CONN,
            SYNTHETIC_SURICATA_ALERT,
            SYNTHETIC_OUT_OF_WINDOW_ALERT,
        )
    ]

    # Seed from the remote endpoint that only appears inside the initial 300s window.
    subgraph = build_entity_subgraph(
        ocsf_events,
        window_seconds=300,
        seed_entity="198.51.100.25",
        max_hops=2,
    )

    node_ids = {node["id"] for node in subgraph["nodes"]}
    assert "ip:198.51.100.25" in node_ids
    assert "ip:192.0.2.10" in node_ids
    assert "host:lab-host-01.lab.invalid" in node_ids
    assert "signature:2100001" in node_ids
    assert "domain:telemetry-check.example.invalid" in node_ids
    # Out-of-window alert (+3600s) must be excluded.
    assert "signature:2100999" not in node_ids
    assert "ip:203.0.113.99" not in node_ids

    assert subgraph["summary"]["event_count"] == 5
    assert subgraph["summary"]["node_count"] == len(subgraph["nodes"])
    assert subgraph["summary"]["edge_count"] == len(subgraph["edges"])
    assert subgraph["summary"]["temporal_link_count"] > 0
    for link in subgraph["temporal_links"]:
        assert link["delta_ms"] <= 300_000

    # Verify JSON round-trip and unseeded full correlation.
    roundtrip = json.loads(json.dumps(subgraph))
    assert roundtrip == subgraph

    unseeded = build_entity_subgraph(ocsf_events, window_seconds=300)
    assert unseeded["summary"]["event_count"] == 6
    unseeded_ids = {node["id"] for node in unseeded["nodes"]}
    assert "signature:2100999" in unseeded_ids
