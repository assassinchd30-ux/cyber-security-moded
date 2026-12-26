"""Offline 0-CU tests for Step 8a (M17a): Linux auditd normalizer & SensorWatchdog.

Covers:
1. All 9 Linux auditd record types, hex proctitle/a0/a1 decoding, bounded truncation,
   invalid UTF-8 replacement, and SOCKADDR IPv4/IPv6/UNIX decoding (RFC 5737).
2. Multi-line `audit(ts:serial)` correlation into a single enriched OCSF v1.1.0 event.
3. Malformed, truncated, oversized, and adversarial lines handled fail-closed.
4. Registration & auto-detection in `telemetry.ocsf_normalizer` + reconciled stream.
5. SensorHeartbeatWatchdog: SENSOR_SILENT, VOLUME_ANOMALY_DROP (anti-poisoning),
   CLOCK_SKEW_OR_REPLAY (future/past skew & regression), critical vs non-critical,
   and T1/T2/T5 invariant preservation.
6. End-to-end OfflinePipelineRunner live wiring with `sensor_watchdog`.
"""

from __future__ import annotations

import sqlite3
import struct
from pathlib import Path
from typing import Any

import pytest

from defense_ops import (
    ALERT_CLOCK_SKEW_OR_REPLAY,
    ALERT_SENSOR_SILENT,
    ALERT_VOLUME_ANOMALY_DROP,
    OpsError,
    SensorHeartbeatWatchdog,
    WatchdogStatus,
)
from gateway.durable_gateway import DurableGateway, generate_ed25519_keypair
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
)
from telemetry import (
    AUDITD_EVENT_SOURCE,
    decode_auditd_hex,
    decode_auditd_saddr,
    normalize_auditd,
    normalize_auditd_lines,
    parse_auditd_line_safe,
)
from telemetry.ocsf_normalizer import (
    detect_source,
    normalize_record,
    normalize_stream_reconciled,
)


def _to_hex(text: str) -> str:
    return text.encode("utf-8").hex().upper()


def _ipv4_saddr_hex(ip: str, port: int) -> str:
    octets = bytes(int(p) for p in ip.split("."))
    return (struct.pack("<H", 2) + struct.pack(">H", port) + octets + b"\x00" * 8).hex()


def _ipv6_saddr_hex(ip: str, port: int) -> str:
    import ipaddress

    addr_bytes = ipaddress.IPv6Address(ip).packed
    return (
        struct.pack("<H", 10)
        + struct.pack(">H", port)
        + b"\x00" * 4
        + addr_bytes
        + b"\x00" * 4
    ).hex()


def _unix_saddr_hex(path: str) -> str:
    return (struct.pack("<H", 1) + path.encode("utf-8") + b"\x00").hex()


def _build_runner(
    tmp_path: Path,
    *,
    sensor_watchdog: SensorHeartbeatWatchdog | None = None,
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    gw = DurableGateway(tmp_path / "gw.sqlite")
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-1", c_pk)
    gw.register_approver(a1_pk, "alice")
    gw.register_approver(a2_pk, "bob")

    collector = CollectorCredentials("col-1", c_sk)
    approvers = (
        ApproverCredentials(a1_pk, "alice", a1_sk),
        ApproverCredentials(a2_pk, "bob", a2_sk),
    )
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=collector,
        approvers=approvers,
        sensor_watchdog=sensor_watchdog,
    )
    return runner, gw


# ---------------------------------------------------------------------------
# 1 & 2. Linux auditd decoding, all 9 record types, & multi-line correlation
# ---------------------------------------------------------------------------


def test_auditd_hex_decoding_bounds_utf8_replace_and_saddr() -> None:
    assert decode_auditd_hex(_to_hex("cat\x00/etc/shadow"), is_proctitle=True) == (
        "cat /etc/shadow"
    )
    # Invalid UTF-8 bytes decoded safely with replacement char, never crashing.
    bad_utf8 = decode_auditd_hex("FFFF6162")
    assert "\ufffd" in bad_utf8 and bad_utf8.endswith("ab")
    # Oversized hex truncated strictly to max_bytes before decoding.
    huge_hex = "41" * 10000
    assert len(decode_auditd_hex(huge_hex, max_bytes=32)) == 32
    # Odd-length hex and garbage safely handled without raising.
    assert decode_auditd_hex("616") == "a"
    assert decode_auditd_hex("not-hex!") == "not-hex!"

    v4 = decode_auditd_saddr(_ipv4_saddr_hex("198.51.100.42", 443))
    assert v4 == {"family": "AF_INET", "ip": "198.51.100.42", "port": 443}
    v6 = decode_auditd_saddr(_ipv6_saddr_hex("2001:db8::10", 8443))
    assert v6 == {"family": "AF_INET6", "ip": "2001:db8::10", "port": 8443}
    ux = decode_auditd_saddr(_unix_saddr_hex("/run/systemd/private"))
    assert ux == {"family": "AF_UNIX", "path": "/run/systemd/private"}
    assert decode_auditd_saddr("0200") == {}
    assert decode_auditd_saddr("zz") == {}


def test_auditd_multiline_correlation_and_all_9_record_types() -> None:
    saddr_hex = _ipv4_saddr_hex("198.51.100.55", 8443)
    ts = "1735171200.123"
    bundle = [
        (
            f"node=srv-lin-01.lab.invalid type=SYSCALL msg=audit({ts}:456): "
            "arch=c000003e syscall=59 success=yes exit=0 ppid=101 pid=202 "
            'auid=1000 uid=0 euid=0 comm="curl" exe="/usr/bin/curl" key="net_exec"'
        ),
        (
            f"node=srv-lin-01.lab.invalid type=EXECVE msg=audit({ts}:456): "
            f'argc=2 a0="/usr/bin/curl" a1={_to_hex("https://check.invalid/ok")}'
        ),
        (
            f"node=srv-lin-01.lab.invalid type=PROCTITLE msg=audit({ts}:456): "
            f'proctitle={_to_hex("/usr/bin/curl\x00https://check.invalid/ok")}'
        ),
        (
            f"node=srv-lin-01.lab.invalid type=PATH msg=audit({ts}:456): "
            'item=0 name="/usr/bin/" nametype=PARENT'
        ),
        (
            f"node=srv-lin-01.lab.invalid type=PATH msg=audit({ts}:456): "
            'item=1 name="/usr/bin/curl" nametype=NORMAL'
        ),
        (
            f"node=srv-lin-01.lab.invalid type=SOCKADDR msg=audit({ts}:456): "
            f"saddr={saddr_hex}"
        ),
        (
            "node=srv-lin-01.lab.invalid type=USER_AUTH msg=audit(1735171201.000:457): "
            "pid=300 uid=0 auid=1000 msg='op=PAM:authentication acct=\"alice\" "
            "exe=\"/usr/sbin/sshd\" hostname=ws-1.lab.invalid addr=192.0.2.15 "
            "terminal=ssh res=failed'"
        ),
        (
            "node=srv-lin-01.lab.invalid type=USER_CMD msg=audit(1735171202.000:458): "
            "pid=301 uid=1000 auid=1000 "
            f"msg='cwd=\"/home/alice\" cmd={_to_hex('systemctl status sshd')} "
            "terminal=pts/0 res=success'"
        ),
        (
            "node=srv-lin-01.lab.invalid type=SERVICE_START "
            "msg=audit(1735171203.000:459): pid=1 uid=0 auid=4294967295 "
            "msg='unit=auditd comm=\"systemd\" exe=\"/lib/systemd/systemd\" res=success'"
        ),
        (
            "node=srv-lin-01.lab.invalid type=SERVICE_STOP "
            "msg=audit(1735171204.000:460): pid=1 uid=0 auid=4294967295 "
            "msg='unit=cron comm=\"systemd\" exe=\"/lib/systemd/systemd\" res=success'"
        ),
    ]

    corr = normalize_auditd_lines(bundle)
    assert corr["reconciled"] is True
    assert corr["input_lines"] == 10
    assert corr["matched_lines"] == 10
    assert corr["dropped_count"] == 0
    assert len(corr["events"]) == 5

    exec_ev = corr["events"][0]
    assert exec_ev["ocsf_version"] == "1.1.0"
    assert exec_ev["raw_source"] == AUDITD_EVENT_SOURCE
    assert exec_ev["event_source"] == AUDITD_EVENT_SOURCE
    assert exec_ev["class_uid"] == 1007
    assert exec_ev["metadata"]["event_code"] == "auditd:SYSCALL"
    assert exec_ev["metadata"]["audit_serial"] == "456"
    assert exec_ev["metadata"]["correlated_types"] == [
        "SYSCALL",
        "EXECVE",
        "PROCTITLE",
        "PATH",
        "SOCKADDR",
    ]
    assert exec_ev["process"]["name"] == "/usr/bin/curl"
    assert exec_ev["process"]["pid"] == 202
    assert exec_ev["process"]["ppid"] == 101
    assert exec_ev["process"]["cmd_line"] == "/usr/bin/curl https://check.invalid/ok"
    assert exec_ev["actor"]["user"]["uid"] == 0
    assert exec_ev["actor"]["user"]["auid"] == 1000
    assert exec_ev["file"]["path"] == "/usr/bin/curl"
    assert exec_ev["dst_endpoint"] == {"ip": "198.51.100.55", "port": 8443}
    assert exec_ev["metadata"]["success"] == "success"
    assert exec_ev["metadata"]["exit_code"] == 0

    auth_ev = corr["events"][1]
    assert auth_ev["class_uid"] == 3002
    assert auth_ev["severity_id"] == 3
    assert auth_ev["actor"]["user"]["name"] == "alice"
    assert auth_ev["dst_endpoint"]["ip"] == "192.0.2.15"
    assert auth_ev["metadata"]["success"] == "failed"

    cmd_ev = corr["events"][2]
    assert cmd_ev["class_uid"] == 1007
    assert cmd_ev["process"]["cmd_line"] == "systemctl status sshd"

    start_ev, stop_ev = corr["events"][3], corr["events"][4]
    assert start_ev["activity_id"] == 1 and start_ev["metadata"]["unit"] == "auditd"
    assert stop_ev["activity_id"] == 2 and stop_ev["metadata"]["unit"] == "cron"


# ---------------------------------------------------------------------------
# 3 & 4. Malformed/adversarial lines & live ocsf_normalizer dispatch
# ---------------------------------------------------------------------------


def test_auditd_malformed_lines_and_ocsf_normalizer_dispatch() -> None:
    bad_inputs: list[Any] = [
        None,
        12345,
        "",
        "totally malformed log line",
        "type=SYSCALL msg=audit(1735171200.000:1):",  # truncated no fields
        "type=UNKNOWN_TYPE msg=audit(1735171200.000:2): pid=1",
        "type=SYSCALL msg=audit(9999999999999999999:3): pid=1",  # out-of-range epoch
        "A" * 70000,  # oversized
    ]
    for bad in bad_inputs:
        parsed = parse_auditd_line_safe(bad)
        assert parsed["ok"] is False and parsed["dropped"] is True

    valid_line = (
        "type=SYSCALL msg=audit(1735171200.500:777): syscall=59 success=yes "
        'exit=0 pid=400 ppid=1 uid=0 auid=1000 comm="id" exe="/usr/bin/id"'
    )
    corr = normalize_auditd_lines([*bad_inputs, valid_line])
    assert corr["input_lines"] == len(bad_inputs) + 1
    assert corr["matched_lines"] == 1
    assert corr["dropped_count"] == len(bad_inputs)
    assert corr["reconciled"] is True

    # Live dispatch via normalize_record (raw str, aliases, mapping, auto-detect).
    ev_str = normalize_record(valid_line, source="linux_auditd")
    ev_alias = normalize_record(valid_line, source="auditd")
    ev_auto_str = normalize_record(valid_line)
    ev_bundle = normalize_record({"lines": [valid_line]})
    assert ev_str["event_source"] == ev_alias["event_source"] == AUDITD_EVENT_SOURCE
    assert ev_auto_str["metadata"]["audit_serial"] == "777"
    assert ev_bundle["process"]["name"] == "/usr/bin/id"
    assert detect_source({"raw_line": valid_line}) == "linux_auditd"
    assert detect_source({"event_source": "auditd", "raw_line": valid_line}) == (
        "linux_auditd"
    )
    assert normalize_auditd({"raw_line": valid_line})["class_uid"] == 1007

    # Reconciled stream math remains exact with mixed valid + invalid auditd inputs.
    rec = normalize_stream_reconciled([valid_line, "bad auditd", 999], source="auditd")
    assert rec["input_count"] == 3
    assert rec["normalized_count"] == 1
    assert rec["rejected_count"] == 2
    assert rec["reconciled"] is True


# ---------------------------------------------------------------------------
# 5. SensorHeartbeatWatchdog (3 failure modes + anti-poisoning)
# ---------------------------------------------------------------------------


def test_sensor_watchdog_silent_volume_drop_and_clock_skew() -> None:
    base_ts = 1_735_171_200.0
    wd = SensorHeartbeatWatchdog(
        grace_multiplier=3.0,
        max_skew_s=30.0,
        regression_tolerance_s=2.0,
        volume_drop_ratio=0.15,
        min_volume_baseline_samples=4,
        min_baseline_mean_events=5.0,
    )
    wd.register_sensor(
        "auditd-01", sensor_type="linux_auditd", expected_interval_s=60.0, critical=True
    )
    wd.register_sensor(
        "zeek-opt", sensor_type="zeek", expected_interval_s=60.0, critical=False
    )

    # Establish healthy baseline of 50 events/beat on auditd-01.
    for i in range(4):
        ts = base_ts + i * 60.0
        assert wd.record_heartbeat("auditd-01", event_ts=ts, event_count=50, received_at=ts)[
            "accepted"
        ]
        assert wd.record_heartbeat("zeek-opt", event_ts=ts, event_count=10, received_at=ts)[
            "accepted"
        ]
    ok_status = wd.evaluate(now_ts=base_ts + 200.0)
    assert isinstance(ok_status, WatchdogStatus)
    assert ok_status.healthy is True
    assert ok_status.auto_containment_allowed is True
    assert ok_status.invariants_preserved == {
        "T1_kill_switch": True,
        "T2_ot_ics_safe_stop": True,
        "T5_cap_free_rollback": True,
    }

    # (b) VOLUME_ANOMALY_DROP (e.g., auditctl -D): repeated 0-event beats MUST NOT
    # poison baseline mean downward.
    for j in range(4, 10):
        ts = base_ts + j * 60.0
        wd.record_heartbeat("auditd-01", event_ts=ts, event_count=0, received_at=ts)
        wd.record_heartbeat("zeek-opt", event_ts=ts, event_count=10, received_at=ts)
    vol_status = wd.evaluate(now_ts=base_ts + 550.0)
    assert vol_status.healthy is False
    assert vol_status.auto_containment_allowed is False
    assert "auditd-01" in vol_status.blind_sensors
    assert any(a["alert_type"] == ALERT_VOLUME_ANOMALY_DROP for a in vol_status.alerts)

    # Volume recovers when normal count resumes.
    rec_ts = base_ts + 600.0
    wd.record_heartbeat("auditd-01", event_ts=rec_ts, event_count=50, received_at=rec_ts)
    assert wd.evaluate(now_ts=rec_ts + 5.0).auto_containment_allowed is True

    # (c) CLOCK_SKEW_OR_REPLAY: future skew & monotonic regression rejected without
    # advancing last_seen_ts.
    skew_res = wd.record_heartbeat(
        "auditd-01",
        event_ts=rec_ts + 120.0,
        event_count=50,
        received_at=rec_ts + 10.0,
    )
    assert skew_res["accepted"] is False
    assert skew_res["alert"]["alert_type"] == ALERT_CLOCK_SKEW_OR_REPLAY
    skew_status = wd.evaluate(now_ts=rec_ts + 10.0)
    assert skew_status.auto_containment_allowed is False
    assert any(a["alert_type"] == ALERT_CLOCK_SKEW_OR_REPLAY for a in skew_status.alerts)

    wd.acknowledge_sensor_alerts("auditd-01")
    replay_res = wd.record_heartbeat(
        "auditd-01",
        event_ts=rec_ts - 10.0,
        event_count=50,
        received_at=rec_ts + 15.0,
    )
    assert replay_res["accepted"] is False
    assert replay_res["alert"]["alert_type"] == ALERT_CLOCK_SKEW_OR_REPLAY
    assert wd.evaluate(now_ts=rec_ts + 15.0).auto_containment_allowed is False

    # (a) SENSOR_SILENT: non-critical silent keeps auto_containment_allowed=True;
    # critical silent forces auto_containment_allowed=False.
    wd.acknowledge_sensor_alerts("auditd-01")
    # Keep auditd-01 alive while zeek-opt goes silent (> 180s).
    alive_ts = base_ts + 900.0
    wd.record_heartbeat("auditd-01", event_ts=alive_ts, event_count=50, received_at=alive_ts)
    noncrit_status = wd.evaluate(now_ts=alive_ts + 10.0)
    assert noncrit_status.healthy is False
    assert noncrit_status.auto_containment_allowed is True
    assert noncrit_status.blind_sensors == ["zeek-opt"]
    assert any(a["alert_type"] == ALERT_SENSOR_SILENT for a in noncrit_status.alerts)

    crit_silent = wd.evaluate(now_ts=alive_ts + 181.0)
    assert crit_silent.auto_containment_allowed is False
    assert "auditd-01" in crit_silent.critical_blind_sensors

    with pytest.raises(OpsError, match="Unknown sensor_id"):
        wd.record_heartbeat("missing", event_ts=alive_ts)


# ---------------------------------------------------------------------------
# 6. End-to-end OfflinePipelineRunner live wiring
# ---------------------------------------------------------------------------


def test_e2e_offline_runner_auditd_and_sensor_watchdog_pause(tmp_path: Path) -> None:
    base_ts = 1_735_171_200
    wd = SensorHeartbeatWatchdog(grace_multiplier=3.0, max_skew_s=30.0)
    wd.register_sensor(
        "auditd-lin",
        sensor_type="auditd",
        expected_interval_s=60.0,
        critical=True,
        registered_at=float(base_ts),
    )
    runner, gw = _build_runner(tmp_path, sensor_watchdog=wd)

    auditd_bundle = {
        "lines": [
            (
                f"node=lin-01.lab.invalid type=SYSCALL msg=audit({base_ts + 10}.100:99): "
                'syscall=59 success=yes exit=0 pid=500 ppid=1 uid=0 auid=1000 '
                'comm="ls" exe="/bin/ls"'
            ),
            (
                f"node=lin-01.lab.invalid type=EXECVE msg=audit({base_ts + 10}.100:99): "
                f'argc=2 a0="/bin/ls" a1={_to_hex("/tmp")}'
            ),
        ]
    }
    ok_res = runner.run(
        [auditd_bundle],
        run_id="run-wd-ok",
        proposal_mode="action",
        now_ts=base_ts + 15,
    )
    assert ok_res["status"] == "executed"
    assert ok_res["sensor_watchdog"]["healthy"] is True
    assert ok_res["sensor_watchdog"]["auto_containment_allowed"] is True

    # Now register a second critical sensor that goes silent (>180s).
    wd.register_sensor(
        "sysmon-win",
        sensor_type="sysmon",
        expected_interval_s=60.0,
        critical=True,
        registered_at=float(base_ts - 300),
    )
    orig_propose = runner.adapter.propose

    def _force_isolate(ctx: dict[str, Any], *, proposal_mode: str = "auto") -> dict[str, Any]:
        out = orig_propose(ctx, proposal_mode=proposal_mode)
        out["proposal"] = {
            **out["proposal"],
            "defensive_action": "isolate-host",
            "target_id": "lin-01",
        }
        out["proposal_type"] = "action"
        out["critic"] = {"approved": True, "reason": "ok"}
        return out

    runner.adapter.propose = _force_isolate  # type: ignore[method-assign]
    paused = runner.run(
        [
            {
                "raw_line": (
                    "node=lin-01.lab.invalid type=SYSCALL "
                    f"msg=audit({base_ts + 25}.000:100): syscall=59 success=yes "
                    'exit=0 pid=501 ppid=1 uid=0 auid=1000 comm="id" exe="/usr/bin/id"'
                )
            }
        ],
        run_id="run-wd-paused",
        proposal_mode="action",
        now_ts=base_ts + 30,
    )
    assert paused["status"] == "paused_by_sensor_watchdog"
    assert paused["executed"] is False
    assert paused["gateway_order"] is None
    assert paused["audit_receipt"] is None
    assert "sensor_watchdog" in paused["stage_order"]
    assert paused["sensor_watchdog"]["auto_containment_allowed"] is False
    assert "sysmon-win" in paused["sensor_watchdog"]["blind_sensors"]
    assert paused["analyst_queue_entry"]["payload"]["guard"] == "sensor_watchdog"

    conn = sqlite3.connect(str(tmp_path / "gw.sqlite"))
    # Only the first healthy run created an order; the paused run created 0.
    assert conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 1
    conn.close()
    assert len(gw.get_audit_receipt_chain()) == 1
