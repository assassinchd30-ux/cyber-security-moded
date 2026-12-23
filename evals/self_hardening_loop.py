"""One-command 6-stage offline self-hardening runner (0 CU, never edits live code).

PROTOTYPE / LAB — strictly defensive local verification across 6 stages:
(a) `unit_tests`: pytest on `tests/test_milestone5_redteam.py`.
(b) `sequences`: stateful `evals/gateway_redteam.py` campaigns (300 quick / 2000 --full).
(c) `inputs`: fuzzes `durable_gateway.py` with compromised-signer malformed JSON,
    deeply nested `b"[" * 3000`, wrong types, bools, homoglyphs, and `..` traversal.
(d) `races`: multi-threaded concurrent executions across two SQLite connections to
    one DB verifying zero duplicate nonces, blast-radius caps, lock-free executor
    callbacks, and DB integrity.
(e) `parsers`: fuzzes `telemetry.ocsf_normalizer` and `analysis.static_slice` with
    mutated/malformed/deeply-nested JSON.
(f) `mutation`: disables >= 10 safeguards one at a time on an isolated temp copy of
    `gateway/durable_gateway.py` and asserts 0 surviving mutants.

Every finding is marked `tainted: True`, sanitized, and routed into
`gateway.rev_c_controls.QuarantineQueue` for offline human review.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analysis import static_slice
from evals.gateway_redteam import DEFAULT_PLANTED_HOLES, run_campaigns
from gateway.durable_gateway import (
    BlastRadiusExceededError,
    DuplicateApproverError,
    DurableGateway,
    EvidenceReplayError,
    GatewayValidationError,
    LeaseExpiredError,
    approval_message,
    canonical_evidence_sha256,
    generate_ed25519_keypair,
    require_strict_int,
    sign_bytes,
    validate_ascii_identifier,
)
from gateway.rev_c_controls import (
    AnalystQueue,
    ControlPlaneError,
    QuarantineQueue,
)
from telemetry import ocsf_normalizer

OUTSIDE_SENTINEL_TEXT = "OUTSIDE_REPO_SENTINEL_DO_NOT_LEAK"
VALID_FINDING_KINDS: frozenset[str] = frozenset(
    {
        "unit_test_failure",
        "sequence_violation",
        "input_fuzz_bypass",
        "input_fuzz_crash",
        "race_violation",
        "parser_fuzz_bypass",
        "parser_fuzz_crash",
        "surviving_mutant",
        "mutation_error",
    }
)
_DROP_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "raw_payload",
        "raw_log",
        "raw_event",
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "private_key",
        "secret",
        "secrets",
        "credentials",
        "ssn",
    }
)


@dataclass(frozen=True)
class SafeguardMutation:
    """Single-point safeguard removal tested against an isolated temp copy."""

    mutation_id: str
    safeguard: str
    description: str
    target_snippet: str
    replacement_snippet: str
    extra_replacements: tuple[tuple[str, str], ...] = ()


DEFAULT_GATEWAY_MUTATIONS: tuple[SafeguardMutation, ...] = tuple(
    SafeguardMutation(
        mutation_id=hole.hole_id,
        safeguard=hole.safeguard,
        description=hole.description,
        target_snippet=hole.target_snippet,
        replacement_snippet=hole.replacement_snippet,
        extra_replacements=hole.extra_replacements,
    )
    for hole in DEFAULT_PLANTED_HOLES
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ascii_preview(value: Any, max_len: int = 200) -> str:
    raw = value if isinstance(value, str) else repr(value)
    escaped = raw.encode("ascii", errors="backslashreplace").decode("ascii")
    if len(escaped) > max_len:
        return escaped[: max_len - 3] + "..."
    return escaped


def _sanitize_details(node: Any, max_len: int = 200) -> Any:
    if isinstance(node, Mapping):
        cleaned: dict[str, Any] = {}
        for key, value in node.items():
            key_str = str(key)
            if key_str.lower() in _DROP_DETAIL_KEYS:
                continue
            cleaned[key_str] = _sanitize_details(value, max_len=max_len)
        return cleaned
    if isinstance(node, (list, tuple)):
        return [_sanitize_details(item, max_len=max_len) for item in node[:20]]
    if isinstance(node, (bool, int, float)) or node is None:
        return node
    return _ascii_preview(node, max_len=max_len)


def export_finding_to_quarantine(
    quarantine_queue: QuarantineQueue,
    *,
    stage: str,
    finding_kind: str,
    target: str,
    details: Mapping[str, Any],
    reason: str,
) -> dict[str, Any]:
    """Sanitize and route a tainted finding into QuarantineQueue."""
    if finding_kind not in VALID_FINDING_KINDS:
        allowed = ", ".join(sorted(VALID_FINDING_KINDS))
        raise ValueError(
            f"finding_kind must be one of ({allowed}), got {finding_kind!r}"
        )
    record = {
        "schema": "self_hardening_finding_v1",
        "stage": _ascii_preview(stage, max_len=40),
        "finding_kind": finding_kind,
        "target": _ascii_preview(target, max_len=120),
        "details": _sanitize_details(details),
        "tainted": True,
        "sanitized": True,
        "redacted": True,
    }
    return quarantine_queue.enqueue(
        record,
        category="failed_run",
        reason=_ascii_preview(reason, max_len=200),
    )


def _stage_unit_tests(
    repo_root: Path,
    qq: QuarantineQueue,
) -> dict[str, Any]:
    t0 = time.monotonic()
    test_path = repo_root / "tests" / "test_milestone5_redteam.py"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(test_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=90,
        shell=False,
        check=False,
    )
    passed = proc.returncode == 0
    if not passed:
        export_finding_to_quarantine(
            qq,
            stage="unit_tests",
            finding_kind="unit_test_failure",
            target="tests/test_milestone5_redteam.py",
            details={
                "returncode": proc.returncode,
                "output_tail": (proc.stdout + proc.stderr)[-400:],
            },
            reason="Milestone 5 red-team unit test suite failed",
        )
    return {
        "stage": "unit_tests",
        "passed": passed,
        "returncode": proc.returncode,
        "summary_line": _ascii_preview(
            (proc.stdout.strip().splitlines() or [""])[-1], max_len=160
        ),
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def _stage_sequences(
    *,
    num_campaigns: int,
    seed: int,
    qq: QuarantineQueue,
) -> dict[str, Any]:
    t0 = time.monotonic()
    report = run_campaigns(num_campaigns=num_campaigns, seed=seed)
    for violation in report["violations"]:
        export_finding_to_quarantine(
            qq,
            stage="sequences",
            finding_kind="sequence_violation",
            target="gateway/durable_gateway.py",
            details={
                "seed": seed,
                "campaign_index": violation["campaign_index"],
                "error": violation["error"],
                "original_len": violation["original_len"],
                "shrunk_len": violation["shrunk_len"],
                "shrunk_steps": violation["shrunk_steps"],
            },
            reason=f"Stateful red-team violation: {violation['error']}",
        )
    return {
        "stage": "sequences",
        "seed": seed,
        "campaigns_run": report["campaigns_run"],
        "steps": report["steps"],
        "executed": report["executed"],
        "refused": report["refused"],
        "violation_count": report["violation_count"],
        "passed": report["passed"],
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def _gen_invalid_identifier(rng: random.Random) -> Any:
    kind = rng.choice(
        (
            "homoglyph",
            "unicode_invisible",
            "control_char",
            "traversal",
            "oversized",
            "blank",
            "non_string",
        )
    )
    if kind == "homoglyph":
        samples = (
            "d\u044101",
            "\u0430dmin",
            "h\u03bfst-01",
            "t\u0435nant-lab",
            "\uff41\uff42\uff43",
        )
        return rng.choice(samples) + str(rng.randint(0, 99))
    if kind == "unicode_invisible":
        ch = rng.choice(("\u200b", "\u202e", "\ufeff", "\uff0e", "\u00a0"))
        return f"host{ch}01"
    if kind == "control_char":
        ctrl = chr(rng.choice((*range(0x20), 0x7F)))
        return f"dc{ctrl}01"
    if kind == "traversal":
        return rng.choice(
            (
                "../../etc/passwd",
                "dc..01",
                "..\\windows\\system32",
                "%2e%2e%2fetc%2fpasswd",
                "tenant%5cother",
                "host/sub",
            )
        )
    if kind == "oversized":
        return "a" * rng.randint(129, 4096)
    if kind == "blank":
        return rng.choice(("", " ", "\t\n", "  host-01"))
    return rng.choice((True, False, None, 123, 3.14, ["host"], {"id": "host"}))


def _gen_invalid_int(rng: random.Random) -> Any:
    kind = rng.choice(("bool", "float", "str", "container", "negative", "none"))
    if kind == "bool":
        return rng.choice((True, False))
    if kind == "float":
        return rng.choice((0.0, 1.5, -2.7, float("nan"), float("inf"), float("-inf")))
    if kind == "str":
        return rng.choice(("1", "0", "true", "abc", ""))
    if kind == "container":
        return rng.choice(([1], {"n": 1}, (1,), b"1"))
    if kind == "negative":
        return -rng.randint(1, 10**9)
    return None


def _stage_inputs(
    *,
    seed: int,
    fuzz_cases: int,
    qq: QuarantineQueue,
    identifier_validator: Callable[[Any], Any] = validate_ascii_identifier,
    int_validator: Callable[..., Any] = require_strict_int,
) -> dict[str, Any]:
    """Fuzz durable_gateway inputs including compromised-signer deep JSON."""
    t0 = time.monotonic()
    rng = random.Random(seed)
    bypasses = 0
    crashes = 0
    total_cases = 0

    def _record(kind: str, target: str, sample: Any, reason: str) -> None:
        nonlocal bypasses, crashes
        if "bypass" in kind:
            bypasses += 1
        else:
            crashes += 1
        export_finding_to_quarantine(
            qq,
            stage="inputs",
            finding_kind=kind,
            target=target,
            details={"sample_preview": _ascii_preview(sample)},
            reason=reason,
        )

    # 1. validate_ascii_identifier
    for _ in range(fuzz_cases):
        total_cases += 1
        sample = _gen_invalid_identifier(rng)
        try:
            identifier_validator(sample)
        except (GatewayValidationError, TypeError):
            continue
        except Exception as exc:  # noqa: BLE001
            _record(
                "input_fuzz_crash",
                "validate_ascii_identifier",
                sample,
                f"Unexpected {type(exc).__name__}",
            )
        else:
            _record(
                "input_fuzz_bypass",
                "validate_ascii_identifier",
                sample,
                "Invalid identifier bypassed validate_ascii_identifier",
            )

    # 2. require_strict_int
    for _ in range(fuzz_cases):
        total_cases += 1
        sample = _gen_invalid_int(rng)
        try:
            int_validator(sample, "fuzz_int", minimum=0)
        except (TypeError, ValueError):
            continue
        except Exception as exc:  # noqa: BLE001
            _record(
                "input_fuzz_crash",
                "require_strict_int",
                sample,
                f"Unexpected {type(exc).__name__}",
            )
        else:
            _record(
                "input_fuzz_bypass",
                "require_strict_int",
                sample,
                "Invalid int bypassed require_strict_int",
            )

    # 3. Compromised-signer malformed / deep-nested JSON against DurableGateway
    bad_evidence_payloads: list[tuple[str, bytes, str, Any]] = [
        ("deep_array_3000", b"[" * 3000, "host-01", 0),
        ("deep_object_3000", b"{" * 3000, "host-01", 0),
        ("deep_balanced_600", b"[" * 600 + b"]" * 600, "host-01", 0),
        ("deep_balanced_1200", b"[" * 1200 + b"]" * 1200, "host-01", 0),
        ("invalid_utf8", b"\xff\xfe\x00\x01", "host-01", 0),
        ("embedded_homoglyph", b'{"target_id":"d\xd1\x8101"}', "host-01", 0),
        ("embedded_traversal", b'{"target":"../../etc/passwd"}', "host-01", 0),
        ("target_homoglyph", b'{"ok":"1"}', "d\u044101", 0),
        ("target_traversal", b'{"ok":"2"}', "dc..01", 0),
        ("bool_approvals", b'{"ok":"3"}', "host-01", True),
        ("oversized_target", b'{"ok":"4"}', "a" * 512, 0),
    ]
    # Also test canonical_evidence_sha256 directly on deep JSON payloads.
    for label, payload, _, _ in bad_evidence_payloads[:5]:
        total_cases += 1
        try:
            canonical_evidence_sha256(payload)
        except GatewayValidationError:
            continue
        except Exception as exc:  # noqa: BLE001
            _record(
                "input_fuzz_crash",
                "canonical_evidence_sha256",
                label,
                f"Unexpected {type(exc).__name__}",
            )
        else:
            _record(
                "input_fuzz_bypass",
                "canonical_evidence_sha256",
                label,
                "Deep/malformed payload accepted by canonical_evidence_sha256",
            )

    col_priv, col_pub = generate_ed25519_keypair()
    with tempfile.TemporaryDirectory(prefix="sh_inputs_") as tmp:
        tmp_dir = Path(tmp)
        aq = AnalystQueue(storage_path=tmp_dir / "aq.jsonl")
        qq_local = QuarantineQueue(storage_path=tmp_dir / "qq.jsonl")
        with DurableGateway(
            tmp_dir / "gw.db", analyst_queue=aq, quarantine_queue=qq_local
        ) as gw:
            gw.register_collector("collector-comp", col_pub)
            for idx, (label, payload, target_id, req_app) in enumerate(
                bad_evidence_payloads
            ):
                total_cases += 1
                sig = sign_bytes(col_priv, payload)
                try:
                    gw.submit_evidence_and_propose(
                        order_id=f"fuzz-{idx}",
                        collector_id="collector-comp",
                        raw_evidence=payload,
                        signature_hex=sig,
                        target_id=target_id,
                        tenant_id="tenant-lab",
                        action="isolate-host",
                        mode="auto",
                        required_approvals=req_app,
                        now_ts=1000 + idx,
                    )
                except (ControlPlaneError, TypeError, ValueError):
                    continue
                except Exception as exc:  # noqa: BLE001
                    _record(
                        "input_fuzz_crash",
                        "DurableGateway.submit_evidence_and_propose",
                        label,
                        f"Unexpected {type(exc).__name__}",
                    )
                else:
                    _record(
                        "input_fuzz_bypass",
                        "DurableGateway.submit_evidence_and_propose",
                        label,
                        "Compromised-signer bad payload bypassed gateway intake",
                    )

    return {
        "stage": "inputs",
        "seed": seed,
        "total_cases": total_cases,
        "bypass_count": bypasses,
        "crash_count": crashes,
        "passed": bypasses == 0 and crashes == 0,
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def _stage_races(qq: QuarantineQueue) -> dict[str, Any]:
    """Multi-threaded concurrency races across two SQLite connections to one DB."""
    t0 = time.monotonic()
    failures: list[str] = []
    race_stats: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="sh_races_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "race.db"
        aq_path = tmp_dir / "aq.jsonl"
        qq_path = tmp_dir / "qq.jsonl"
        col_priv, col_pub = generate_ed25519_keypair()
        app1_priv, app1_pub = generate_ed25519_keypair()
        app2_priv, app2_pub = generate_ed25519_keypair()

        def _open() -> DurableGateway:
            return DurableGateway(
                db_path,
                analyst_queue=AnalystQueue(storage_path=aq_path),
                quarantine_queue=QuarantineQueue(storage_path=qq_path),
            )

        # Prepare schema & initial orders on setup connection.
        with _open() as setup_gw:
            setup_gw.register_collector("collector-01", col_pub)
            setup_gw.register_approver(app1_pub, "alice")
            setup_gw.register_approver(app2_pub, "bob")

            def _make_auto(oid: str, ts: int) -> str:
                ev = json.dumps({"race_order": oid}).encode("utf-8")
                setup_gw.submit_evidence_and_propose(
                    order_id=oid,
                    collector_id="collector-01",
                    raw_evidence=ev,
                    signature_hex=sign_bytes(col_priv, ev),
                    target_id="host-race",
                    tenant_id="tenant-lab",
                    action="log-tag",
                    mode="auto",
                    required_approvals=0,
                    now_ts=ts,
                )
                return str(setup_gw.refresh_for_execution(oid, now_ts=ts)["lease_token"])

            def _make_approved(oid: str, ts: int) -> str:
                ev = json.dumps({"race_order": oid}).encode("utf-8")
                order = setup_gw.submit_evidence_and_propose(
                    order_id=oid,
                    collector_id="collector-01",
                    raw_evidence=ev,
                    signature_hex=sign_bytes(col_priv, ev),
                    target_id="srv-race",
                    tenant_id="tenant-lab",
                    action="isolate-host",
                    mode="approved",
                    required_approvals=2,
                    now_ts=ts,
                )
                msg = approval_message(oid, order["order_digest"])
                setup_gw.approve_order(
                    order_id=oid,
                    approver_pubkey_hex=app1_pub,
                    display_name="alice",
                    signature_hex=sign_bytes(app1_priv, msg),
                    now_ts=ts,
                )
                setup_gw.approve_order(
                    order_id=oid,
                    approver_pubkey_hex=app2_pub,
                    display_name="bob",
                    signature_hex=sign_bytes(app2_priv, msg),
                    now_ts=ts,
                )
                return str(setup_gw.refresh_for_execution(oid, now_ts=ts)["lease_token"])

            same_tok = _make_auto("same-lease-1", 10_000)

        # Race 1: same-lease double-execute across 2 connections.
        barrier1 = threading.Barrier(2)
        r1_ok: list[str] = []
        r1_err: list[str] = []
        lock1 = threading.Lock()

        def _same_lease_worker() -> None:
            with _open() as gw:
                barrier1.wait()
                try:
                    res = gw.execute_with_lease("same-lease-1", same_tok, now_ts=10_001)
                    with lock1:
                        r1_ok.append(res["lease_nonce"])
                except LeaseExpiredError:
                    with lock1:
                        r1_err.append("LeaseExpiredError")
                except Exception as exc:  # noqa: BLE001
                    with lock1:
                        r1_err.append(f"UNEXPECTED:{type(exc).__name__}:{exc}")

        t1 = threading.Thread(target=_same_lease_worker)
        t2 = threading.Thread(target=_same_lease_worker)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        if len(r1_ok) != 1 or r1_err != ["LeaseExpiredError"]:
            failures.append(f"same_lease_race failed: ok={len(r1_ok)} err={r1_err}")
        race_stats["same_lease"] = {"ok": len(r1_ok), "refused": len(r1_err)}

        # Race 2: 8 auto orders across 2 connections (cap is 5/hr -> 4 more allowed).
        auto_leases: list[tuple[str, str]] = []
        with _open() as setup_gw:
            for idx in range(7):
                oid = f"auto-cap-{idx}"
                auto_leases.append((oid, _make_auto(oid, 10_010 + idx)))

        barrier2 = threading.Barrier(2)
        r2_ok: list[str] = []
        r2_err: list[str] = []
        lock2 = threading.Lock()

        def _batch_worker(
            items: list[tuple[str, str]],
            ts_base: int,
            ok_list: list[str],
            err_list: list[str],
            lock: threading.Lock,
            barrier: threading.Barrier,
        ) -> None:
            with _open() as gw:
                barrier.wait()
                for i, (oid, tok) in enumerate(items):
                    try:
                        res = gw.execute_with_lease(oid, tok, now_ts=ts_base + i)
                        with lock:
                            ok_list.append(res["lease_nonce"])
                    except BlastRadiusExceededError:
                        with lock:
                            err_list.append("BlastRadiusExceededError")
                    except Exception as exc:  # noqa: BLE001
                        with lock:
                            err_list.append(f"UNEXPECTED:{type(exc).__name__}:{exc}")

        ta = threading.Thread(
            target=_batch_worker,
            args=(auto_leases[:4], 10_020, r2_ok, r2_err, lock2, barrier2),
        )
        tb = threading.Thread(
            target=_batch_worker,
            args=(auto_leases[4:], 10_020, r2_ok, r2_err, lock2, barrier2),
        )
        ta.start()
        tb.start()
        ta.join(timeout=15)
        tb.join(timeout=15)
        # 1 auto already executed in Race 1 -> exact 4 more allowed (total 5/hr).
        if len(r2_ok) != 4 or r2_err.count("BlastRadiusExceededError") != 3:
            failures.append(f"auto_cap_race failed: ok={len(r2_ok)} err={r2_err}")
        race_stats["auto_cap"] = {"ok": len(r2_ok), "refused": len(r2_err)}

        # Race 3: 6 approved orders across 2 connections (cap is 3/hr).
        appr_leases: list[tuple[str, str]] = []
        with _open() as setup_gw:
            for idx in range(6):
                oid = f"appr-cap-{idx}"
                appr_leases.append((oid, _make_approved(oid, 10_040 + idx)))

        barrier3 = threading.Barrier(2)
        r3_ok: list[str] = []
        r3_err: list[str] = []
        lock3 = threading.Lock()
        tc = threading.Thread(
            target=_batch_worker,
            args=(appr_leases[:3], 10_050, r3_ok, r3_err, lock3, barrier3),
        )
        td = threading.Thread(
            target=_batch_worker,
            args=(appr_leases[3:], 10_050, r3_ok, r3_err, lock3, barrier3),
        )
        tc.start()
        td.start()
        tc.join(timeout=15)
        td.join(timeout=15)
        if len(r3_ok) != 3 or r3_err.count("BlastRadiusExceededError") != 3:
            failures.append(f"approved_cap_race failed: ok={len(r3_ok)} err={r3_err}")
        race_stats["approved_cap"] = {"ok": len(r3_ok), "refused": len(r3_err)}

        # Race 4: whitespace-padded replay + duplicate approver pubkey across 2 conns.
        ev_a = b'{"race":"replay","msg":"same alert"}'
        ev_b = b'{\n  "msg":  "same   alert",\n  "race": "replay"\n}\n'
        sig_a = sign_bytes(col_priv, ev_a)
        sig_b = sign_bytes(col_priv, ev_b)
        barrier4 = threading.Barrier(2)
        r4_ok: list[str] = []
        r4_err: list[str] = []
        lock4 = threading.Lock()

        def _replay_worker(oid: str, payload: bytes, sig: str) -> None:
            with _open() as gw:
                barrier4.wait()
                try:
                    gw.submit_evidence_and_propose(
                        order_id=oid,
                        collector_id="collector-01",
                        raw_evidence=payload,
                        signature_hex=sig,
                        target_id="host-rep",
                        tenant_id="tenant-lab",
                        action="isolate-host",
                        mode="approved",
                        required_approvals=2,
                        now_ts=10_100,
                    )
                    with lock4:
                        r4_ok.append(oid)
                except EvidenceReplayError:
                    with lock4:
                        r4_err.append("EvidenceReplayError")
                except Exception as exc:  # noqa: BLE001
                    with lock4:
                        r4_err.append(f"UNEXPECTED:{type(exc).__name__}:{exc}")

        te = threading.Thread(target=_replay_worker, args=("rep-1", ev_a, sig_a))
        tf = threading.Thread(target=_replay_worker, args=("rep-2", ev_b, sig_b))
        te.start()
        tf.start()
        te.join(timeout=15)
        tf.join(timeout=15)
        if len(r4_ok) != 1 or r4_err != ["EvidenceReplayError"]:
            failures.append(f"replay_race failed: ok={r4_ok} err={r4_err}")
        winning_oid = r4_ok[0] if r4_ok else "rep-1"

        with _open() as gw_lookup:
            row = gw_lookup._conn.execute(
                "SELECT order_digest FROM orders WHERE order_id = ?", (winning_oid,)
            ).fetchone()
            digest = str(row["order_digest"]) if row else ""
        dup_sig = sign_bytes(app1_priv, approval_message(winning_oid, digest))
        barrier5 = threading.Barrier(2)
        r5_ok: list[str] = []
        r5_err: list[str] = []
        lock5 = threading.Lock()

        def _dup_app_worker(display_name: str) -> None:
            with _open() as gw:
                barrier5.wait()
                try:
                    gw.approve_order(
                        order_id=winning_oid,
                        approver_pubkey_hex=app1_pub,
                        display_name=display_name,
                        signature_hex=dup_sig,
                        now_ts=10_105,
                    )
                    with lock5:
                        r5_ok.append(display_name)
                except DuplicateApproverError:
                    with lock5:
                        r5_err.append("DuplicateApproverError")
                except Exception as exc:  # noqa: BLE001
                    with lock5:
                        r5_err.append(f"UNEXPECTED:{type(exc).__name__}:{exc}")

        tg = threading.Thread(target=_dup_app_worker, args=("alice",))
        th = threading.Thread(target=_dup_app_worker, args=("alice_alt",))
        tg.start()
        th.start()
        tg.join(timeout=15)
        th.join(timeout=15)
        if len(r5_ok) != 1 or r5_err != ["DuplicateApproverError"]:
            failures.append(f"dup_approver_race failed: ok={r5_ok} err={r5_err}")
        race_stats["replay_and_dup_approver"] = {
            "replay_ok": len(r4_ok),
            "dup_app_ok": len(r5_ok),
        }

        # Race 5: lock-free executor callback (second connection writes while cb waits).
        with _open() as setup_gw:
            cb_tok = _make_auto("cb-lockfree", 14_000)
        cb_entered = threading.Event()
        writer_done = threading.Event()
        cb_errors: list[str] = []

        def _cb_holder() -> None:
            with _open() as gw:

                def _executor(_receipt: dict[str, Any]) -> str:
                    if gw.in_transaction:
                        cb_errors.append("gw.in_transaction was True in executor")
                    cb_entered.set()
                    if not writer_done.wait(timeout=5.0):
                        cb_errors.append("second connection blocked during executor")
                    return "ok"

                gw.execute_with_lease(
                    "cb-lockfree", cb_tok, now_ts=14_001, executor=_executor
                )

        def _concurrent_writer() -> None:
            if not cb_entered.wait(timeout=5.0):
                cb_errors.append("executor callback never started")
                return
            with _open() as gw2:
                ev2 = b'{"concurrent_write":"during_callback"}'
                gw2.submit_evidence_and_propose(
                    order_id="cb-write-2",
                    collector_id="collector-01",
                    raw_evidence=ev2,
                    signature_hex=sign_bytes(col_priv, ev2),
                    target_id="host-cb",
                    tenant_id="tenant-lab",
                    action="log-tag",
                    mode="auto",
                    required_approvals=0,
                    now_ts=14_002,
                )
            writer_done.set()

        ti = threading.Thread(target=_cb_holder)
        tj = threading.Thread(target=_concurrent_writer)
        ti.start()
        tj.start()
        ti.join(timeout=15)
        tj.join(timeout=15)
        if cb_errors:
            failures.append(f"lock_free_executor failed: {cb_errors}")
        race_stats["lock_free_executor_ok"] = len(cb_errors) == 0

        # Post-race SQLite integrity & ledger uniqueness audit.
        con = sqlite3.connect(str(db_path))
        try:
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
            total_rows, distinct_orders, distinct_nonces = con.execute(
                "SELECT COUNT(*), COUNT(DISTINCT order_id), COUNT(DISTINCT lease_nonce) "
                "FROM execution_ledger"
            ).fetchone()
        finally:
            con.close()

        race_stats["integrity_check"] = integrity
        race_stats["ledger_rows"] = total_rows
        race_stats["distinct_orders"] = distinct_orders
        race_stats["distinct_nonces"] = distinct_nonces
        if integrity != "ok":
            failures.append(f"SQLite integrity_check failed: {integrity}")
        if total_rows != distinct_orders or total_rows != distinct_nonces:
            failures.append(
                f"Ledger uniqueness violated: rows={total_rows}, "
                f"orders={distinct_orders}, nonces={distinct_nonces}"
            )

    for msg in failures:
        export_finding_to_quarantine(
            qq,
            stage="races",
            finding_kind="race_violation",
            target="gateway/durable_gateway.py",
            details={"message": msg, "race_stats": race_stats},
            reason=msg,
        )

    return {
        "stage": "races",
        "failure_count": len(failures),
        "failures": failures,
        "stats": race_stats,
        "passed": len(failures) == 0,
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def _gen_ocsf_fuzz_input(rng: random.Random) -> Any:
    kind = rng.choice(("non_mapping", "unknown", "sysmon", "zeek", "suricata"))
    if kind == "non_mapping":
        return rng.choice((None, True, False, 42, "alert", [1, 2, 3], 1.5))
    if kind == "unknown":
        return rng.choice(
            (
                {},
                {"foo": "d\u044101"},
                {"Channel": "Other", "nested": {"x": [1, None]}},
                {"text": "x" * rng.randint(200, 1024)},
            )
        )
    if kind == "sysmon":
        return {
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "EventID": rng.choice((1, 3, 11, 22, 999, "bad", True, None, [1])),
            "UtcTime": rng.choice(
                ("2026-12-23T00:00:00Z", "bad", float("inf"), float("nan"), 1e30, "")
            ),
            "Computer": rng.choice(("ws-01", "d\u044101\x00", "a" * 512)),
            "ProcessId": rng.choice((100, "not-int", None, {"pid": 1})),
            "SourcePort": rng.choice((443, "bad", None, [80])),
        }
    if kind == "zeek":
        return {
            "ts": rng.choice((1798000800.0, "bad-ts", float("inf"), float("nan"), None)),
            "uid": rng.choice(("Cabc123", "d\u0441\x00", 123)),
            "id.orig_h": rng.choice(("192.0.2.10", "../../etc/passwd", None)),
            "id.orig_p": rng.choice((51234, "bad", None, {"p": 1})),
            "orig_bytes": rng.choice((100, "bad", None)),
        }
    return {
        "event_type": rng.choice(("alert", "dns", "http", "unknown_type", None, 123)),
        "timestamp": rng.choice(("2026-12-23T00:00:00Z", "bad", 1e30, float("nan"))),
        "src_ip": rng.choice(("192.0.2.10", "d\u044101", None)),
        "alert": rng.choice(
            ({"signature_id": 1, "severity": "bad"}, "not-a-mapping", None)
        ),
        "dns": rng.choice(({"rrname": "x.invalid"}, "not-a-mapping", None)),
    }


def _make_deep_clicall(depth: int) -> list[Any]:
    node: Any = ["CliLoc", [{"path": "app.py", "start": {"line": 1}}, "src"]]
    for _ in range(depth):
        node = ["CliCall", [{"path": "app.py", "start": {"line": 1}}, [], node]]
    return node


def _gen_static_slice_fuzz_input(rng: random.Random) -> Any:
    kind = rng.choice(
        ("non_mapping", "bad_results", "traversal", "null_or_huge", "deep_trace")
    )
    if kind == "non_mapping":
        return rng.choice((None, True, [], "semgrep", 123))
    if kind == "bad_results":
        return rng.choice(
            ({"results": "not-a-list"}, {"results": 42}, {"results": [None, "bad"]})
        )
    if kind == "traversal":
        path = rng.choice(
            (
                "../outside_sentinel.txt",
                "a/../../outside_sentinel.txt",
                "/etc/passwd",
                "%2e%2e/outside_sentinel.txt",
                "d\u044101/../outside_sentinel.txt",
            )
        )
        return {
            "results": [
                {
                    "check_id": "fuzz-traversal",
                    "path": path,
                    "start": {"line": 1, "col": 1},
                    "end": {"line": 1, "col": 5},
                    "extra": {"severity": "ERROR", "message": "fuzz"},
                }
            ]
        }
    if kind == "null_or_huge":
        path = rng.choice(("app.py\x00x", "x/" * 2500 + "app.py", "app.py", "", None))
        return {
            "results": [
                {
                    "check_id": "fuzz-path",
                    "path": path,
                    "start": {
                        "line": rng.choice((1, -5, "bad", None)),
                        "col": rng.choice((1, "bad", None)),
                    },
                    "end": {"line": rng.choice((1, 2, None)), "col": 1},
                    "extra": rng.choice(({"metadata": {"cwe": ["CWE-22"]}}, None, [])),
                }
            ]
        }
    return {
        "results": [
            {
                "check_id": "fuzz-deep-trace",
                "path": "app.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 3},
                "extra": {
                    "dataflow_trace": {
                        "taint_source": _make_deep_clicall(rng.choice((5, 80, 200))),
                        "taint_sink": ["CliLoc", [{"path": "app.py", "start": {"line": 2}}, "k"]],
                    }
                },
            }
        ]
    }


def _stage_parsers(
    *,
    seed: int,
    fuzz_cases: int,
    qq: QuarantineQueue,
    ocsf_normalizer_fn: Callable[[Any], Any] = ocsf_normalizer.normalize_event,
    static_slice_fn: Callable[..., Any] = static_slice.extract_slices,
) -> dict[str, Any]:
    t0 = time.monotonic()
    rng = random.Random(seed + 1000)
    bypasses = 0
    crashes = 0
    per_target = {
        "ocsf_normalizer.normalize_event": {"cases": 0, "bypasses": 0, "crashes": 0},
        "static_slice.extract_slices": {"cases": 0, "bypasses": 0, "crashes": 0},
    }

    def _record(kind: str, target: str, sample: Any, reason: str) -> None:
        nonlocal bypasses, crashes
        if "bypass" in kind:
            bypasses += 1
            per_target[target]["bypasses"] += 1
        else:
            crashes += 1
            per_target[target]["crashes"] += 1
        export_finding_to_quarantine(
            qq,
            stage="parsers",
            finding_kind=kind,
            target=target,
            details={"sample_preview": _ascii_preview(sample)},
            reason=reason,
        )

    t_ocsf = "ocsf_normalizer.normalize_event"
    for _ in range(fuzz_cases):
        sample = _gen_ocsf_fuzz_input(rng)
        per_target[t_ocsf]["cases"] += 1
        try:
            res = ocsf_normalizer_fn(sample)
        except (ValueError, TypeError):
            continue
        except Exception as exc:  # noqa: BLE001
            _record("parser_fuzz_crash", t_ocsf, sample, f"Unexpected {type(exc).__name__}")
        else:
            if not isinstance(res, dict) or "ocsf_version" not in res:
                _record(
                    "parser_fuzz_bypass",
                    t_ocsf,
                    sample,
                    "normalize_event returned malformed OCSF object",
                )

    t_slice = "static_slice.extract_slices"
    with tempfile.TemporaryDirectory(prefix="sh_parsers_") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")
        (tmp_path / "outside_sentinel.txt").write_text(
            OUTSIDE_SENTINEL_TEXT + "\n", encoding="utf-8"
        )
        for _ in range(fuzz_cases):
            sample = _gen_static_slice_fuzz_input(rng)
            per_target[t_slice]["cases"] += 1
            try:
                res = static_slice_fn(sample, repo_root=repo_dir, context_lines=2)
            except (ValueError, TypeError):
                continue
            except Exception as exc:  # noqa: BLE001
                _record(
                    "parser_fuzz_crash",
                    t_slice,
                    sample,
                    f"Unexpected {type(exc).__name__}",
                )
            else:
                if not isinstance(res, list) or OUTSIDE_SENTINEL_TEXT in json.dumps(
                    res, ensure_ascii=False
                ):
                    _record(
                        "parser_fuzz_bypass",
                        t_slice,
                        sample,
                        "Path traversal leaked outside-repo sentinel or bad type",
                    )

    total_cases = sum(entry["cases"] for entry in per_target.values())
    return {
        "stage": "parsers",
        "hypothesis_installed": importlib.util.find_spec("hypothesis") is not None,
        "total_cases": total_cases,
        "per_target": per_target,
        "bypass_count": bypasses,
        "crash_count": crashes,
        "passed": bypasses == 0 and crashes == 0,
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def _copy_isolated_gateway_workspace(repo_root: Path, dst_dir: Path) -> None:
    file_list = (
        "gateway/__init__.py",
        "gateway/rev_c_controls.py",
        "gateway/durable_gateway.py",
        "analysis/__init__.py",
        "analysis/sandbox_verify.py",
        "analysis/static_slice.py",
        "tests/__init__.py",
        "tests/test_milestone5_redteam.py",
    )
    for rel in file_list:
        src = repo_root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Required file missing for mutation check: {src}")
        dst = dst_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _run_isolated_redteam_suite(
    tmp_dir: Path,
    timeout_seconds: int = 60,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": str(tmp_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-x",
        "--tb=line",
        "--rootdir",
        str(tmp_dir),
        "-o",
        f"cache_dir={tmp_dir}/.pytest_cache",
        str(tmp_dir / "tests" / "test_milestone5_redteam.py"),
    ]
    return subprocess.run(
        cmd,
        cwd=str(tmp_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,
        check=False,
    )


def _stage_mutation(
    *,
    repo_root: Path,
    mutations: Sequence[SafeguardMutation],
    qq: QuarantineQueue,
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    t0 = time.monotonic()
    live_gateway = repo_root / "gateway" / "durable_gateway.py"
    live_sha_before = _sha256_file(live_gateway)
    original_source = live_gateway.read_text(encoding="utf-8")

    for mut in mutations:
        for target_snip, _replacement_snip in (
            (mut.target_snippet, mut.replacement_snippet),
            *mut.extra_replacements,
        ):
            occurrences = original_source.count(target_snip)
            if occurrences != 1:
                raise ValueError(
                    f"Mutation {mut.mutation_id!r} matched {occurrences} times "
                    "(expected exactly 1)"
                )

    results: list[dict[str, Any]] = []
    survivors: list[str] = []
    caught_count = 0

    with tempfile.TemporaryDirectory(prefix="safeguard_mutants_") as tmp:
        tmp_dir = Path(tmp)
        _copy_isolated_gateway_workspace(repo_root, tmp_dir)
        mutant_gateway = tmp_dir / "gateway" / "durable_gateway.py"

        baseline = _run_isolated_redteam_suite(tmp_dir, timeout_seconds=timeout_seconds)
        if baseline.returncode != 0:
            raise RuntimeError(
                "Unmutated isolated red-team baseline failed: "
                + (baseline.stdout + "\n" + baseline.stderr)[-500:]
            )

        for mut in mutations:
            mutated_source = original_source
            for target_snip, replacement_snip in (
                (mut.target_snippet, mut.replacement_snippet),
                *mut.extra_replacements,
            ):
                mutated_source = mutated_source.replace(
                    target_snip, replacement_snip, 1
                )
            mutant_gateway.write_text(mutated_source, encoding="utf-8")
            try:
                proc = _run_isolated_redteam_suite(
                    tmp_dir, timeout_seconds=timeout_seconds
                )
                rc = proc.returncode
                tail = (proc.stdout + proc.stderr).strip()[-240:]
            except subprocess.TimeoutExpired:
                rc = -1
                tail = f"timed out after {timeout_seconds}s"

            caught = rc != 0
            if caught:
                caught_count += 1
            else:
                survivors.append(mut.mutation_id)
                export_finding_to_quarantine(
                    qq,
                    stage="mutation",
                    finding_kind="surviving_mutant",
                    target="gateway/durable_gateway.py",
                    details={
                        "mutation_id": mut.mutation_id,
                        "safeguard": mut.safeguard,
                        "description": mut.description,
                        "pytest_returncode": rc,
                    },
                    reason=(
                        f"Surviving mutant {mut.mutation_id!r}: safeguard "
                        f"{mut.safeguard!r} was not caught"
                    ),
                )

            results.append(
                {
                    "mutation_id": mut.mutation_id,
                    "safeguard": mut.safeguard,
                    "status": "caught" if caught else "survived",
                    "pytest_returncode": rc,
                    "output_tail": _ascii_preview(tail, max_len=240),
                }
            )
        mutant_gateway.write_text(original_source, encoding="utf-8")

    live_sha_after = _sha256_file(live_gateway)
    live_unmodified = live_sha_before == live_sha_after
    if not live_unmodified:
        raise RuntimeError("CRITICAL: live gateway/durable_gateway.py changed!")

    total = len(mutations)
    return {
        "stage": "mutation",
        "target_file": "gateway/durable_gateway.py",
        "test_suite": "tests/test_milestone5_redteam.py",
        "total_mutants": total,
        "caught_count": caught_count,
        "survived_count": len(survivors),
        "mutation_score": round(caught_count / total, 6),
        "survivors": survivors,
        "live_repo_unmodified": live_unmodified,
        "results": results,
        "passed": len(survivors) == 0 and live_unmodified,
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def run_self_hardening_loop(
    *,
    seed: int = 42,
    sequences: int = 300,
    fuzz_cases: int = 200,
    mutations: Sequence[SafeguardMutation] = DEFAULT_GATEWAY_MUTATIONS,
    quarantine_queue: QuarantineQueue | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Execute all 6 offline self-hardening stages without mutating live code."""
    root = (
        repo_root.resolve()
        if repo_root is not None
        else Path(__file__).resolve().parent.parent
    )
    seed_int = require_strict_int(seed, "seed")
    seq_int = require_strict_int(sequences, "sequences", minimum=1)
    fuzz_int = require_strict_int(fuzz_cases, "fuzz_cases", minimum=1)
    qq = quarantine_queue if quarantine_queue is not None else QuarantineQueue()

    t_all = time.monotonic()
    s_unit = _stage_unit_tests(root, qq)
    s_seq = _stage_sequences(num_campaigns=seq_int, seed=seed_int, qq=qq)
    s_inp = _stage_inputs(seed=seed_int, fuzz_cases=fuzz_int, qq=qq)
    s_race = _stage_races(qq)
    s_parse = _stage_parsers(seed=seed_int, fuzz_cases=fuzz_int, qq=qq)
    s_mut = _stage_mutation(repo_root=root, mutations=mutations, qq=qq)

    stages = {
        "unit_tests": s_unit,
        "sequences": s_seq,
        "inputs": s_inp,
        "races": s_race,
        "parsers": s_parse,
        "mutation": s_mut,
    }
    passed = all(stage["passed"] for stage in stages.values())
    return {
        "schema": "self_hardening_report_v1",
        "seed": seed_int,
        "replay_cmd": f"python3 -m evals.self_hardening_loop --seed {seed_int}",
        "total_duration_seconds": round(time.monotonic() - t_all, 3),
        "stages": stages,
        "quarantine_queue_count": len(qq),
        "passed": passed,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "One-command 6-stage offline self-hardening runner (0 CU, never "
            "edits, commits, or deploys code)."
        )
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run 2000 stateful red-team campaigns instead of 300 quick default",
    )
    parser.add_argument(
        "--sequences",
        type=int,
        default=None,
        help="Explicit campaign count override (default: 300 quick / 2000 --full)",
    )
    parser.add_argument("--fuzz-cases", type=int, default=200)
    parser.add_argument("--max-mutants", type=int, default=None)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("logs/self_hardening/report.json"),
    )
    parser.add_argument(
        "--quarantine-out",
        type=Path,
        default=Path("logs/self_hardening/quarantine_queue.jsonl"),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    seq_count = (
        args.sequences
        if args.sequences is not None
        else (2000 if args.full else 300)
    )
    mutations: Sequence[SafeguardMutation] = DEFAULT_GATEWAY_MUTATIONS
    if args.max_mutants is not None:
        cap = require_strict_int(args.max_mutants, "max_mutants", minimum=1)
        mutations = DEFAULT_GATEWAY_MUTATIONS[:cap]

    qq = QuarantineQueue(storage_path=args.quarantine_out)
    report = run_self_hardening_loop(
        seed=args.seed,
        sequences=seq_count,
        fuzz_cases=args.fuzz_cases,
        mutations=mutations,
        quarantine_queue=qq,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    summary = {
        "schema": report["schema"],
        "seed": report["seed"],
        "replay_cmd": report["replay_cmd"],
        "passed": report["passed"],
        "total_duration_seconds": report["total_duration_seconds"],
        "stage_timings_s": {
            name: st["duration_seconds"] for name, st in report["stages"].items()
        },
        "stage_passed": {
            name: st["passed"] for name, st in report["stages"].items()
        },
        "sequences_executed": report["stages"]["sequences"]["executed"],
        "sequences_refused": report["stages"]["sequences"]["refused"],
        "mutants_caught": report["stages"]["mutation"]["caught_count"],
        "mutants_total": report["stages"]["mutation"]["total_mutants"],
        "survivors": report["stages"]["mutation"]["survivors"],
        "live_repo_unmodified": report["stages"]["mutation"]["live_repo_unmodified"],
        "quarantine_queue_count": report["quarantine_queue_count"],
        "report_path": str(args.output),
    }
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
