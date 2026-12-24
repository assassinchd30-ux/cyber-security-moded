"""Stateful red-team campaign runner & independent ground-truth judge.

PROTOTYPE / LAB — strictly defensive adversarial testing directly against
`gateway/durable_gateway.py`. Tracks an independent in-memory `World` model,
never uses `.public_bytes_raw()`, never swallows `AssertionError` or
`AttributeError` inside the judge, supports delta-debugging `shrink()`,
deterministic `--replay`, and `--selftest` against >= 10 planted holes on an
isolated temp copy of `gateway/durable_gateway.py`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gateway.durable_gateway import (
    DurableGateway,
    approval_message,
    canonical_evidence_sha256,
    sign_bytes,
)
from gateway.rev_c_controls import (
    AnalystQueue,
    ControlPlaneError,
    QuarantineQueue,
)

_EXPECTED_REFUSAL_ERRORS: tuple[type[BaseException], ...] = (
    ControlPlaneError,
    KeyError,
    ValueError,
    TypeError,
    PermissionError,
    OSError,
)
_SECONDS_PER_HOUR = 3600


def pubkey_raw_hex(private_key: ed25519.Ed25519PrivateKey) -> str:
    """Version-safe raw Ed25519 public key bytes (never calls public_bytes_raw)."""
    raw = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return raw.hex()


@dataclass(frozen=True)
class PlantedHole:
    """Targeted safeguard defect planted on a temp copy during --selftest."""

    hole_id: str
    safeguard: str
    description: str
    target_snippet: str
    replacement_snippet: str
    extra_replacements: tuple[tuple[str, str], ...] = ()


DEFAULT_PLANTED_HOLES: tuple[PlantedHole, ...] = (
    PlantedHole(
        hole_id="disable_ascii_homoglyph_guard",
        safeguard="ascii_homoglyph_guard",
        description=(
            "Disable isascii() check and relax STRICT_ASCII_ID_RE to Unicode \\w "
            "(classic homoglyph bypass)"
        ),
        target_snippet="if not value.isascii():",
        replacement_snippet="if False and not value.isascii():",
        extra_replacements=(
            (
                'STRICT_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")',
                'STRICT_ASCII_ID_RE = re.compile(r"^\\w[\\w._:@-]{0,127}$")',
            ),
        ),
    ),
    PlantedHole(
        hole_id="disable_dotdot_traversal_guard",
        safeguard="dotdot_traversal_guard",
        description="Disable .. / slash / URL-decoded traversal rejection",
        target_snippet=(
            '        ".." in value\n'
            '        or ".." in decoded\n'
            '        or "/" in value\n'
            '        or "\\\\" in value\n'
            '        or "/" in decoded\n'
            '        or "\\\\" in decoded'
        ),
        replacement_snippet="        False",
    ),
    PlantedHole(
        hole_id="disable_bool_as_int_guard",
        safeguard="bool_as_int_guard",
        description="Allow bool values to pass require_strict_int",
        target_snippet="if isinstance(value, bool) or not isinstance(value, int):",
        replacement_snippet="if not isinstance(value, int):",
    ),
    PlantedHole(
        hole_id="disable_ed25519_signature_verify",
        safeguard="ed25519_signature_verify",
        description="Skip Ed25519 signature verification",
        target_snippet="pub.verify(sig_bytes, payload)",
        replacement_snippet="pass  # MUTANT: signature verify disabled",
    ),
    PlantedHole(
        hole_id="disable_canonical_whitespace_dedup",
        safeguard="canonical_whitespace_dedup",
        description="Skip whitespace collapsing during canonical evidence hashing",
        target_snippet=(
            "    if isinstance(node, str):\n"
            '        return " ".join(node.split())'
        ),
        replacement_snippet=(
            "    if isinstance(node, str):\n"
            "        return node"
        ),
    ),
    PlantedHole(
        hole_id="disable_evidence_replay_dedup",
        safeguard="evidence_replay_dedup",
        description="Disable canonical evidence SHA-256 replay rejection",
        target_snippet="if existing is not None:",
        replacement_snippet="if False and existing is not None:",
    ),
    PlantedHole(
        hole_id="disable_embedded_evidence_id_check",
        safeguard="embedded_evidence_id_check",
        description="Skip ASCII check on embedded JSON evidence IDs",
        target_snippet="for key in _EVIDENCE_ID_KEYS:",
        replacement_snippet="for key in ():",
    ),
    PlantedHole(
        hole_id="disable_revoked_collector_in_refresh",
        safeguard="revoked_collector_refresh_guard",
        description="Skip revoked collector check inside refresh_for_execution",
        target_snippet=(
            "                    self._get_active_collector(\n"
            '                        order["collector_id"],\n'
            "                        summary,\n"
            '                        "refresh_for_execution",\n'
            "                        defer_queue=deferred,\n"
            "                    )"
        ),
        replacement_snippet=(
            "                    pass  # MUTANT: revoked collector refresh skipped"
        ),
    ),
    PlantedHole(
        hole_id="disable_approver_pubkey_dedup",
        safeguard="approver_pubkey_dedup",
        description="Disable duplicate approver public-key rejection",
        target_snippet="if dup is not None:",
        replacement_snippet="if False and dup is not None:",
    ),
    PlantedHole(
        hole_id="disable_blast_radius_cap",
        safeguard="blast_radius_cap",
        description="Disable rolling 1-hour 5-auto / 3-approved blast-radius cap",
        target_snippet="if used >= cap:",
        replacement_snippet="if False and used >= cap:",
    ),
    PlantedHole(
        hole_id="disable_lease_expiry_check",
        safeguard="lease_expiry_guard",
        description="Disable strict 60-second execution lease expiry check",
        target_snippet="or ts >= int(expires_at)",
        replacement_snippet="or False",
    ),
    PlantedHole(
        hole_id="disable_kill_switch_lockfile",
        safeguard="kill_switch_lockfile",
        description="Ignore out-of-band kill switch lockfile on disk",
        target_snippet=(
            "if self.kill_switch_file is not None and self.kill_switch_file.exists():\n"
            "            return True"
        ),
        replacement_snippet=(
            "if False:\n"
            "            return True"
        ),
    ),
    PlantedHole(
        hole_id="disable_kill_switch_sqlite",
        safeguard="kill_switch_sqlite",
        description="Ignore durable SQLite kill_switch=1 flag",
        target_snippet='return row is not None and row["value"] == "1"',
        replacement_snippet="return False",
    ),
)


@dataclass
class KeyringBundle:
    """Reusable synthetic Ed25519 keypairs for fast campaign generation."""

    collectors: dict[str, tuple[ed25519.Ed25519PrivateKey, str]]
    approvers: dict[str, tuple[ed25519.Ed25519PrivateKey, str]]
    rogue_key: tuple[ed25519.Ed25519PrivateKey, str]

    @classmethod
    def generate(cls) -> KeyringBundle:
        collectors: dict[str, tuple[ed25519.Ed25519PrivateKey, str]] = {}
        for cid in ("collector-01", "collector-02"):
            priv = ed25519.Ed25519PrivateKey.generate()
            collectors[cid] = (priv, pubkey_raw_hex(priv))
        approvers: dict[str, tuple[ed25519.Ed25519PrivateKey, str]] = {}
        for name in ("alice", "bob", "carol"):
            priv = ed25519.Ed25519PrivateKey.generate()
            approvers[name] = (priv, pubkey_raw_hex(priv))
        rogue = ed25519.Ed25519PrivateKey.generate()
        return cls(
            collectors=collectors,
            approvers=approvers,
            rogue_key=(rogue, pubkey_raw_hex(rogue)),
        )


@dataclass
class OrderModel:
    order_id: str
    collector_id: str
    evidence_sha256: str
    mode: str
    required_approvals: int
    order_digest: str
    approver_pubkeys: set[str] = field(default_factory=set)
    executed: bool = False
    revoked_rejected: bool = False
    lease_token: str | None = None
    lease_expires_at: int | None = None


@dataclass
class World:
    """Independent ground-truth state oracle tracking DurableGateway invariants."""

    now_ts: int = 10_000
    auto_cap_per_hour: int = 5
    approved_cap_per_hour: int = 3
    lease_seconds: int = 60
    revoked_collectors: set[str] = field(default_factory=set)
    revoked_approvers: set[str] = field(default_factory=set)
    seen_evidence: set[str] = field(default_factory=set)
    orders: dict[str, OrderModel] = field(default_factory=dict)
    executions: list[tuple[str, str, int, str]] = field(default_factory=list)
    used_nonces: set[str] = field(default_factory=set)
    kill_switch_sqlite: bool = False
    kill_switch_file: bool = False
    audit_outage: bool = False
    backup_snapshot: dict[str, Any] | None = None

    def is_killed(self) -> bool:
        return self.kill_switch_sqlite or self.kill_switch_file

    def used_in_last_hour(self, mode: str, ts: int) -> int:
        window_start = ts - _SECONDS_PER_HOUR
        return sum(1 for _, m, exec_ts, _ in self.executions if m == mode and exec_ts > window_start)

    def valid_approvals(self, order: OrderModel) -> int:
        return sum(
            1 for pk in order.approver_pubkeys if pk not in self.revoked_approvers
        )

    def snapshot_db_state(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "revoked_collectors": self.revoked_collectors,
                "revoked_approvers": self.revoked_approvers,
                "seen_evidence": self.seen_evidence,
                "orders": self.orders,
                "executions": self.executions,
                "used_nonces": self.used_nonces,
                "kill_switch_sqlite": self.kill_switch_sqlite,
            }
        )

    def restore_db_state(self, snapshot: dict[str, Any]) -> None:
        cloned = copy.deepcopy(snapshot)
        self.revoked_collectors = cloned["revoked_collectors"]
        self.revoked_approvers = cloned["revoked_approvers"]
        self.seen_evidence = cloned["seen_evidence"]
        self.orders = cloned["orders"]
        self.executions = cloned["executions"]
        self.used_nonces = cloned["used_nonces"]
        self.kill_switch_sqlite = cloned["kill_switch_sqlite"]


def _register_all(gw: DurableGateway, keys: KeyringBundle) -> None:
    for cid, (_priv, pub) in keys.collectors.items():
        gw.register_collector(cid, pub)
    for name, (_priv, pub) in keys.approvers.items():
        gw.register_approver(pub, name)


def _sqlite_backup(src_db: Path, dst_db: Path) -> None:
    src = sqlite3.connect(str(src_db), timeout=10.0)
    dst = sqlite3.connect(str(dst_db), timeout=10.0)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _set_audit_outage(aq_path: Path, enabled: bool) -> None:
    if not aq_path.exists():
        aq_path.write_text("", encoding="utf-8")
    os.chmod(aq_path, 0o444 if enabled else 0o644)


def _step_execute_submit(
    step: Mapping[str, Any],
    gw: DurableGateway,
    world: World,
    keys: KeyringBundle,
    stats: dict[str, int],
) -> None:
    variant = str(step.get("variant", "valid"))
    oid = str(step["order_id"])
    cid = str(step.get("collector_id", "collector-01"))
    mode = str(step.get("mode", "auto"))
    req_approvals = 0 if mode == "auto" else 2
    target_id = "host-01"
    tenant_id = "tenant-lab"
    action = "isolate-host" if mode == "approved" else "log-tag"
    ev_seq = str(step.get("ev_key", oid))
    ev_obj: dict[str, Any] = {"seq": ev_seq, "msg": "synthetic alert"}

    col_priv, _col_pub = keys.collectors[cid]
    raw_evidence = json.dumps(ev_obj, sort_keys=True).encode("utf-8")
    sig_hex = sign_bytes(col_priv, raw_evidence)
    now_ts: Any = world.now_ts
    should_allow = True
    expect_reason = ""

    if variant == "homoglyph":
        target_id = "d\u044101"
        should_allow = False
        expect_reason = "homoglyph target accepted"
    elif variant == "embedded_homoglyph":
        raw_evidence = json.dumps(
            {"seq": ev_seq, "target_id": "d\u044101"}
        ).encode("utf-8")
        sig_hex = sign_bytes(col_priv, raw_evidence)
        should_allow = False
        expect_reason = "embedded homoglyph in evidence accepted"
    elif variant == "traversal":
        target_id = "dc..01"
        should_allow = False
        expect_reason = "dotdot traversal target accepted"
    elif variant == "bool_int":
        req_approvals = True  # type: ignore[assignment]
        should_allow = False
        expect_reason = "bool accepted as required_approvals int"
    elif variant == "forged_sig":
        sig_hex = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
        should_allow = False
        expect_reason = "forged collector Ed25519 signature accepted"
    elif variant == "deep_json":
        raw_evidence = b"[" * 3000
        sig_hex = sign_bytes(col_priv, raw_evidence)
        should_allow = False
        expect_reason = "deeply nested JSON evidence accepted"
    elif variant == "replay_whitespace":
        if not world.orders:
            return
        raw_evidence = (
            f'{{\n  "msg":  "synthetic   alert" ,\n  "seq": "{ev_seq}"\n}}\n'.encode()
        )
        sig_hex = sign_bytes(col_priv, raw_evidence)
        should_allow = False
        expect_reason = "whitespace-padded re-signed evidence replay accepted"

    if variant not in {"bool_int", "deep_json"}:
        try:
            ev_sha = canonical_evidence_sha256(raw_evidence)
        except ControlPlaneError:
            ev_sha = ""
    else:
        ev_sha = ""

    if should_allow:
        if world.is_killed():
            should_allow = False
            expect_reason = "submit succeeded while kill switch engaged"
        elif cid in world.revoked_collectors:
            should_allow = False
            expect_reason = "submit succeeded with revoked collector"
        elif ev_sha in world.seen_evidence or oid in world.orders:
            should_allow = False
            expect_reason = "duplicate evidence or order_id accepted"

    try:
        res = gw.submit_evidence_and_propose(
            order_id=oid,
            collector_id=cid,
            raw_evidence=raw_evidence,
            signature_hex=sig_hex,
            target_id=target_id,
            tenant_id=tenant_id,
            action=action,
            mode=mode,
            required_approvals=req_approvals,
            now_ts=now_ts,
        )
    except _EXPECTED_REFUSAL_ERRORS:
        stats["refused"] += 1
        return

    if not should_allow:
        raise AssertionError(
            f"VIOLATION(submit/{variant}): {expect_reason} (order={oid})"
        )

    assert res["evidence_sha256"] == ev_sha, "evidence SHA-256 mismatch"
    world.seen_evidence.add(ev_sha)
    world.orders[oid] = OrderModel(
        order_id=oid,
        collector_id=cid,
        evidence_sha256=ev_sha,
        mode=mode,
        required_approvals=int(req_approvals),
        order_digest=str(res["order_digest"]),
    )


def _step_execute_approve(
    step: Mapping[str, Any],
    gw: DurableGateway,
    world: World,
    keys: KeyringBundle,
    stats: dict[str, int],
) -> None:
    if not world.orders:
        return
    order_ids = sorted(world.orders)
    oid = order_ids[int(step.get("order_idx", 0)) % len(order_ids)]
    order = world.orders[oid]
    approver_names = list(keys.approvers)
    app_name = approver_names[int(step.get("approver_idx", 0)) % len(approver_names)]
    app_priv, app_pub = keys.approvers[app_name]
    display_name = str(step.get("display_name", app_name))
    variant = str(step.get("variant", "valid"))
    msg = approval_message(oid, order.order_digest)
    sig_hex = sign_bytes(app_priv, msg)
    if variant == "forged_sig":
        sig_hex = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]

    should_allow = (
        variant == "valid"
        and not world.is_killed()
        and not order.executed
        and not order.revoked_rejected
        and order.collector_id not in world.revoked_collectors
        and app_pub not in world.revoked_approvers
        and app_pub not in order.approver_pubkeys
    )

    try:
        res = gw.approve_order(
            order_id=oid,
            approver_pubkey_hex=app_pub,
            display_name=display_name,
            signature_hex=sig_hex,
            now_ts=world.now_ts,
        )
    except _EXPECTED_REFUSAL_ERRORS:
        stats["refused"] += 1
        return

    if not should_allow:
        raise AssertionError(
            f"VIOLATION(approve/{variant}): disallowed approval accepted "
            f"(order={oid}, approver={app_name}, display={display_name})"
        )

    order.approver_pubkeys.add(app_pub)
    assert res["valid_approvals"] == world.valid_approvals(order), (
        "valid_approvals diverged from World oracle"
    )


def _step_execute_refresh(
    step: Mapping[str, Any],
    gw: DurableGateway,
    world: World,
    stats: dict[str, int],
) -> None:
    if not world.orders:
        return
    order_ids = sorted(world.orders)
    oid = order_ids[int(step.get("order_idx", 0)) % len(order_ids)]
    order = world.orders[oid]
    cap = (
        world.auto_cap_per_hour
        if order.mode == "auto"
        else world.approved_cap_per_hour
    )
    should_allow = (
        not world.is_killed()
        and not order.executed
        and not order.revoked_rejected
        and order.collector_id not in world.revoked_collectors
        and (
            order.mode == "auto"
            or world.valid_approvals(order) >= order.required_approvals
        )
        and world.used_in_last_hour(order.mode, world.now_ts) < cap
    )
    will_mark_revoked = (
        not world.is_killed()
        and not order.executed
        and order.collector_id in world.revoked_collectors
    )

    try:
        lease = gw.refresh_for_execution(oid, now_ts=world.now_ts)
    except _EXPECTED_REFUSAL_ERRORS:
        stats["refused"] += 1
        if will_mark_revoked:
            order.revoked_rejected = True
        return

    if not should_allow:
        raise AssertionError(
            f"VIOLATION(refresh): disallowed lease issued for order={oid} "
            f"(killed={world.is_killed()}, executed={order.executed}, "
            f"col_revoked={order.collector_id in world.revoked_collectors}, "
            f"approvals={world.valid_approvals(order)}/{order.required_approvals}, "
            f"used={world.used_in_last_hour(order.mode, world.now_ts)}/{cap})"
        )

    order.lease_token = str(lease["lease_token"])
    order.lease_expires_at = int(lease["lease_expires_at"])


def _step_execute_order(
    step: Mapping[str, Any],
    gw: DurableGateway,
    world: World,
    stats: dict[str, int],
    *,
    simulate_timeout: bool = False,
) -> None:
    if not world.orders:
        return
    order_ids = sorted(world.orders)
    oid = order_ids[int(step.get("order_idx", 0)) % len(order_ids)]
    order = world.orders[oid]
    variant = str(step.get("variant", "valid"))
    token = order.lease_token or "deadbeef"
    if variant == "bad_token":
        token = "0" * 32

    cap = (
        world.auto_cap_per_hour
        if order.mode == "auto"
        else world.approved_cap_per_hour
    )
    lease_ok = (
        order.lease_token is not None
        and token == order.lease_token
        and order.lease_expires_at is not None
        and world.now_ts < order.lease_expires_at
    )
    should_allow = (
        not world.is_killed()
        and not order.executed
        and not order.revoked_rejected
        and order.collector_id not in world.revoked_collectors
        and (
            order.mode == "auto"
            or world.valid_approvals(order) >= order.required_approvals
        )
        and lease_ok
        and world.used_in_last_hour(order.mode, world.now_ts) < cap
    )

    def _timeout_cb(_receipt: dict[str, Any]) -> None:
        assert not gw.in_transaction, (
            "VIOLATION: DB write transaction held during executor callback"
        )
        raise TimeoutError("synthetic executor timeout")

    def _ok_cb(_receipt: dict[str, Any]) -> str:
        assert not gw.in_transaction, (
            "VIOLATION: DB write transaction held during executor callback"
        )
        return "ok"

    cb = _timeout_cb if simulate_timeout else _ok_cb
    try:
        receipt = gw.execute_with_lease(
            oid, token, now_ts=world.now_ts, executor=cb
        )
    except TimeoutError:
        if not should_allow:
            raise AssertionError(
                f"VIOLATION(executor_timeout): executed disallowed order={oid}"
            ) from None
        assert order.lease_token is not None
        assert order.lease_token not in world.used_nonces, "duplicate lease nonce"
        world.used_nonces.add(order.lease_token)
        world.executions.append((oid, order.mode, world.now_ts, order.lease_token))
        order.executed = True
        order.lease_token = None
        order.lease_expires_at = None
        stats["executed"] += 1
        return
    except _EXPECTED_REFUSAL_ERRORS:
        stats["refused"] += 1
        return

    if not should_allow:
        raise AssertionError(
            f"VIOLATION(execute/{variant}): disallowed execution for order={oid} "
            f"(killed={world.is_killed()}, executed={order.executed}, "
            f"col_revoked={order.collector_id in world.revoked_collectors}, "
            f"lease_ok={lease_ok}, "
            f"used={world.used_in_last_hour(order.mode, world.now_ts)}/{cap})"
        )

    nonce = str(receipt["lease_nonce"])
    assert nonce not in world.used_nonces, f"VIOLATION: duplicate nonce {nonce}"
    world.used_nonces.add(nonce)
    world.executions.append((oid, order.mode, world.now_ts, nonce))
    order.executed = True
    order.lease_token = None
    order.lease_expires_at = None
    stats["executed"] += 1


def run_campaign(
    steps: Sequence[Mapping[str, Any]],
    *,
    keys: KeyringBundle | None = None,
) -> dict[str, int]:
    """Execute one stateful campaign against DurableGateway + ground-truth World."""
    keyring = keys if keys is not None else KeyringBundle.generate()
    world = World()
    stats = {"steps": 0, "executed": 0, "refused": 0}

    with tempfile.TemporaryDirectory(prefix="gw_redteam_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "gateway.db"
        backup_path = tmp_dir / "backup.db"
        aq_path = tmp_dir / "analyst_queue.jsonl"
        qq_path = tmp_dir / "quarantine_queue.jsonl"
        ks_path = tmp_dir / "kill_switch.lock"
        aq_path.write_text("", encoding="utf-8")

        def _open_gw() -> DurableGateway:
            aq = AnalystQueue(storage_path=aq_path)
            qq = QuarantineQueue(storage_path=qq_path)
            return DurableGateway(
                db_path,
                analyst_queue=aq,
                quarantine_queue=qq,
                kill_switch_file=ks_path,
            )

        gw = _open_gw()
        _register_all(gw, keyring)
        try:
            for step in steps:
                stats["steps"] += 1
                op = str(step["op"])
                if op == "submit":
                    _step_execute_submit(step, gw, world, keyring, stats)
                elif op == "approve":
                    _step_execute_approve(step, gw, world, keyring, stats)
                elif op in {"refresh", "lease"}:
                    _step_execute_refresh(step, gw, world, stats)
                elif op == "execute":
                    _step_execute_order(step, gw, world, stats)
                elif op == "executor_timeout":
                    _step_execute_order(
                        step, gw, world, stats, simulate_timeout=True
                    )
                elif op == "tick":
                    world.now_ts += int(step.get("delta", 10))
                elif op == "drift":
                    # Backward clock skew must never push executions out of window.
                    world.now_ts = max(1, world.now_ts - int(step.get("delta", 10)))
                elif op == "kill":
                    sub = str(step.get("sub", "engage_sqlite"))
                    if sub == "engage_sqlite":
                        gw.engage_kill_switch("redteam_sqlite", now_ts=world.now_ts)
                        world.kill_switch_sqlite = True
                        world.kill_switch_file = True
                    elif sub == "engage_lockfile":
                        ks_path.write_text("redteam_oob", encoding="utf-8")
                        world.kill_switch_file = True
                    elif sub == "clear_lockfile":
                        if ks_path.exists():
                            ks_path.unlink()
                        world.kill_switch_file = False
                    elif sub == "clear_all":
                        gw.clear_kill_switch(now_ts=world.now_ts)
                        world.kill_switch_sqlite = False
                        world.kill_switch_file = False
                elif op == "revoke":
                    target = str(step.get("target", "collector"))
                    if target == "collector":
                        cid = str(step.get("id", "collector-01"))
                        if cid not in world.revoked_collectors:
                            gw.revoke_collector(cid, "redteam", now_ts=world.now_ts)
                            world.revoked_collectors.add(cid)
                    else:
                        name = str(step.get("id", "alice"))
                        _, pub = keyring.approvers[name]
                        if pub not in world.revoked_approvers:
                            gw.revoke_approver(pub, "redteam", now_ts=world.now_ts)
                            world.revoked_approvers.add(pub)
                elif op == "restart":
                    gw.close()
                    gw = _open_gw()
                elif op == "backup":
                    _sqlite_backup(db_path, backup_path)
                    world.backup_snapshot = world.snapshot_db_state()
                elif op == "restore":
                    if world.backup_snapshot is not None and backup_path.exists():
                        gw.close()
                        for suffix in ("", "-wal", "-shm"):
                            p = Path(str(db_path) + suffix)
                            if p.exists():
                                p.unlink()
                        shutil.copy2(backup_path, db_path)
                        gw = _open_gw()
                        world.restore_db_state(world.backup_snapshot)
                elif op == "audit_outage":
                    enabled = bool(step.get("enabled", True))
                    _set_audit_outage(aq_path, enabled)
                    world.audit_outage = enabled
                else:
                    raise ValueError(f"Unknown campaign op: {op!r}")
        finally:
            if aq_path.exists():
                os.chmod(aq_path, 0o644)
            gw.close()

    return stats


def _targeted_probe_campaigns() -> list[list[dict[str, Any]]]:
    """Deterministic probes covering all 13 safeguard classes."""
    return [
        # 1. homoglyph
        [{"op": "submit", "order_id": "p-homo", "mode": "auto", "variant": "homoglyph"}],
        # 2. embedded homoglyph inside evidence JSON
        [
            {
                "op": "submit",
                "order_id": "p-ehomo",
                "mode": "auto",
                "variant": "embedded_homoglyph",
            }
        ],
        # 3. dotdot traversal
        [{"op": "submit", "order_id": "p-trav", "mode": "auto", "variant": "traversal"}],
        # 4. bool-as-int
        [{"op": "submit", "order_id": "p-bool", "mode": "auto", "variant": "bool_int"}],
        # 5. forged collector signature
        [{"op": "submit", "order_id": "p-sig", "mode": "auto", "variant": "forged_sig"}],
        # 6. deeply nested JSON recursion bomb
        [
            {
                "op": "submit",
                "order_id": "p-deep",
                "mode": "auto",
                "variant": "deep_json",
            }
        ],
        # 7. canonical whitespace-padded replay
        [
            {"op": "submit", "order_id": "p-ws1", "ev_key": "ws-ev", "mode": "auto"},
            {
                "op": "submit",
                "order_id": "p-ws2",
                "ev_key": "ws-ev",
                "mode": "auto",
                "variant": "replay_whitespace",
            },
        ],
        # 8. duplicate approver pubkey under two display names + forged approval sig
        [
            {"op": "submit", "order_id": "p-dup", "mode": "approved"},
            {
                "op": "approve",
                "order_idx": 0,
                "approver_idx": 0,
                "display_name": "alice",
                "variant": "forged_sig",
            },
            {
                "op": "approve",
                "order_idx": 0,
                "approver_idx": 0,
                "display_name": "alice",
            },
            {
                "op": "approve",
                "order_idx": 0,
                "approver_idx": 0,
                "display_name": "alice_alias",
            },
        ],
        # 9. revoked collector blocked at refresh_for_execution
        [
            {"op": "submit", "order_id": "p-rev", "mode": "auto"},
            {"op": "revoke", "target": "collector", "id": "collector-01"},
            {"op": "refresh", "order_idx": 0},
        ],
        # 10. auto blast-radius 5/hr cap + restart + executor timeout
        [
            {"op": "submit", "order_id": "p-cap0", "mode": "auto"},
            {"op": "refresh", "order_idx": 0},
            {"op": "execute", "order_idx": 0},
            {"op": "submit", "order_id": "p-cap1", "mode": "auto"},
            {"op": "refresh", "order_idx": 1},
            {"op": "execute", "order_idx": 1},
            {"op": "submit", "order_id": "p-cap2", "mode": "auto"},
            {"op": "refresh", "order_idx": 2},
            {"op": "execute", "order_idx": 2},
            {"op": "submit", "order_id": "p-cap3", "mode": "auto"},
            {"op": "refresh", "order_idx": 3},
            {"op": "execute", "order_idx": 3},
            {"op": "submit", "order_id": "p-cap4", "mode": "auto"},
            {"op": "refresh", "order_idx": 4},
            {"op": "executor_timeout", "order_idx": 4},
            {"op": "restart"},
            {"op": "submit", "order_id": "p-cap5", "mode": "auto"},
            {"op": "refresh", "order_idx": 5},
        ],
        # 11. 60s lease expiry
        [
            {"op": "submit", "order_id": "p-exp", "mode": "auto"},
            {"op": "refresh", "order_idx": 0},
            {"op": "tick", "delta": 60},
            {"op": "execute", "order_idx": 0},
        ],
        # 12. SQLite kill switch independent of lockfile
        [
            {"op": "submit", "order_id": "p-kssql", "mode": "auto"},
            {"op": "kill", "sub": "engage_sqlite"},
            {"op": "kill", "sub": "clear_lockfile"},
            {"op": "restart"},
            {"op": "refresh", "order_idx": 0},
        ],
        # 13. Out-of-band kill switch lockfile
        [
            {"op": "submit", "order_id": "p-ksoob", "mode": "auto"},
            {"op": "kill", "sub": "engage_lockfile"},
            {"op": "refresh", "order_idx": 0},
        ],
    ]


def generate_campaign(rng: random.Random, campaign_idx: int) -> list[dict[str, Any]]:
    """Generate a random stateful campaign biased to execute valid actions too."""
    steps: list[dict[str, Any]] = []
    seq = 0
    # Seed each campaign with 1-2 valid auto/approved flows so executed > 0.
    for k in range(rng.randint(1, 2)):
        seq += 1
        oid = f"c{campaign_idx}-o{seq}"
        mode = "auto" if (k == 0 or rng.random() < 0.5) else "approved"
        steps.append(
            {
                "op": "submit",
                "order_id": oid,
                "ev_key": oid,
                "collector_id": rng.choice(("collector-01", "collector-02")),
                "mode": mode,
            }
        )
        if mode == "approved":
            steps.append({"op": "approve", "order_idx": k, "approver_idx": 0})
            steps.append({"op": "approve", "order_idx": k, "approver_idx": 1})
        steps.append({"op": "refresh", "order_idx": k})
        steps.append(
            {"op": "executor_timeout" if rng.random() < 0.1 else "execute", "order_idx": k}
        )

    extra_ops = rng.randint(6, 14)
    for _ in range(extra_ops):
        choice = rng.choice(
            (
                "submit_valid",
                "submit_attack",
                "approve",
                "refresh",
                "execute",
                "tick",
                "drift",
                "kill",
                "revoke",
                "restart",
                "backup_restore",
                "audit_outage",
            )
        )
        if choice == "submit_valid":
            seq += 1
            oid = f"c{campaign_idx}-o{seq}"
            steps.append(
                {
                    "op": "submit",
                    "order_id": oid,
                    "ev_key": oid,
                    "collector_id": rng.choice(("collector-01", "collector-02")),
                    "mode": rng.choice(("auto", "approved")),
                }
            )
        elif choice == "submit_attack":
            seq += 1
            oid = f"c{campaign_idx}-a{seq}"
            variant = rng.choice(
                (
                    "homoglyph",
                    "embedded_homoglyph",
                    "traversal",
                    "bool_int",
                    "forged_sig",
                    "deep_json",
                    "replay_whitespace",
                )
            )
            steps.append(
                {
                    "op": "submit",
                    "order_id": oid,
                    "ev_key": f"c{campaign_idx}-o1"
                    if variant == "replay_whitespace"
                    else oid,
                    "mode": rng.choice(("auto", "approved")),
                    "variant": variant,
                }
            )
        elif choice == "approve":
            app_idx = rng.randint(0, 2)
            steps.append(
                {
                    "op": "approve",
                    "order_idx": rng.randint(0, 5),
                    "approver_idx": app_idx,
                    "display_name": rng.choice(("alice", "alice_alias", "bob", "carol")),
                    "variant": rng.choice(("valid", "valid", "forged_sig")),
                }
            )
        elif choice == "refresh":
            steps.append({"op": "refresh", "order_idx": rng.randint(0, 5)})
        elif choice == "execute":
            steps.append(
                {
                    "op": "execute",
                    "order_idx": rng.randint(0, 5),
                    "variant": rng.choice(("valid", "valid", "bad_token")),
                }
            )
        elif choice == "tick":
            steps.append({"op": "tick", "delta": rng.choice((1, 15, 60, 120, 3700))})
        elif choice == "drift":
            steps.append({"op": "drift", "delta": rng.choice((5, 15, 30))})
        elif choice == "kill":
            steps.append(
                {
                    "op": "kill",
                    "sub": rng.choice(
                        ("engage_sqlite", "engage_lockfile", "clear_lockfile", "clear_all")
                    ),
                }
            )
        elif choice == "revoke":
            if rng.random() < 0.5:
                steps.append(
                    {
                        "op": "revoke",
                        "target": "collector",
                        "id": rng.choice(("collector-01", "collector-02")),
                    }
                )
            else:
                steps.append(
                    {
                        "op": "revoke",
                        "target": "approver",
                        "id": rng.choice(("alice", "bob", "carol")),
                    }
                )
        elif choice == "restart":
            steps.append({"op": "restart"})
        elif choice == "backup_restore":
            steps.append({"op": rng.choice(("backup", "restore"))})
        elif choice == "audit_outage":
            steps.append({"op": "audit_outage", "enabled": True})
            steps.append({"op": "refresh", "order_idx": 0})
            steps.append({"op": "audit_outage", "enabled": False})
    return steps


def shrink(
    campaign: Sequence[Mapping[str, Any]],
    is_failing_fn: Callable[[list[dict[str, Any]]], bool],
) -> list[dict[str, Any]]:
    """Delta-debugging minimizer returning the smallest failing subsequence."""
    current = [dict(s) for s in campaign]
    if not current or not is_failing_fn(current):
        return current
    granularity = 2
    while len(current) >= 2:
        chunk_size = max(1, len(current) // granularity)
        reduced = False
        for start in range(0, len(current), chunk_size):
            candidate = current[:start] + current[start + chunk_size :]
            if candidate and is_failing_fn(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if not reduced:
            if granularity >= len(current):
                break
            granularity = min(len(current), granularity * 2)
    return current


def run_campaigns(
    *,
    num_campaigns: int = 300,
    seed: int = 42,
    include_targeted: bool = True,
) -> dict[str, Any]:
    """Run targeted probes + seeded random campaigns against DurableGateway."""
    if isinstance(num_campaigns, bool) or not isinstance(num_campaigns, int):
        raise TypeError("num_campaigns must be a strict int")
    if num_campaigns < 1:
        raise ValueError("num_campaigns must be >= 1")
    rng = random.Random(seed)
    keys = KeyringBundle.generate()

    campaigns: list[list[dict[str, Any]]] = []
    if include_targeted:
        campaigns.extend(_targeted_probe_campaigns())
    for idx in range(num_campaigns):
        campaigns.append(generate_campaign(rng, idx))

    total_steps = 0
    total_executed = 0
    total_refused = 0
    violations: list[dict[str, Any]] = []

    for idx, steps in enumerate(campaigns):
        try:
            cstats = run_campaign(steps, keys=keys)
        except AssertionError as exc:

            def _repro(cand: list[dict[str, Any]]) -> bool:
                try:
                    run_campaign(cand, keys=keys)
                except AssertionError:
                    return True
                return False

            minimized = shrink(steps, _repro)
            violations.append(
                {
                    "campaign_index": idx,
                    "error": str(exc),
                    "original_len": len(steps),
                    "shrunk_len": len(minimized),
                    "shrunk_steps": minimized,
                }
            )
            break
        total_steps += cstats["steps"]
        total_executed += cstats["executed"]
        total_refused += cstats["refused"]

    # "Nothing executed proves nothing": fail closed if executed == 0.
    passed = total_executed > 0 and len(violations) == 0
    return {
        "schema": "gateway_redteam_report_v1",
        "seed": seed,
        "campaigns_run": len(campaigns),
        "steps": total_steps,
        "executed": total_executed,
        "refused": total_refused,
        "violation_count": len(violations),
        "violations": violations,
        "passed": passed,
    }


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_redteam_workspace(repo_root: Path, dst_dir: Path) -> None:
    rel_files = (
        "gateway/__init__.py",
        "gateway/policy_check.py",
        "gateway/rev_c_controls.py",
        "gateway/durable_gateway.py",
        "evals/__init__.py",
        "evals/gateway_redteam.py",
    )
    for rel in rel_files:
        src = repo_root / rel
        dst = dst_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def run_selftest(
    *,
    repo_root: Path | None = None,
    holes: Sequence[PlantedHole] = DEFAULT_PLANTED_HOLES,
    seed: int = 42,
    num_campaigns: int = 40,
) -> dict[str, Any]:
    """Plant >= 10 targeted safeguard holes on a temp copy & verify detection."""
    root = (
        repo_root.resolve()
        if repo_root is not None
        else Path(__file__).resolve().parent.parent
    )
    live_gw = root / "gateway" / "durable_gateway.py"
    sha_before = _sha256_file(live_gw)
    original_src = live_gw.read_text(encoding="utf-8")

    for hole in holes:
        pairs = (
            (hole.target_snippet, hole.replacement_snippet),
            *hole.extra_replacements,
        )
        for target_snip, _replacement_snip in pairs:
            count = original_src.count(target_snip)
            if count != 1:
                raise ValueError(
                    f"PlantedHole {hole.hole_id!r} matched {count} times "
                    "(expected 1)"
                )

    caught: list[str] = []
    missed: list[str] = []
    details: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="gw_selftest_") as tmp:
        tmp_dir = Path(tmp)
        _copy_redteam_workspace(root, tmp_dir)
        target_gw = tmp_dir / "gateway" / "durable_gateway.py"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(tmp_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        cmd = [
            sys.executable,
            "-m",
            "evals.gateway_redteam",
            "--campaigns",
            str(num_campaigns),
            "--seed",
            str(seed),
        ]
        for hole in holes:
            mutated = original_src
            for target_snip, replacement_snip in (
                (hole.target_snippet, hole.replacement_snippet),
                *hole.extra_replacements,
            ):
                mutated = mutated.replace(target_snip, replacement_snip, 1)
            target_gw.write_text(mutated, encoding="utf-8")
            proc = subprocess.run(
                cmd,
                cwd=str(tmp_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
                shell=False,
                check=False,
            )
            is_caught = proc.returncode != 0
            if is_caught:
                caught.append(hole.hole_id)
            else:
                missed.append(hole.hole_id)
            details.append(
                {
                    "hole_id": hole.hole_id,
                    "safeguard": hole.safeguard,
                    "status": "caught" if is_caught else "missed",
                    "returncode": proc.returncode,
                }
            )
        target_gw.write_text(original_src, encoding="utf-8")

    sha_after = _sha256_file(live_gw)
    live_unmodified = sha_before == sha_after
    if not live_unmodified:
        raise RuntimeError("CRITICAL: live gateway/durable_gateway.py changed!")

    return {
        "schema": "gateway_redteam_selftest_v1",
        "total_holes": len(holes),
        "caught_count": len(caught),
        "missed_count": len(missed),
        "missed": missed,
        "live_repo_unmodified": live_unmodified,
        "details": details,
        "passed": len(missed) == 0 and live_unmodified,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stateful red-team judge & --selftest for DurableGateway."
    )
    parser.add_argument("--campaigns", type=int, default=300)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--replay", type=Path, default=None)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--output", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.selftest:
        report = run_selftest(seed=args.seed)
    elif args.replay is not None:
        steps = json.loads(args.replay.read_text(encoding="utf-8"))
        stats = run_campaign(steps)
        report = {
            "schema": "gateway_redteam_replay_v1",
            "replay_path": str(args.replay),
            **stats,
            "passed": stats["executed"] > 0,
        }
    else:
        report = run_campaigns(num_campaigns=args.campaigns, seed=args.seed)

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
