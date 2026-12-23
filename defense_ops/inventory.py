"""Tenant-scoped asset inventory and gateway-safe host lookup (stdlib only).

Audit Fix 2:
- Scopes `seen_hosts` strictly by `(tenant_id, normalized_host)` (no cross-tenant
  collisions or leakage).
- Strips trailing dots (`strip().rstrip(".").casefold()`) in `gateway_lookup()`.
- Enforces strict ASCII target/tenant/host IDs compatible with
  `gateway/durable_gateway.py` (blocking homoglyphs, control chars, traversal).
"""

from __future__ import annotations

import argparse
import copy
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from defense_ops.alerts import AlertSink, build_alert
from defense_ops.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PROBLEM,
    OpsError,
    emit_cli_json,
    load_records,
    parse_utc_timestamp,
    utc_now_iso,
    validate_ascii_target_id,
)

VALID_CRITICALITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})


def _normalize_and_validate_host(host: Any, field_name: str = "host") -> str:
    """Validate strict ASCII host and normalize via strip().rstrip('.').casefold()."""
    if not isinstance(host, str):
        raise OpsError(
            f"Invalid {field_name!r}: expected str, got {type(host).__name__}"
        )
    if not host.isascii():
        raise OpsError(
            f"Invalid {field_name!r}: non-ASCII characters detected (homoglyph guard)"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise OpsError(f"Invalid {field_name!r}: control characters detected")
    stripped = host.strip().rstrip(".")
    validate_ascii_target_id(stripped, field_name)
    return stripped.casefold()


class AssetInventory:
    """In-memory tenant-scoped asset inventory with strict ASCII validation."""

    def __init__(self) -> None:
        self._assets: dict[tuple[str, str], dict[str, Any]] = {}
        self.seen_hosts: dict[tuple[str, str], dict[str, Any]] = {}

    def register_asset(
        self,
        tenant_id: str,
        host: str,
        *,
        target_id: str | None = None,
        owner: str = "",
        criticality: str = "medium",
        ip: str | None = None,
        tags: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Register an asset scoped strictly by (tenant_id, normalized_host)."""
        clean_tenant = validate_ascii_target_id(tenant_id, "tenant_id")
        norm_host = _normalize_and_validate_host(host, "host")
        resolved_target = norm_host if target_id is None else target_id
        clean_target = validate_ascii_target_id(resolved_target, "target_id")

        if not isinstance(criticality, str):
            raise OpsError("criticality must be a string")
        crit = criticality.strip().lower()
        if crit not in VALID_CRITICALITIES:
            allowed = ", ".join(sorted(VALID_CRITICALITIES))
            raise OpsError(
                f"criticality must be one of ({allowed}), got {criticality!r}"
            )
        if not isinstance(owner, str):
            raise OpsError("owner must be a string")
        if ip is not None and not isinstance(ip, str):
            raise OpsError("ip must be a string or None")
        if not isinstance(tags, Sequence) or isinstance(tags, (str, bytes)):
            raise OpsError("tags must be a sequence of strings")

        clean_tags = sorted(
            {tag.strip() for tag in tags if isinstance(tag, str) and tag.strip()}
        )
        entry = {
            "tenant_id": clean_tenant,
            "hostname": norm_host,
            "target_id": clean_target,
            "owner": owner.strip(),
            "criticality": crit,
            "ip": ip.strip() if ip is not None and ip.strip() else None,
            "tags": clean_tags,
        }
        self._assets[(clean_tenant, norm_host)] = entry
        return copy.deepcopy(entry)

    def record_seen(
        self,
        tenant_id: str,
        host: str,
        *,
        source: str = "telemetry",
        seen_at: Any = None,
    ) -> tuple[str, str]:
        """Record an observed host strictly under (tenant_id, normalized_host)."""
        clean_tenant = validate_ascii_target_id(tenant_id, "tenant_id")
        norm_host = _normalize_and_validate_host(host, "host")
        if not isinstance(source, str) or not source.strip():
            raise OpsError("source must be a non-empty string")
        ts_iso = (
            utc_now_iso()
            if seen_at is None
            else utc_now_iso(parse_utc_timestamp(seen_at, "seen_at"))
        )
        key = (clean_tenant, norm_host)
        existing = self.seen_hosts.get(key)
        sources = set(existing["sources"]) if existing is not None else set()
        sources.add(source.strip().casefold())
        self.seen_hosts[key] = {
            "tenant_id": clean_tenant,
            "hostname": norm_host,
            "last_seen": ts_iso,
            "sources": sorted(sources),
        }
        return key

    def is_seen(self, tenant_id: str, host: str) -> bool:
        """Check whether (tenant_id, normalized_host) was observed for that tenant."""
        clean_tenant = validate_ascii_target_id(tenant_id, "tenant_id")
        norm_host = _normalize_and_validate_host(host, "host")
        return (clean_tenant, norm_host) in self.seen_hosts

    def gateway_lookup(self, tenant_id: str, host: str) -> dict[str, Any] | None:
        """Resolve a gateway-safe asset record with trailing-dot normalization."""
        clean_tenant = validate_ascii_target_id(tenant_id, "tenant_id")
        norm_host = _normalize_and_validate_host(host, "host")
        key = (clean_tenant, norm_host)
        asset = self._assets.get(key)
        if asset is None:
            return None
        result = copy.deepcopy(asset)
        result["seen"] = key in self.seen_hosts
        return result

    def shadow_hosts(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """List hosts seen in telemetry but missing from that tenant's inventory."""
        filter_tenant = (
            validate_ascii_target_id(tenant_id, "tenant_id")
            if tenant_id is not None
            else None
        )
        shadows: list[dict[str, Any]] = []
        for key in sorted(self.seen_hosts):
            t_id, _ = key
            if filter_tenant is not None and t_id != filter_tenant:
                continue
            if key not in self._assets:
                shadows.append(copy.deepcopy(self.seen_hosts[key]))
        return shadows

    @classmethod
    def from_records(
        cls,
        asset_records: Sequence[Mapping[str, Any]],
        observed_records: Sequence[Mapping[str, Any]] = (),
    ) -> AssetInventory:
        """Build an AssetInventory from inventory and optional observed records."""
        inv = cls()
        for idx, rec in enumerate(asset_records):
            if not isinstance(rec, Mapping):
                raise OpsError(f"Expected mapping at inventory[{idx}]")
            tenant = rec.get("tenant_id")
            if tenant is None:
                tenant = rec.get("tenant")
            host = rec.get("hostname")
            if host is None:
                host = rec.get("host")
            tags = rec.get("tags", ())
            inv.register_asset(
                tenant,  # type: ignore[arg-type]
                host,  # type: ignore[arg-type]
                target_id=rec.get("target_id"),
                owner=str(rec.get("owner", "")),
                criticality=str(rec.get("criticality", "medium")),
                ip=rec.get("ip"),
                tags=tags,
            )
        for idx, rec in enumerate(observed_records):
            if not isinstance(rec, Mapping):
                raise OpsError(f"Expected mapping at observed[{idx}]")
            tenant = rec.get("tenant_id")
            if tenant is None:
                tenant = rec.get("tenant")
            host = rec.get("hostname")
            if host is None:
                host = rec.get("host")
            inv.record_seen(
                tenant,  # type: ignore[arg-type]
                host,  # type: ignore[arg-type]
                source=str(rec.get("source", "telemetry")),
                seen_at=rec.get("last_seen", rec.get("seen_at", rec.get("timestamp"))),
            )
        return inv


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for asset shadow-host audit and gateway-safe lookup."""
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.inventory",
        description="Tenant-scoped asset inventory audit and gateway target lookup.",
    )
    parser.add_argument(
        "--inventory", required=True, type=Path, help="Inventory JSON/JSONL file."
    )
    parser.add_argument(
        "--observed",
        type=Path,
        default=None,
        help="Optional observed telemetry JSON/JSONL file.",
    )
    parser.add_argument("--lookup-tenant", help="Tenant ID for gateway_lookup mode.")
    parser.add_argument("--lookup-host", help="Hostname for gateway_lookup mode.")
    parser.add_argument(
        "--alert-jsonl",
        type=Path,
        help="Optional JSONL sink to append an alert when shadow hosts are found.",
    )
    args = parser.parse_args(argv)

    try:
        asset_records = load_records(args.inventory)
        observed_records = (
            load_records(args.observed) if args.observed is not None else []
        )
        inv = AssetInventory.from_records(asset_records, observed_records)

        if (args.lookup_tenant is None) != (args.lookup_host is None):
            raise OpsError("Provide both --lookup-tenant and --lookup-host together")

        if args.lookup_tenant is not None and args.lookup_host is not None:
            record = inv.gateway_lookup(args.lookup_tenant, args.lookup_host)
            found = record is not None
            payload = {
                "ok": found,
                "exit_code": EXIT_OK if found else EXIT_PROBLEM,
                "mode": "lookup",
                "asset": record,
            }
            emit_cli_json(payload)
            return int(payload["exit_code"])

        shadows = inv.shadow_hosts()
        ok = len(shadows) == 0
        payload = {
            "ok": ok,
            "exit_code": EXIT_OK if ok else EXIT_PROBLEM,
            "mode": "audit",
            "shadow_count": len(shadows),
            "shadow_hosts": shadows,
        }
        if not ok and args.alert_jsonl is not None:
            alert = build_alert(
                check="inventory",
                severity="medium",
                title="Unmanaged shadow hosts observed",
                summary=f"Detected {len(shadows)} observed host(s) missing inventory.",
                details={"shadow_hosts": shadows},
            )
            AlertSink(jsonl_path=args.alert_jsonl).emit(alert)
        emit_cli_json(payload)
        return int(payload["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
