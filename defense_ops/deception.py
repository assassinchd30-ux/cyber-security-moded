"""Synthetic deception honeytoken and canary registry/verifier (stdlib only).

PROTOTYPE / LAB — strictly defensive deception tooling using synthetic decoy
values ONLY:
- `dns_canary` / `http_canary`: hostnames must end with `.invalid`.
- `ip_decoy`: IPs must belong to RFC 5737 documentation blocks
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- `cred_decoy`: token strings must start with `SYNTH_CANARY_` and never resemble
  real cloud/API/private key material.
- `file_canary`: path must include `decoy` or `canary` and block `..` traversal.

Exit codes: 0 (ok), 1 (honeytoken triggered), 2 (could not check / OpsError).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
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
    load_json_object,
    load_records,
    normalize_hostname,
    utc_now_iso,
    validate_ascii_target_id,
    write_json_atomic,
)

VALID_TOKEN_TYPES: frozenset[str] = frozenset(
    {"dns_canary", "http_canary", "file_canary", "cred_decoy", "ip_decoy"}
)
_RFC5737_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_FORBIDDEN_CRED_PREFIXES: tuple[str, ...] = (
    "AKIA",
    "ASIA",
    "sk-",
    "ghp_",
    "gho_",
    "glpat-",
    "xoxb-",
    "BEGIN PRIVATE KEY",
    "-----BEGIN",
)


def _validate_synthetic_token_value(token_type: str, raw_value: Any) -> str:
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise OpsError("Honeytoken 'value' must be a non-empty string")
    value = raw_value.strip()
    if not value.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise OpsError("Honeytoken 'value' must contain printable ASCII only")

    for prefix in _FORBIDDEN_CRED_PREFIXES:
        if prefix in value:
            raise OpsError(
                f"Real-looking credential marker {prefix!r} rejected; "
                "use synthetic decoy tokens only"
            )

    if token_type in {"dns_canary", "http_canary"}:
        host_part = value
        if token_type == "http_canary" and "://" in value:
            # Extract hostname without importing urllib.parse unnecessarily.
            after_scheme = value.split("://", 1)[1]
            authority = after_scheme.split("/", 1)[0]
            host_part = authority.split(":", 1)[0]
        norm = normalize_hostname(host_part)
        if not norm.endswith(".invalid"):
            raise OpsError(
                f"{token_type} must use a '.invalid' domain, got {value!r}"
            )
        return value.lower() if token_type == "dns_canary" else value

    if token_type == "ip_decoy":
        try:
            addr = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise OpsError(
                f"ip_decoy must be a valid RFC 5737 IPv4 address, got {value!r}"
            ) from exc
        if not any(addr in net for net in _RFC5737_NETWORKS):
            raise OpsError(
                f"ip_decoy {value!r} rejected: must reside in RFC 5737 "
                "(192.0.2.0/24, 198.51.100.0/24, or 203.0.113.0/24)"
            )
        return str(addr)

    if token_type == "cred_decoy":
        if not value.startswith("SYNTH_CANARY_"):
            raise OpsError(
                "cred_decoy must start with 'SYNTH_CANARY_' synthetic prefix"
            )
        if len(value) < len("SYNTH_CANARY_") + 4:
            raise OpsError("cred_decoy must include a synthetic suffix (>= 4 chars)")
        return value

    # file_canary
    if ".." in value or "\\" in value:
        raise OpsError(f"file_canary path traversal rejected: {value!r}")
    lowered = value.lower()
    if "decoy" not in lowered and "canary" not in lowered:
        raise OpsError(
            "file_canary path must explicitly contain 'decoy' or 'canary'"
        )
    return value


def _validate_token_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(entry, Mapping):
        raise OpsError("Honeytoken entry must be a JSON object")
    token_id = validate_ascii_target_id(entry.get("token_id"), "token_id")
    tenant_id = validate_ascii_target_id(entry.get("tenant_id", "lab"), "tenant_id")
    token_type = entry.get("token_type")
    if not isinstance(token_type, str) or token_type.strip().lower() not in (
        VALID_TOKEN_TYPES
    ):
        allowed = ", ".join(sorted(VALID_TOKEN_TYPES))
        raise OpsError(
            f"token_type must be one of ({allowed}), got {token_type!r}"
        )
    norm_type = token_type.strip().lower()
    value = _validate_synthetic_token_value(norm_type, entry.get("value"))

    host_raw = entry.get("host")
    norm_host: str | None = None
    if host_raw is not None and str(host_raw).strip() != "":
        norm_host = normalize_hostname(host_raw)
        if not norm_host or not norm_host.isascii() or ".." in norm_host:
            raise OpsError(f"Invalid decoy host metadata: {host_raw!r}")

    description = str(entry.get("description", "synthetic lab honeytoken")).strip()
    digest = hashlib.sha256(f"{norm_type}:{value}".encode("ascii")).hexdigest()
    return {
        "token_id": token_id,
        "tenant_id": tenant_id,
        "token_type": norm_type,
        "value": value,
        "value_sha256": digest,
        "host": norm_host,
        "description": description[:200],
        "synthetic_only": True,
        "registered_at": str(entry.get("registered_at") or utc_now_iso()),
    }


def _collect_event_strings(node: Any, out: list[str], _depth: int = 0) -> None:
    if _depth > 32:
        raise OpsError("Event JSON nesting depth exceeded during deception check")
    if isinstance(node, str):
        if node.strip():
            out.append(node)
    elif isinstance(node, Mapping):
        for val in node.values():
            _collect_event_strings(val, out, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _collect_event_strings(item, out, _depth + 1)


class HoneytokenRegistry:
    """In-memory and JSON-persisted synthetic honeytoken/canary registry."""

    def __init__(self) -> None:
        self._tokens: dict[str, dict[str, Any]] = {}

    def register_token(
        self,
        *,
        token_id: str,
        token_type: str,
        value: str,
        tenant_id: str = "lab",
        host: str | None = None,
        description: str = "synthetic lab honeytoken",
    ) -> dict[str, Any]:
        """Validate and register one strictly synthetic honeytoken."""
        record = _validate_token_entry(
            {
                "token_id": token_id,
                "tenant_id": tenant_id,
                "token_type": token_type,
                "value": value,
                "host": host,
                "description": description,
            }
        )
        self._tokens[record["token_id"]] = record
        return copy.deepcopy(record)

    def list_tokens(self) -> list[dict[str, Any]]:
        """Return registered honeytokens sorted by token_id."""
        return [copy.deepcopy(self._tokens[k]) for k in sorted(self._tokens)]

    def to_dict(self) -> dict[str, Any]:
        """Serialize registry to a JSON-safe dictionary."""
        return {
            "schema": "honeytoken_registry_v1",
            "synthetic_only": True,
            "token_count": len(self._tokens),
            "tokens": self.list_tokens(),
        }

    def save(self, path: Path) -> Path:
        """Atomically persist the registry JSON file."""
        return write_json_atomic(Path(path), self.to_dict())

    @classmethod
    def load(cls, path: Path) -> HoneytokenRegistry:
        """Load and strictly re-validate every synthetic token from disk."""
        payload = load_json_object(Path(path))
        raw_tokens = payload.get("tokens")
        if not isinstance(raw_tokens, list):
            raise OpsError(f"Registry file {path} missing 'tokens' list")
        registry = cls()
        for entry in raw_tokens:
            validated = _validate_token_entry(entry)
            registry._tokens[validated["token_id"]] = validated
        return registry

    def verify_events(
        self,
        events: Sequence[Mapping[str, Any]],
        *,
        alert_sink: AlertSink | None = None,
    ) -> dict[str, Any]:
        """Check telemetry events for any access to registered synthetic canaries."""
        if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
            raise OpsError("events must be a sequence of JSON objects")

        hits: list[dict[str, Any]] = []
        for idx, ev in enumerate(events):
            if not isinstance(ev, Mapping):
                raise OpsError(f"Event at index {idx} must be a JSON object")
            strings: list[str] = []
            _collect_event_strings(ev, strings)
            joined_lower = "\n".join(strings).lower()
            joined_raw = "\n".join(strings)

            ev_tenant = ev.get("tenant_id")
            for token_id in sorted(self._tokens):
                tok = self._tokens[token_id]
                if ev_tenant is not None and str(ev_tenant).strip() != tok["tenant_id"]:
                    continue
                val = tok["value"]
                matched = False
                if tok["token_type"] in {"dns_canary", "http_canary", "file_canary"}:
                    matched = val.lower() in joined_lower
                else:
                    matched = val in joined_raw
                if matched:
                    hit = {
                        "event_index": idx,
                        "token_id": token_id,
                        "tenant_id": tok["tenant_id"],
                        "token_type": tok["token_type"],
                        "value": val,
                        "value_sha256": tok["value_sha256"],
                        "passive_canary": True,
                        "severity": "high",
                    }
                    hits.append(hit)
                    if alert_sink is not None:
                        alert = build_alert(
                            "deception",
                            "high",
                            f"Synthetic honeytoken triggered: {token_id}",
                            (
                                f"Observed {tok['token_type']} canary "
                                f"({tok['value_sha256'][:12]}) in event index {idx}."
                            ),
                            details=hit,
                            tainted=False,
                        )
                        alert_sink.emit(alert)

        triggered = len(hits) > 0
        return {
            "schema": "deception_verify_v1",
            "status": "triggered" if triggered else "ok",
            "exit_code": EXIT_PROBLEM if triggered else EXIT_OK,
            "events_checked": len(events),
            "token_count": len(self._tokens),
            "triggered_count": len(hits),
            "hits": hits,
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m defense_ops.deception",
        description=(
            "Synthetic honeytoken/canary registry and telemetry verifier "
            "(RFC 5737 / .invalid / SYNTH_CANARY_ only; exit 0=ok, 1=hit, 2=error)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="Register a synthetic honeytoken.")
    reg.add_argument("--registry", type=Path, required=True)
    reg.add_argument("--token-id", required=True)
    reg.add_argument("--type", dest="token_type", required=True)
    reg.add_argument("--value", required=True)
    reg.add_argument("--tenant", default="lab")
    reg.add_argument("--host", default=None)
    reg.add_argument("--description", default="synthetic lab honeytoken")

    ver = sub.add_parser("verify", help="Verify events against honeytoken registry.")
    ver.add_argument("--registry", type=Path, required=True)
    ver.add_argument("--events", type=Path, required=True)
    ver.add_argument("--alert-out", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run honeytoken register/verify CLI returning exit code 0, 1, or 2."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "register":
            if args.registry.is_file():
                reg = HoneytokenRegistry.load(args.registry)
            else:
                reg = HoneytokenRegistry()
            record = reg.register_token(
                token_id=args.token_id,
                token_type=args.token_type,
                value=args.value,
                tenant_id=args.tenant,
                host=args.host,
                description=args.description,
            )
            reg.save(args.registry)
            emit_cli_json({"status": "registered", "token": record})
            return EXIT_OK

        reg = HoneytokenRegistry.load(args.registry)
        events = load_records(args.events)
        sink = AlertSink(jsonl_path=args.alert_out) if args.alert_out else None
        result = reg.verify_events(events, alert_sink=sink)
        emit_cli_json(result)
        return int(result["exit_code"])
    except OpsError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
