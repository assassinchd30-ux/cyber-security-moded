"""Deterministic post-model claim-to-evidence grounding verifier.

PROTOTYPE / LAB — strictly defensive hallucination guard executed after L2 or
Tier-3 Tracer output:
- Extracts every cited IOC, IP, hostname/domain, PID, hash, CVE, and event ID
  from structured fields and narrative strings.
- Verifies every claim exists verbatim in the supplied OCSF events and/or
  DuckDB entity subgraph.
- Fails closed on any fabricated entity and routes the rejection to
  `AnalystQueue` (`rejected_by="verifier"`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import Any

from gateway.rev_c_controls import AnalystQueue

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,24})\b"
)
_PID_RE = re.compile(r"(?i)\b(?:pid|process_id|ppid)\s*[=:#]?\s*(\d+)\b")
_EXPLICIT_EVENT_ID_RE = re.compile(
    r"(?i)\b(?:event_id|evt_id)\s*[=:#]\s*([A-Za-z0-9_.:-]+)\b"
)
_SCOPED_EVENT_ID_RE = re.compile(
    r"\b(?:(?:sysmon|zeek|suricata|wazuh|trivy|abusech|passive_canary|event):"
    r"[A-Za-z0-9_.-]+:\d+|OCSF-[A-Z0-9-]+)\b"
)
_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_EXCLUDED_FILE_EXTS: frozenset[str] = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "py",
        "js",
        "ts",
        "json",
        "jsonl",
        "txt",
        "sh",
        "yml",
        "yaml",
        "zip",
        "tar",
        "gz",
        "log",
        "bin",
        "pdf",
        "ps1",
        "bat",
        "cmd",
        "csv",
        "xml",
        "ini",
        "cfg",
        "conf",
        "db",
        "sqlite",
        "duckdb",
    }
)
_STRUCTURED_FIELD_TYPES: tuple[tuple[str, str], ...] = (
    ("ips", "ip"),
    ("hostnames", "hostname"),
    ("domains", "domain"),
    ("pids", "pid"),
    ("event_ids", "event_id"),
    ("hashes", "hash"),
    ("cves", "cve"),
    ("cited_iocs", "ioc"),
    ("iocs", "ioc"),
    ("correlated_entities", "entity"),
)
_NARRATIVE_FIELDS: tuple[str, ...] = (
    "root_cause_summary",
    "defensive_next_step",
    "summary",
    "rationale",
    "description",
    "explanation",
    "evidence_summary",
)
_KNOWN_ENTITY_PREFIXES: frozenset[str] = frozenset(
    {
        "host",
        "hostname",
        "ip",
        "domain",
        "pid",
        "ppid",
        "user",
        "process",
        "file",
        "hash",
        "signature",
        "event",
        "event_id",
        "ioc",
        "cve",
        "url",
        "target",
    }
)


def _is_valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        return False
    return True


def _split_typed_value(raw: str) -> tuple[str | None, str]:
    text = raw.strip()
    if ":" in text:
        prefix, rest = text.split(":", 1)
        if prefix.lower() in _KNOWN_ENTITY_PREFIXES and rest.strip():
            return prefix.lower(), rest.strip()
    return None, text


def _add_value(bucket: set[str], value: Any, *, casefold: bool = False) -> None:
    if value is None or isinstance(value, bool):
        return
    text = str(value).strip()
    if not text:
        return
    if casefold:
        bucket.add(text.rstrip(".").casefold())
    else:
        bucket.add(text)


def extract_evidence_inventory(
    ocsf_events: Sequence[Mapping[str, Any]] = (),
    subgraph: Mapping[str, Any] | None = None,
) -> dict[str, set[str]]:
    """Collect grounded sets of IPs, hostnames, domains, PIDs, event IDs, and IOCs."""
    inv: dict[str, set[str]] = {
        "ips": set(),
        "hostnames": set(),
        "domains": set(),
        "pids": set(),
        "event_ids": set(),
        "hashes": set(),
        "cves": set(),
        "iocs": set(),
        "all_values": set(),
    }

    def _record_entity(etype: str | None, val: Any) -> None:
        if val is None or isinstance(val, bool):
            return
        text = str(val).strip()
        if not text:
            return
        inv["all_values"].add(text)
        inv["all_values"].add(text.rstrip(".").casefold())
        inv["iocs"].add(text.rstrip(".").casefold())
        kind = (etype or "").lower()
        if kind == "ip" or _is_valid_ipv4(text):
            _add_value(inv["ips"], text)
        if kind in {"host", "hostname"}:
            _add_value(inv["hostnames"], text, casefold=True)
        if kind == "domain":
            _add_value(inv["domains"], text, casefold=True)
        if kind in {"pid", "ppid"}:
            _add_value(inv["pids"], text)
        if kind in {"event", "event_id"}:
            _add_value(inv["event_ids"], text)
        if kind == "hash" or _HASH_RE.fullmatch(text):
            _add_value(inv["hashes"], text, casefold=True)
        if kind == "cve" or _CVE_RE.fullmatch(text):
            _add_value(inv["cves"], text, casefold=True)

    for ev in ocsf_events:
        if not isinstance(ev, Mapping):
            continue
        _record_entity("event_id", ev.get("event_id"))
        meta = ev.get("metadata")
        if isinstance(meta, Mapping):
            _record_entity("event_id", meta.get("uid"))
            _record_entity("event_id", meta.get("flow_id"))
            _record_entity("event_id", meta.get("event_code"))
        device = ev.get("device")
        if isinstance(device, Mapping):
            _record_entity("hostname", device.get("hostname"))
            _record_entity("ip", device.get("ip"))
        src = ev.get("src_endpoint")
        if isinstance(src, Mapping):
            _record_entity("ip", src.get("ip"))
            _record_entity("domain", src.get("domain"))
        dst = ev.get("dst_endpoint")
        if isinstance(dst, Mapping):
            _record_entity("ip", dst.get("ip"))
            _record_entity("domain", dst.get("domain"))
        proc = ev.get("process")
        if isinstance(proc, Mapping):
            _record_entity("pid", proc.get("pid"))
            _record_entity("ioc", proc.get("name"))
            parent = proc.get("parent_process")
            if isinstance(parent, Mapping):
                _record_entity("pid", parent.get("pid"))
                _record_entity("ioc", parent.get("name"))
            pfile = proc.get("file")
            if isinstance(pfile, Mapping):
                hashes = pfile.get("hashes")
                if isinstance(hashes, Sequence) and not isinstance(
                    hashes, (str, bytes)
                ):
                    for h_item in hashes:
                        if isinstance(h_item, Mapping):
                            _record_entity("hash", h_item.get("value"))
        file_info = ev.get("file")
        if isinstance(file_info, Mapping):
            _record_entity("ioc", file_info.get("path"))
            hashes = file_info.get("hashes")
            if isinstance(hashes, Sequence) and not isinstance(hashes, (str, bytes)):
                for h_item in hashes:
                    if isinstance(h_item, Mapping):
                        _record_entity("hash", h_item.get("value"))
        net = ev.get("network")
        if isinstance(net, Mapping):
            _record_entity("ioc", net.get("http_uri"))
        finding = ev.get("finding_info")
        if isinstance(finding, Mapping):
            _record_entity("event_id", finding.get("uid"))
            _record_entity("ioc", finding.get("uid"))
            _record_entity("ioc", finding.get("title"))
        raw_entities = ev.get("entities")
        if isinstance(raw_entities, Sequence) and not isinstance(
            raw_entities, (str, bytes)
        ):
            for entry in raw_entities:
                if isinstance(entry, Mapping):
                    etype = str(entry.get("type", "")).strip().lower()
                    val = entry.get("value")
                    _record_entity(etype, val)
                    if etype and val is not None and str(val).strip():
                        inv["all_values"].add(f"{etype}:{str(val).strip()}")
                        inv["all_values"].add(
                            f"{etype}:{str(val).strip()}".rstrip(".").casefold()
                        )

    if isinstance(subgraph, Mapping):
        nodes = subgraph.get("nodes")
        if isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)):
            for node in nodes:
                if not isinstance(node, Mapping):
                    continue
                nid = str(node.get("id", "")).strip()
                ntype = str(node.get("type", "")).strip().lower()
                nval = node.get("value")
                if nid:
                    inv["all_values"].add(nid)
                    inv["all_values"].add(nid.rstrip(".").casefold())
                    prefix, rest = _split_typed_value(nid)
                    _record_entity(prefix or ntype, rest)
                if nval is not None:
                    _record_entity(ntype, nval)
        edges = subgraph.get("edges")
        if isinstance(edges, Sequence) and not isinstance(edges, (str, bytes)):
            for edge in edges:
                if not isinstance(edge, Mapping):
                    continue
                ev_ids = edge.get("event_ids")
                if isinstance(ev_ids, Sequence) and not isinstance(
                    ev_ids, (str, bytes)
                ):
                    for eid in ev_ids:
                        _record_entity("event_id", eid)
        sg_events = subgraph.get("events")
        if isinstance(sg_events, Sequence) and not isinstance(sg_events, (str, bytes)):
            for sg_ev in sg_events:
                if isinstance(sg_ev, Mapping):
                    _record_entity("event_id", sg_ev.get("event_id"))

    return inv


def _scan_text_for_claims(
    text: str,
    add_claim: Any,
    source_field: str,
) -> None:
    for match in _IPV4_RE.finditer(text):
        candidate = match.group(0)
        if _is_valid_ipv4(candidate):
            add_claim("ip", candidate, source_field)
    for match in _DOMAIN_RE.finditer(text):
        candidate = match.group(0)
        tld = candidate.rsplit(".", 1)[-1].lower()
        if tld in _EXCLUDED_FILE_EXTS:
            continue
        if _is_valid_ipv4(candidate):
            continue
        add_claim("domain", candidate, source_field)
    for match in _PID_RE.finditer(text):
        add_claim("pid", match.group(1), source_field)
    for match in _EXPLICIT_EVENT_ID_RE.finditer(text):
        add_claim("event_id", match.group(1), source_field)
    for match in _SCOPED_EVENT_ID_RE.finditer(text):
        add_claim("event_id", match.group(0), source_field)
    for match in _HASH_RE.finditer(text):
        add_claim("hash", match.group(0), source_field)
    for match in _CVE_RE.finditer(text):
        add_claim("cve", match.group(0), source_field)


def extract_claimed_entities(
    model_output: Mapping[str, Any] | str,
) -> list[dict[str, str]]:
    """Extract cited IOCs, IPs, hostnames, PIDs, hashes, CVEs, and event IDs."""
    seen: set[tuple[str, str]] = set()
    claims: list[dict[str, str]] = []

    def _add_claim(claim_type: str, value: str, field: str) -> None:
        cleaned = value.strip()
        if not cleaned:
            return
        dedup_val = (
            cleaned.rstrip(".").casefold()
            if claim_type in {"hostname", "domain", "hash", "cve"}
            else cleaned
        )
        key = (claim_type, dedup_val)
        if key not in seen:
            seen.add(key)
            claims.append({"type": claim_type, "value": cleaned, "field": field})

    if isinstance(model_output, str):
        _scan_text_for_claims(model_output, _add_claim, "raw_text")
        return claims
    if not isinstance(model_output, Mapping):
        raise TypeError(
            "model_output must be a mapping or str, "
            f"got {type(model_output).__name__}"
        )

    for field_name, default_type in _STRUCTURED_FIELD_TYPES:
        raw_val = model_output.get(field_name)
        if raw_val is None:
            continue
        items: Sequence[Any]
        if isinstance(raw_val, Sequence) and not isinstance(raw_val, (str, bytes)):
            items = raw_val
        else:
            items = (raw_val,)
        for entry in items:
            if isinstance(entry, bool) or entry is None:
                continue
            text = str(entry).strip()
            if not text:
                continue
            prefix, rest = _split_typed_value(text)
            if prefix is not None:
                mapped_type = (
                    "hostname"
                    if prefix in {"host", "hostname"}
                    else "event_id"
                    if prefix in {"event", "event_id"}
                    else "pid"
                    if prefix in {"pid", "ppid"}
                    else prefix
                )
                _add_claim(mapped_type, rest, field_name)
            else:
                _add_claim(default_type, text, field_name)

    for narrative_key in _NARRATIVE_FIELDS:
        raw_text = model_output.get(narrative_key)
        if isinstance(raw_text, str) and raw_text.strip():
            _scan_text_for_claims(raw_text, _add_claim, narrative_key)

    return claims


def _is_claim_grounded(claim: Mapping[str, str], inv: Mapping[str, set[str]]) -> bool:
    ctype = claim["type"]
    raw_val = claim["value"].strip()
    folded = raw_val.rstrip(".").casefold()
    if ctype == "ip":
        return raw_val in inv["ips"]
    if ctype == "pid":
        return raw_val in inv["pids"]
    if ctype == "event_id":
        return raw_val in inv["event_ids"] or raw_val in inv["all_values"]
    if ctype == "hostname":
        return folded in inv["hostnames"] or folded in inv["domains"] or (
            folded in inv["all_values"]
        )
    if ctype == "domain":
        return folded in inv["domains"] or folded in inv["hostnames"] or (
            folded in inv["all_values"]
        )
    if ctype == "hash":
        return folded in inv["hashes"]
    if ctype == "cve":
        return folded in inv["cves"] or folded in inv["all_values"]
    return raw_val in inv["all_values"] or folded in inv["all_values"]


def verify_claim_grounding(
    model_output: Mapping[str, Any] | str,
    *,
    ocsf_events: Sequence[Mapping[str, Any]] = (),
    subgraph: Mapping[str, Any] | None = None,
    analyst_queue: AnalystQueue | None = None,
    proposal_id: str | None = None,
) -> dict[str, Any]:
    """Fail closed if any cited entity is absent from the input OCSF/subgraph."""
    inventory = extract_evidence_inventory(ocsf_events, subgraph)
    claims = extract_claimed_entities(model_output)

    grounded_claims: list[dict[str, str]] = []
    fabricated_claims: list[dict[str, str]] = []
    for claim in claims:
        if _is_claim_grounded(claim, inventory):
            grounded_claims.append(claim)
        else:
            fabricated_claims.append(claim)

    grounded = len(fabricated_claims) == 0
    routed = False
    if grounded:
        reason = (
            f"All {len(grounded_claims)} cited claim(s) grounded verbatim in evidence"
        )
    else:
        sample = ", ".join(
            f"{c['type']}={c['value']}" for c in fabricated_claims[:5]
        )
        reason = (
            f"Claim grounding failed: {len(fabricated_claims)} fabricated entity "
            f"citation(s) ({sample})"
        )
        if analyst_queue is not None:
            analyst_queue.enqueue_rejected_proposal(
                {
                    "proposal_id": proposal_id or "claim-verification",
                    "fabricated_claims": fabricated_claims,
                    "checked_count": len(claims),
                },
                rejected_by="verifier",
                reason=reason,
                proposal_type="action",
            )
            routed = True

    return {
        "schema": "claim_grounding_v1",
        "grounded": grounded,
        "checked_count": len(claims),
        "grounded_claims": grounded_claims,
        "fabricated_claims": fabricated_claims,
        "routed_to_analyst_queue": routed,
        "reason": reason,
    }
