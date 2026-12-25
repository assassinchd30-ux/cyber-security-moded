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
from collections import deque
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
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
_USER_RE = re.compile(
    r"(?i)\b(?:user|username|account)\s*[=:#]\s*([A-Za-z0-9_.\\@-]+)\b"
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)
_SENTENCE_SPLIT_RE = re.compile(r"\n+|(?<=[.!?])\s+(?=[A-Z0-9])")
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
_RELATIONAL_CLAIM_FIELDS: tuple[str, ...] = (
    "relational_claims",
    "claim_tuples",
    "event_claims",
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


def _normalize_timestamp(raw: Any) -> str | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _split_typed_value(raw: str) -> tuple[str | None, str]:
    text = raw.strip()
    if ":" in text:
        prefix, rest = text.split(":", 1)
        if prefix.lower() in _KNOWN_ENTITY_PREFIXES and rest.strip():
            return prefix.lower(), rest.strip()
    return None, text


_CITED_FIELD_MAP: dict[str, str] = {
    "ip": "ip",
    "src_ip": "ip",
    "dst_ip": "ip",
    "src_endpoint.ip": "ip",
    "dst_endpoint.ip": "ip",
    "device.ip": "ip",
    "pid": "pid",
    "ppid": "pid",
    "process.pid": "pid",
    "process.ppid": "pid",
    "process.parent_process.pid": "pid",
    "host": "hostname",
    "hostname": "hostname",
    "device.hostname": "hostname",
    "domain": "domain",
    "src_endpoint.domain": "domain",
    "dst_endpoint.domain": "domain",
    "hash": "hash",
    "sha256": "hash",
    "sha1": "hash",
    "md5": "hash",
    "file.hash": "hash",
    "process.hash": "hash",
    "cve": "cve",
    "cve_id": "cve",
    "vulnerability": "cve",
    "user": "user",
    "username": "user",
    "actor.user.name": "user",
    "timestamp": "timestamp",
    "time": "timestamp",
    "utctime": "timestamp",
    "event_id": "event_id",
    "metadata.uid": "event_id",
    "finding_info.uid": "event_id",
    "process.name": "ioc",
    "process.cmd_line": "ioc",
    "file.path": "ioc",
    "metadata.target_image": "ioc",
    "network.http_uri": "ioc",
    "finding_info.title": "ioc",
}
_CLAIM_TYPE_TO_REL_BUCKET: dict[str, str] = {
    "ip": "ips",
    "pid": "pids",
    "hostname": "hostnames",
    "domain": "domains",
    "hash": "hashes",
    "cve": "cves",
    "user": "users",
    "timestamp": "timestamps",
    "event_id": "event_ids",
    "ioc": "iocs",
}


def _normalize_cited_field(field_name: str, value: str) -> str:
    key = field_name.strip().lower()
    if key in _CITED_FIELD_MAP:
        return _CITED_FIELD_MAP[key]
    val = value.strip()
    if _is_valid_ipv4(val):
        return "ip"
    if _HASH_RE.fullmatch(val):
        return "hash"
    if _CVE_RE.fullmatch(val):
        return "cve"
    return "ioc"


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
        "users": set(),
        "timestamps": set(),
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
        if kind == "user":
            _add_value(inv["users"], text, casefold=True)
        if kind in {"timestamp", "time"}:
            _add_value(inv["timestamps"], text)
            norm_ts = _normalize_timestamp(text)
            if norm_ts is not None:
                inv["timestamps"].add(norm_ts)
                inv["all_values"].add(norm_ts)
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
        for ts_key in ("time", "timestamp", "UtcTime"):
            _record_entity("timestamp", ev.get(ts_key))
        actor = ev.get("actor")
        if isinstance(actor, Mapping):
            user_obj = actor.get("user")
            if isinstance(user_obj, Mapping):
                _record_entity("user", user_obj.get("name"))
                _record_entity("user", user_obj.get("uid"))
        _record_entity("user", ev.get("user"))
        meta = ev.get("metadata")
        if isinstance(meta, Mapping):
            _record_entity("event_id", meta.get("uid"))
            _record_entity("event_id", meta.get("flow_id"))
            _record_entity("event_id", meta.get("event_code"))
            _record_entity("ioc", meta.get("target_image"))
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
            _record_entity("ppid", proc.get("ppid"))
            _record_entity("ioc", proc.get("name"))
            _record_entity("ioc", proc.get("cmd_line"))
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
            for key in ("title", "uid", "desc", "description"):
                raw_f = finding.get(key)
                if isinstance(raw_f, str):
                    for cve in _CVE_RE.findall(raw_f):
                        _record_entity("cve", cve)
        vulns = ev.get("vulnerabilities")
        if isinstance(vulns, Sequence) and not isinstance(vulns, (str, bytes)):
            for v_item in vulns:
                if isinstance(v_item, Mapping):
                    for vk in ("cve", "uid", "id"):
                        vv = v_item.get(vk)
                        if isinstance(vv, str):
                            for cve in _CVE_RE.findall(vv):
                                _record_entity("cve", cve)
                elif isinstance(v_item, str):
                    for cve in _CVE_RE.findall(v_item):
                        _record_entity("cve", cve)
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


def extract_relational_evidence(
    ocsf_events: Sequence[Mapping[str, Any]] = (),
    subgraph: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build per-event attribute records and parent-child lineage components."""
    event_records: list[dict[str, set[str]]] = []
    for ev in ocsf_events:
        if not isinstance(ev, Mapping):
            continue
        rec: dict[str, set[str]] = {
            "event_ids": set(),
            "hostnames": set(),
            "pids": set(),
            "ppids": set(),
            "ips": set(),
            "users": set(),
            "timestamps": set(),
            "domains": set(),
            "hashes": set(),
            "cves": set(),
            "iocs": set(),
        }

        def _add_ioc(target: dict[str, set[str]], val: Any) -> None:
            _add_value(target["iocs"], val, casefold=True)

        _add_value(rec["event_ids"], ev.get("event_id"))
        meta = ev.get("metadata")
        if isinstance(meta, Mapping):
            _add_value(rec["event_ids"], meta.get("uid"))
            _add_value(rec["event_ids"], meta.get("flow_id"))
            _add_value(rec["event_ids"], meta.get("event_code"))
            _add_ioc(rec, meta.get("target_image"))
        finding = ev.get("finding_info")
        if isinstance(finding, Mapping):
            _add_value(rec["event_ids"], finding.get("uid"))
            _add_ioc(rec, finding.get("uid"))
            _add_ioc(rec, finding.get("title"))
            for fk in ("title", "uid", "desc", "description"):
                fv = finding.get(fk)
                if isinstance(fv, str):
                    for cve in _CVE_RE.findall(fv):
                        _add_value(rec["cves"], cve, casefold=True)
        vulns = ev.get("vulnerabilities")
        if isinstance(vulns, Sequence) and not isinstance(vulns, (str, bytes)):
            for v_item in vulns:
                if isinstance(v_item, Mapping):
                    for vk in ("cve", "uid", "id"):
                        vv = v_item.get(vk)
                        if isinstance(vv, str):
                            for cve in _CVE_RE.findall(vv):
                                _add_value(rec["cves"], cve, casefold=True)
                elif isinstance(v_item, str):
                    for cve in _CVE_RE.findall(v_item):
                        _add_value(rec["cves"], cve, casefold=True)
        device = ev.get("device")
        if isinstance(device, Mapping):
            _add_value(rec["hostnames"], device.get("hostname"), casefold=True)
            _add_value(rec["ips"], device.get("ip"))
            _add_ioc(rec, device.get("hostname"))
            _add_ioc(rec, device.get("ip"))
        src = ev.get("src_endpoint")
        if isinstance(src, Mapping):
            _add_value(rec["ips"], src.get("ip"))
            _add_value(rec["domains"], src.get("domain"), casefold=True)
            _add_ioc(rec, src.get("ip"))
            _add_ioc(rec, src.get("domain"))
        dst = ev.get("dst_endpoint")
        if isinstance(dst, Mapping):
            _add_value(rec["ips"], dst.get("ip"))
            _add_value(rec["domains"], dst.get("domain"), casefold=True)
            _add_ioc(rec, dst.get("ip"))
            _add_ioc(rec, dst.get("domain"))
        actor = ev.get("actor")
        if isinstance(actor, Mapping):
            user_obj = actor.get("user")
            if isinstance(user_obj, Mapping):
                _add_value(rec["users"], user_obj.get("name"), casefold=True)
                _add_value(rec["users"], user_obj.get("uid"), casefold=True)
        _add_value(rec["users"], ev.get("user"), casefold=True)
        proc = ev.get("process")
        if isinstance(proc, Mapping):
            _add_value(rec["pids"], proc.get("pid"))
            _add_value(rec["ppids"], proc.get("ppid"))
            _add_ioc(rec, proc.get("name"))
            _add_ioc(rec, proc.get("cmd_line"))
            parent = proc.get("parent_process")
            if isinstance(parent, Mapping):
                _add_value(rec["ppids"], parent.get("pid"))
                _add_ioc(rec, parent.get("name"))
            pfile = proc.get("file")
            if isinstance(pfile, Mapping):
                hashes = pfile.get("hashes")
                if isinstance(hashes, Sequence) and not isinstance(
                    hashes, (str, bytes)
                ):
                    for h_item in hashes:
                        if isinstance(h_item, Mapping):
                            _add_value(rec["hashes"], h_item.get("value"), casefold=True)
                            _add_ioc(rec, h_item.get("value"))
        file_info = ev.get("file")
        if isinstance(file_info, Mapping):
            _add_ioc(rec, file_info.get("path"))
            hashes = file_info.get("hashes")
            if isinstance(hashes, Sequence) and not isinstance(hashes, (str, bytes)):
                for h_item in hashes:
                    if isinstance(h_item, Mapping):
                        _add_value(rec["hashes"], h_item.get("value"), casefold=True)
                        _add_ioc(rec, h_item.get("value"))
        net = ev.get("network")
        if isinstance(net, Mapping):
            _add_ioc(rec, net.get("http_uri"))
        for ts_key in ("time", "timestamp", "UtcTime"):
            raw_ts = ev.get(ts_key)
            if raw_ts is not None and not isinstance(raw_ts, bool):
                ts_str = str(raw_ts).strip()
                if ts_str:
                    rec["timestamps"].add(ts_str)
                    norm_ts = _normalize_timestamp(ts_str)
                    if norm_ts is not None:
                        rec["timestamps"].add(norm_ts)
        raw_entities = ev.get("entities")
        if isinstance(raw_entities, Sequence) and not isinstance(
            raw_entities, (str, bytes)
        ):
            for entry in raw_entities:
                if isinstance(entry, Mapping):
                    etype = str(entry.get("type", "")).strip().lower()
                    val = entry.get("value")
                    _add_ioc(rec, val)
                    if etype == "ip":
                        _add_value(rec["ips"], val)
                    elif etype == "user":
                        _add_value(rec["users"], val, casefold=True)
                    elif etype in {"host", "hostname"}:
                        _add_value(rec["hostnames"], val, casefold=True)
                    elif etype == "pid":
                        _add_value(rec["pids"], val)
                    elif etype == "ppid":
                        _add_value(rec["ppids"], val)
                    elif etype == "domain":
                        _add_value(rec["domains"], val, casefold=True)
                    elif etype == "hash":
                        _add_value(rec["hashes"], val, casefold=True)
                    elif etype == "cve":
                        _add_value(rec["cves"], val, casefold=True)
                    elif etype in {"event", "event_id"}:
                        _add_value(rec["event_ids"], val)
        event_records.append(rec)

    if isinstance(subgraph, Mapping):
        sg_events = subgraph.get("events")
        if isinstance(sg_events, Sequence) and not isinstance(sg_events, (str, bytes)):
            if len(sg_events) == len(event_records):
                for rec, sg_ev in zip(event_records, sg_events, strict=True):
                    if isinstance(sg_ev, Mapping):
                        _add_value(rec["event_ids"], sg_ev.get("event_id"))
            else:
                for sg_ev in sg_events:
                    if not isinstance(sg_ev, Mapping):
                        continue
                    eid = sg_ev.get("event_id")
                    sg_ts = _normalize_timestamp(
                        sg_ev.get("time") or sg_ev.get("timestamp")
                    )
                    sg_host = str(sg_ev.get("host", "")).strip().rstrip(".").casefold()
                    for rec in event_records:
                        ts_match = bool(sg_ts and sg_ts in rec["timestamps"])
                        host_match = bool(sg_host and sg_host in rec["hostnames"])
                        if ts_match and (host_match or not sg_host):
                            _add_value(rec["event_ids"], eid)

    n = len(event_records)
    adj: list[set[int]] = [set() for _ in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            ri = event_records[i]
            rj = event_records[j]
            same_host = bool(ri["hostnames"] & rj["hostnames"]) or (
                not ri["hostnames"] and not rj["hostnames"]
            )
            if not same_host:
                continue
            if (ri["pids"] & rj["ppids"]) or (rj["pids"] & ri["ppids"]):
                adj[i].add(j)
                adj[j].add(i)

    visited: set[int] = set()
    components: list[dict[str, set[str]]] = []
    for start in range(n):
        if start in visited:
            continue
        queue: deque[int] = deque([start])
        visited.add(start)
        comp: dict[str, set[str]] = {
            "event_ids": set(),
            "hostnames": set(),
            "pids": set(),
            "ips": set(),
            "users": set(),
            "timestamps": set(),
            "domains": set(),
            "hashes": set(),
            "cves": set(),
            "iocs": set(),
        }
        while queue:
            idx = queue.popleft()
            rec = event_records[idx]
            comp["event_ids"].update(rec["event_ids"])
            comp["hostnames"].update(rec["hostnames"])
            comp["pids"].update(rec["pids"])
            comp["pids"].update(rec["ppids"])
            comp["ips"].update(rec["ips"])
            comp["users"].update(rec["users"])
            comp["timestamps"].update(rec["timestamps"])
            comp["domains"].update(rec["domains"])
            comp["hashes"].update(rec["hashes"])
            comp["cves"].update(rec["cves"])
            comp["iocs"].update(rec["iocs"])
            for nxt in adj[idx]:
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        components.append(comp)

    return {"event_records": event_records, "lineage_components": components}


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


def _extract_relational_tuples(
    model_output: Mapping[str, Any] | str,
) -> list[dict[str, Any]]:
    tuples: list[dict[str, Any]] = []

    def _add_val_to_bucket(bucket: set[str], raw: Any, *, casefold: bool = False) -> None:
        if raw is None or isinstance(raw, bool):
            return
        text = str(raw).strip().rstrip(".,;:")
        if not text:
            return
        bucket.add(text.rstrip(".").casefold() if casefold else text)

    def _build_from_mapping(item: Mapping[str, Any], field_name: str) -> None:
        attrs: dict[str, set[str]] = {
            "event_ids": set(),
            "hostnames": set(),
            "pids": set(),
            "ips": set(),
            "users": set(),
            "timestamps": set(),
        }
        for k in ("event_id",):
            _add_val_to_bucket(attrs["event_ids"], item.get(k))
        for k in ("hostname", "host"):
            _add_val_to_bucket(attrs["hostnames"], item.get(k), casefold=True)
        for k in ("pid", "ppid"):
            _add_val_to_bucket(attrs["pids"], item.get(k))
        for k in ("ip", "src_ip", "dst_ip"):
            _add_val_to_bucket(attrs["ips"], item.get(k))
        for k in ("user", "username"):
            _add_val_to_bucket(attrs["users"], item.get(k), casefold=True)
        for k in ("timestamp", "time"):
            raw_ts = item.get(k)
            if raw_ts is not None and not isinstance(raw_ts, bool):
                ts_norm = _normalize_timestamp(raw_ts)
                _add_val_to_bucket(
                    attrs["timestamps"], ts_norm if ts_norm is not None else raw_ts
                )
        present_kinds = sum(1 for vals in attrs.values() if vals)
        if present_kinds >= 2:
            tuples.append({"source": "structured", "field": field_name, "attrs": attrs})

    def _build_from_narrative(text: str, field_name: str) -> None:
        for sentence in _SENTENCE_SPLIT_RE.split(text):
            sent = sentence.strip()
            if not sent:
                continue
            attrs: dict[str, set[str]] = {
                "event_ids": set(),
                "hostnames": set(),
                "pids": set(),
                "ips": set(),
                "users": set(),
                "timestamps": set(),
            }
            for m in _PID_RE.finditer(sent):
                _add_val_to_bucket(attrs["pids"], m.group(1))
            for m in _EXPLICIT_EVENT_ID_RE.finditer(sent):
                _add_val_to_bucket(attrs["event_ids"], m.group(1))
            for m in _SCOPED_EVENT_ID_RE.finditer(sent):
                _add_val_to_bucket(attrs["event_ids"], m.group(0))
            for m in _IPV4_RE.finditer(sent):
                if _is_valid_ipv4(m.group(0)):
                    _add_val_to_bucket(attrs["ips"], m.group(0))
            for m in _USER_RE.finditer(sent):
                _add_val_to_bucket(attrs["users"], m.group(1), casefold=True)
            for m in _ISO_TS_RE.finditer(sent):
                norm_ts = _normalize_timestamp(m.group(0))
                _add_val_to_bucket(
                    attrs["timestamps"], norm_ts if norm_ts is not None else m.group(0)
                )
            has_anchor = bool(attrs["pids"] or attrs["event_ids"])
            has_context = bool(attrs["ips"] or attrs["users"] or attrs["timestamps"])
            if has_anchor and has_context:
                tuples.append(
                    {
                        "source": "narrative",
                        "field": field_name,
                        "sentence": sent,
                        "attrs": attrs,
                    }
                )

    def _build_from_cited_evidence(raw_ce: Any) -> None:
        if not isinstance(raw_ce, Sequence) or isinstance(raw_ce, (str, bytes)):
            return
        for entry in raw_ce:
            if not isinstance(entry, Mapping):
                continue
            field_raw = entry.get("field")
            eid_raw = entry.get("event_id")
            val_raw = entry.get("value")
            if (
                not isinstance(field_raw, str)
                or not field_raw.strip()
                or not isinstance(eid_raw, str)
                or not eid_raw.strip()
            ):
                continue
            valid_str = isinstance(val_raw, str) and bool(val_raw.strip())
            valid_int = isinstance(val_raw, int) and not isinstance(val_raw, bool)
            if not (valid_str or valid_int):
                continue
            val_str = str(val_raw).strip()
            eid_str = eid_raw.strip()
            ctype = _normalize_cited_field(field_raw, val_str)
            bucket = _CLAIM_TYPE_TO_REL_BUCKET.get(ctype, "iocs")
            if bucket == "event_ids" and val_str == eid_str:
                continue
            attrs: dict[str, set[str]] = {
                "event_ids": {eid_str},
                "hostnames": set(),
                "pids": set(),
                "ips": set(),
                "users": set(),
                "timestamps": set(),
                "domains": set(),
                "hashes": set(),
                "cves": set(),
                "iocs": set(),
            }
            if bucket == "timestamps":
                norm_ts = _normalize_timestamp(val_str)
                _add_val_to_bucket(
                    attrs[bucket], norm_ts if norm_ts is not None else val_str
                )
            elif bucket == "iocs":
                attrs["iocs"].add(val_str.rstrip(".").casefold())
            elif bucket in {"hostnames", "users", "domains", "hashes", "cves"}:
                _add_val_to_bucket(attrs[bucket], val_str, casefold=True)
            else:
                _add_val_to_bucket(attrs[bucket], val_str)
            tuples.append(
                {
                    "source": "cited_evidence",
                    "field": f"cited_evidence:{field_raw.strip()}",
                    "attrs": attrs,
                }
            )

    if isinstance(model_output, str):
        _build_from_narrative(model_output, "raw_text")
        return tuples

    if "cited_evidence" in model_output and model_output.get("cited_evidence") is not None:
        _build_from_cited_evidence(model_output.get("cited_evidence"))

    for field_name in _RELATIONAL_CLAIM_FIELDS:
        raw_claims = model_output.get(field_name)
        if isinstance(raw_claims, Sequence) and not isinstance(
            raw_claims, (str, bytes)
        ):
            for entry in raw_claims:
                if isinstance(entry, Mapping):
                    _build_from_mapping(entry, field_name)
    for narrative_key in _NARRATIVE_FIELDS:
        raw_text = model_output.get(narrative_key)
        if isinstance(raw_text, str) and raw_text.strip():
            _build_from_narrative(raw_text, narrative_key)
    return tuples


def _tuple_matches_component(
    attrs: Mapping[str, set[str]],
    comp: Mapping[str, set[str]],
) -> bool:
    for key in (
        "event_ids",
        "hostnames",
        "pids",
        "ips",
        "users",
        "timestamps",
        "domains",
        "hashes",
        "cves",
        "iocs",
    ):
        required = attrs.get(key)
        if required and not required.issubset(comp[key]):
            return False
    return True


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
            if claim_type in {"hostname", "domain", "hash", "cve", "user"}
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

    if "cited_evidence" in model_output and model_output.get("cited_evidence") is not None:
        raw_ce = model_output.get("cited_evidence")
        if not isinstance(raw_ce, Sequence) or isinstance(raw_ce, (str, bytes)):
            _add_claim("cited_evidence", str(raw_ce)[:64] or "malformed", "cited_evidence")
        else:
            for idx, entry in enumerate(raw_ce):
                if not isinstance(entry, Mapping):
                    _add_claim(
                        "cited_evidence", f"malformed_entry_{idx}", "cited_evidence"
                    )
                    continue
                field_raw = entry.get("field")
                eid_raw = entry.get("event_id")
                val_raw = entry.get("value")
                valid_field = isinstance(field_raw, str) and bool(field_raw.strip())
                valid_eid = isinstance(eid_raw, str) and bool(eid_raw.strip())
                valid_str = isinstance(val_raw, str) and bool(val_raw.strip())
                valid_int = isinstance(val_raw, int) and not isinstance(val_raw, bool)
                if not (valid_field and valid_eid and (valid_str or valid_int)):
                    _add_claim(
                        "cited_evidence", f"malformed_entry_{idx}", "cited_evidence"
                    )
                    continue
                field_clean = str(field_raw).strip()
                val_str = str(val_raw).strip()
                eid_str = str(eid_raw).strip()
                ctype = _normalize_cited_field(field_clean, val_str)
                _add_claim(ctype, val_str, f"cited_evidence:{field_clean}")
                _add_claim("event_id", eid_str, "cited_evidence:event_id")

    for rel_field in _RELATIONAL_CLAIM_FIELDS:
        raw_claims = model_output.get(rel_field)
        if isinstance(raw_claims, Sequence) and not isinstance(
            raw_claims, (str, bytes)
        ):
            for entry in raw_claims:
                if not isinstance(entry, Mapping):
                    continue
                for key, ctype in (
                    ("event_id", "event_id"),
                    ("hostname", "hostname"),
                    ("host", "hostname"),
                    ("pid", "pid"),
                    ("ppid", "pid"),
                    ("ip", "ip"),
                    ("src_ip", "ip"),
                    ("dst_ip", "ip"),
                    ("user", "user"),
                    ("username", "user"),
                    ("timestamp", "timestamp"),
                    ("time", "timestamp"),
                ):
                    val = entry.get(key)
                    if val is not None and not isinstance(val, bool) and str(val).strip():
                        _add_claim(ctype, str(val), rel_field)

    for narrative_key in _NARRATIVE_FIELDS:
        raw_text = model_output.get(narrative_key)
        if isinstance(raw_text, str) and raw_text.strip():
            _scan_text_for_claims(raw_text, _add_claim, narrative_key)

    return claims


def _is_claim_grounded(claim: Mapping[str, str], inv: Mapping[str, set[str]]) -> bool:
    ctype = claim["type"]
    if ctype == "cited_evidence":
        return False
    raw_val = claim["value"].strip()
    folded = raw_val.rstrip(".").casefold()
    if ctype == "ip":
        return raw_val in inv["ips"]
    if ctype == "pid":
        return raw_val in inv["pids"]
    if ctype == "user":
        return folded in inv["users"] or folded in inv["all_values"]
    if ctype == "timestamp":
        norm_ts = _normalize_timestamp(raw_val)
        return raw_val in inv["timestamps"] or (
            norm_ts is not None and norm_ts in inv["timestamps"]
        )
    if ctype == "event_id":
        return raw_val in inv["event_ids"] or raw_val in inv["all_values"]
    if ctype == "hostname":
        return (
            folded in inv["hostnames"]
            or folded in inv["domains"]
            or folded in inv["all_values"]
        )
    if ctype == "domain":
        return (
            folded in inv["domains"]
            or folded in inv["hostnames"]
            or folded in inv["all_values"]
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
    """Fail closed if any cited entity is absent or mixed across unrelated events."""
    inventory = extract_evidence_inventory(ocsf_events, subgraph)
    relational_evidence = extract_relational_evidence(ocsf_events, subgraph)
    components = relational_evidence["lineage_components"]
    claims = extract_claimed_entities(model_output)
    cited_evidence_count = 0
    if isinstance(model_output, Mapping):
        raw_ce = model_output.get("cited_evidence")
        if isinstance(raw_ce, Sequence) and not isinstance(raw_ce, (str, bytes)):
            cited_evidence_count = len(raw_ce)

    grounded_claims: list[dict[str, str]] = []
    fabricated_claims: list[dict[str, str]] = []
    for claim in claims:
        if _is_claim_grounded(claim, inventory):
            grounded_claims.append(claim)
        else:
            fabricated_claims.append(claim)

    relational_violations: list[dict[str, Any]] = []
    for rel_tuple in _extract_relational_tuples(model_output):
        attrs = rel_tuple["attrs"]
        matched = any(_tuple_matches_component(attrs, comp) for comp in components)
        if not matched:
            relational_violations.append(
                {
                    "source": rel_tuple["source"],
                    "field": rel_tuple["field"],
                    "tuple": {k: sorted(v) for k, v in attrs.items() if v},
                    "reason": "cross_event_mix_or_unlinked_lineage",
                }
            )

    grounded = len(fabricated_claims) == 0 and len(relational_violations) == 0
    routed = False
    if grounded:
        reason = (
            f"All {len(grounded_claims)} cited claim(s) grounded verbatim in evidence"
        )
    else:
        parts: list[str] = []
        if fabricated_claims:
            sample = ", ".join(
                f"{c['type']}={c['value']}" for c in fabricated_claims[:5]
            )
            parts.append(
                f"{len(fabricated_claims)} fabricated entity citation(s) ({sample})"
            )
        if relational_violations:
            parts.append(
                f"{len(relational_violations)} relational lineage violation(s)"
            )
        reason = "Claim grounding failed: " + "; ".join(parts)
        if analyst_queue is not None:
            analyst_queue.enqueue_rejected_proposal(
                {
                    "proposal_id": proposal_id or "claim-verification",
                    "fabricated_claims": fabricated_claims,
                    "relational_violations": relational_violations,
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
        "cited_evidence_count": cited_evidence_count,
        "non_vacuous": len(claims) > 0,
        "grounded_claims": grounded_claims,
        "fabricated_claims": fabricated_claims,
        "relational_violations": relational_violations,
        "routed_to_analyst_queue": routed,
        "reason": reason,
    }


def summarize_claim_verification_batch(
    results: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Aggregate claim-grounding results to track non-vacuous coverage and failures."""
    total_rows = len(results)
    grounded_count = sum(1 for r in results if r.get("grounded") is True)
    routed_count = sum(1 for r in results if r.get("routed_to_analyst_queue") is True)
    rows_with_claims = sum(1 for r in results if int(r.get("checked_count", 0)) > 0)
    rows_zero_claims = total_rows - rows_with_claims
    total_checked = sum(int(r.get("checked_count", 0)) for r in results)
    total_fabricated = sum(len(r.get("fabricated_claims", ())) for r in results)
    total_rel_viol = sum(len(r.get("relational_violations", ())) for r in results)
    return {
        "total_rows": total_rows,
        "grounded_count": grounded_count,
        "routed_to_analyst_queue_count": routed_count,
        "rows_with_extracted_claims": rows_with_claims,
        "rows_with_zero_claims_extracted": rows_zero_claims,
        "total_claims_checked": total_checked,
        "total_fabricated_claims": total_fabricated,
        "total_relational_violations": total_rel_viol,
    }
