"""Proactive security posture and misconfiguration JSON normalizer (OCSF v1.1.0).

PROTOTYPE / LAB — pure Python stdlib.
Normalizes posture findings into canonical OCSF Security Finding (`class_uid=2001`,
`event_source="posture_audit"`, `raw_source="posture_audit"`) across 4 scanner families:
  1. `trivy_misconfig` — Trivy IaC/config misconfigurations (`AVDID` / `Misconfigurations`)
  2. `prowler` — Prowler cloud IAM/S3/K8s posture JSON
  3. `dns_tls_dmarc` — DNS/TLS/DMARC hygiene checks (weak/missing DMARC, dangling CNAME, TLS)
  4. `ad_acl_delegation` — Active Directory ACL and Kerberos delegation audits
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

OCSF_VERSION = "1.1.0"
POSTURE_AUDIT_EVENT_SOURCE = "posture_audit"
POSTURE_AUDIT_ALIASES: frozenset[str] = frozenset(
    {"posture_audit", "posture", "misconfiguration"}
)
POSTURE_SCANNER_TYPES: frozenset[str] = frozenset(
    {"trivy_misconfig", "prowler", "dns_tls_dmarc", "ad_acl_delegation"}
)

MAX_JSON_DEPTH = 32
MAX_FIELD_LEN = 4096
MAX_LINE_LEN = 65536

_SEVERITY_MAP: dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "MODERATE": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
    "INFO": 1,
    "UNKNOWN": 1,
}
_DNS_TLS_TYPES: frozenset[str] = frozenset(
    {"dns_hygiene", "tls_hygiene", "dmarc", "dns_tls_dmarc", "dns", "tls", "email_auth"}
)
_AD_ACL_TYPES: frozenset[str] = frozenset(
    {"ad_acl", "ad_delegation", "active_directory_acl", "ad_posture"}
)
_PROWLER_HINT_KEYS: frozenset[str] = frozenset(
    {
        "StatusExtended",
        "ResourceArn",
        "ResourceId",
        "ServiceName",
        "Provider",
        "FindingUniqueId",
        "resource_arn",
        "resource_id",
        "status_extended",
        "service_name",
        "provider",
    }
)
_AD_ACL_HINT_KEYS: frozenset[str] = frozenset(
    {
        "ace_rights",
        "rights",
        "delegation_type",
        "allowed_to_delegate_to",
        "principal",
        "trustee",
    }
)
_DNS_TLS_HINT_KEYS: frozenset[str] = frozenset(
    {
        "dmarc_policy",
        "dangling_cname",
        "cname_target",
        "tls_version",
        "cert_expiry_days",
    }
)


def _check_depth(node: Any, _depth: int = 0) -> None:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Posture audit JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        for val in node.values():
            _check_depth(val, _depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _check_depth(item, _depth + 1)


def _clean_str(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (Mapping, list, tuple)):
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:max_len]


def _strict_optional_int(value: Any, field: str) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise TypeError(f"Expected int for {field!r} (bool rejected)")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        return int(raw)
    raise TypeError(f"Expected int for {field!r}, got {type(value).__name__}")


def _parse_timestamp(value: Any) -> tuple[str, int]:
    if value is None or value == "":
        raise ValueError("Posture audit timestamp is missing")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value)
        if not math.isfinite(epoch) or epoch < 0.0:
            raise ValueError(f"Invalid posture audit epoch timestamp: {value!r}")
        dt = datetime.fromtimestamp(epoch, tz=UTC)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) > 128:
            raise ValueError(f"Invalid posture audit timestamp string: {value!r}")
        try:
            epoch = float(raw)
        except ValueError:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
            dt_parsed: datetime | None = None
            try:
                dt_parsed = datetime.fromisoformat(iso)
            except ValueError:
                for fmt in (
                    "%Y-%m-%d %H:%M:%S.%f",
                    "%Y-%m-%d %H:%M:%S UTC",
                    "%Y-%m-%d %H:%M:%S",
                ):
                    try:
                        dt_parsed = datetime.strptime(raw, fmt)
                        break
                    except ValueError:
                        continue
            if dt_parsed is None:
                raise ValueError(f"Unsupported posture timestamp: {value!r}") from None
            dt = (
                dt_parsed.replace(tzinfo=UTC)
                if dt_parsed.tzinfo is None
                else dt_parsed.astimezone(UTC)
            )
        else:
            if not math.isfinite(epoch) or epoch < 0.0:
                raise ValueError(f"Invalid posture audit epoch timestamp: {value!r}")
            dt = datetime.fromtimestamp(epoch, tz=UTC)
    else:
        raise TypeError(f"Unsupported posture timestamp type: {type(value).__name__}")

    epoch_ms = round(dt.timestamp() * 1000)
    iso_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return iso_utc, epoch_ms


def _map_severity(raw_sev: Any, default_id: int = 3) -> tuple[int, str]:
    if isinstance(raw_sev, bool):
        raise TypeError("severity must not be a bool")
    if isinstance(raw_sev, int):
        if 1 <= raw_sev <= 5:
            names = {1: "INFO", 2: "LOW", 3: "MEDIUM", 4: "HIGH", 5: "CRITICAL"}
            return raw_sev, names[raw_sev]
        raise ValueError(f"severity int must be in 1..5, got {raw_sev}")
    if isinstance(raw_sev, str) and raw_sev.strip():
        upper = raw_sev.strip().upper()
        if upper in _SEVERITY_MAP:
            return _SEVERITY_MAP[upper], upper
    names = {1: "INFO", 2: "LOW", 3: "MEDIUM", 4: "HIGH", 5: "CRITICAL"}
    return default_id, names.get(default_id, "MEDIUM")


def _dedupe_entities(items: Iterable[tuple[str, Any]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for entity_type, raw_value in items:
        if raw_value is None:
            continue
        val = str(raw_value).strip()
        if not val:
            continue
        key = (entity_type, val)
        if key not in seen:
            seen.add(key)
            out.append({"type": entity_type, "value": val})
    return out


def _base_security_finding(
    *,
    time_iso: str,
    time_ms: int,
    severity_id: int,
    metadata: dict[str, Any],
    finding_info: dict[str, Any],
    device: dict[str, Any] | None = None,
    actor: dict[str, Any] | None = None,
    dst_endpoint: dict[str, Any] | None = None,
    file_obj: dict[str, Any] | None = None,
    entities: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "ocsf_version": OCSF_VERSION,
        "class_uid": 2001,
        "class_name": "Security Finding",
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": severity_id,
        "time": time_iso,
        "time_ms": time_ms,
        "raw_source": POSTURE_AUDIT_EVENT_SOURCE,
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "metadata": metadata,
        "device": device or {},
        "actor": actor or {},
        "process": {},
        "src_endpoint": {},
        "dst_endpoint": dst_endpoint or {},
        "network": {},
        "file": file_obj or {},
        "finding_info": finding_info,
        "entities": entities or [],
    }


def _audit_type_value(record: Mapping[str, Any]) -> str:
    for key in ("audit_type", "check_type", "posture_type"):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return ""


def _scanner_hint_is_prowler(record: Mapping[str, Any]) -> bool:
    for key in ("scanner", "tool", "product", "source"):
        val = record.get(key)
        if isinstance(val, str) and "prowler" in val.strip().lower():
            return True
    return False


def _is_trivy_misconfig_record(record: Mapping[str, Any]) -> bool:
    if "AVDID" in record or "Misconfigurations" in record:
        return True
    results = record.get("Results")
    if isinstance(results, Sequence) and not isinstance(results, (str, bytes)):
        has_misconfig = False
        has_vuln = False
        for item in results:
            if isinstance(item, Mapping):
                if "Misconfigurations" in item:
                    has_misconfig = True
                if "Vulnerabilities" in item:
                    has_vuln = True
        return has_misconfig and not has_vuln
    return False


def _is_prowler_record(record: Mapping[str, Any]) -> bool:
    return ("CheckID" in record or "check_id" in record) and (
        any(k in record for k in _PROWLER_HINT_KEYS)
        or _scanner_hint_is_prowler(record)
    )


def _is_dns_tls_dmarc_record(record: Mapping[str, Any]) -> bool:
    if _audit_type_value(record) in _DNS_TLS_TYPES:
        return True
    return any(k in record for k in _DNS_TLS_HINT_KEYS)


def _is_ad_acl_record(record: Mapping[str, Any]) -> bool:
    if _audit_type_value(record) in _AD_ACL_TYPES:
        return True
    has_dn = "distinguished_name" in record or "object_dn" in record
    return has_dn and any(k in record for k in _AD_ACL_HINT_KEYS)


def is_posture_audit_record(record: Mapping[str, Any]) -> bool:
    """Return True for Trivy misconfig, Prowler, DNS/TLS/DMARC, or AD ACL records."""
    if not isinstance(record, Mapping):
        return False
    ev_src = str(record.get("event_source", "")).strip().lower()
    if ev_src in POSTURE_AUDIT_ALIASES:
        return True
    return (
        _is_trivy_misconfig_record(record)
        or _is_prowler_record(record)
        or _is_dns_tls_dmarc_record(record)
        or _is_ad_acl_record(record)
    )


def _detect_scanner(record: Mapping[str, Any]) -> str:
    scanner = str(record.get("scanner", "")).strip().lower()
    if scanner in POSTURE_SCANNER_TYPES:
        return scanner
    if _is_trivy_misconfig_record(record):
        return "trivy_misconfig"
    if _is_prowler_record(record):
        return "prowler"
    if _is_dns_tls_dmarc_record(record):
        return "dns_tls_dmarc"
    if _is_ad_acl_record(record):
        return "ad_acl_delegation"
    raise ValueError(
        f"Unable to identify posture_audit scanner family from keys: {sorted(record)}"
    )


def _normalize_single_trivy_misconfig(
    misconfig: Mapping[str, Any],
    *,
    artifact_name: str | None = None,
    target_name: str | None = None,
    fallback_ts: Any = None,
) -> dict[str, Any]:
    uid = _clean_str(misconfig.get("AVDID") or misconfig.get("ID"))
    if not uid:
        raise ValueError("Trivy misconfiguration requires non-empty 'AVDID' or 'ID'")
    ts_raw = (
        misconfig.get("CreatedAt")
        or misconfig.get("timestamp")
        or misconfig.get("time")
        or fallback_ts
    )
    time_iso, time_ms = _parse_timestamp(ts_raw)
    sev_id, sev_name = _map_severity(misconfig.get("Severity"), default_id=3)
    status = _clean_str(misconfig.get("Status")) or "FAIL"
    title = _clean_str(misconfig.get("Title")) or f"Trivy misconfiguration {uid}"
    message = _clean_str(misconfig.get("Message") or misconfig.get("Description"))
    resolution = _clean_str(misconfig.get("Resolution"))
    path = _clean_str(target_name or misconfig.get("Target") or artifact_name)

    metadata: dict[str, Any] = {
        "product": "Trivy",
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "event_code": "posture:trivy_misconfig",
        "scanner": "trivy_misconfig",
        "severity": sev_name,
        "status": status.upper(),
    }
    if artifact_name:
        metadata["artifact"] = artifact_name
    finding_info: dict[str, Any] = {
        "uid": uid,
        "title": title,
        "category": "misconfiguration",
    }
    if message:
        finding_info["description"] = message
    if resolution:
        finding_info["remediation"] = resolution

    return _base_security_finding(
        time_iso=time_iso,
        time_ms=time_ms,
        severity_id=sev_id,
        metadata=metadata,
        finding_info=finding_info,
        device={"hostname": artifact_name} if artifact_name else {},
        file_obj={"path": path} if path else {},
        entities=_dedupe_entities(
            [("finding", uid), ("host", artifact_name), ("file", path)]
        ),
    )


def _normalize_prowler(record: Mapping[str, Any]) -> dict[str, Any]:
    check_id = _clean_str(record.get("CheckID") or record.get("check_id"))
    if not check_id:
        raise ValueError("Prowler posture record requires non-empty 'CheckID'")
    ts_raw = (
        record.get("Timestamp")
        or record.get("timestamp")
        or record.get("time")
        or record.get("@timestamp")
    )
    time_iso, time_ms = _parse_timestamp(ts_raw)
    sev_id, sev_name = _map_severity(
        record.get("Severity", record.get("severity")), default_id=3
    )
    status = (_clean_str(record.get("Status") or record.get("status")) or "FAIL").upper()
    title = (
        _clean_str(record.get("CheckTitle") or record.get("title"))
        or f"Prowler check {check_id}"
    )
    status_ext = _clean_str(
        record.get("StatusExtended") or record.get("status_extended")
    )
    provider = _clean_str(record.get("Provider") or record.get("provider"))
    service = _clean_str(record.get("ServiceName") or record.get("service_name"))
    region = _clean_str(record.get("Region") or record.get("region"))
    account_id = _clean_str(record.get("AccountId") or record.get("account_id"))
    resource_id = _clean_str(
        record.get("ResourceArn")
        or record.get("ResourceId")
        or record.get("ResourceName")
        or record.get("resource_arn")
        or record.get("resource_id")
    )

    remediation_raw = record.get("Remediation") or record.get("remediation")
    remediation: str | None = None
    if isinstance(remediation_raw, str):
        remediation = _clean_str(remediation_raw)
    elif isinstance(remediation_raw, Mapping):
        rec_obj = remediation_raw.get("Recommendation")
        if isinstance(rec_obj, Mapping):
            remediation = _clean_str(rec_obj.get("Text") or rec_obj.get("Url"))
        else:
            remediation = _clean_str(remediation_raw.get("Text"))

    metadata: dict[str, Any] = {
        "product": "Prowler",
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "event_code": "posture:prowler",
        "scanner": "prowler",
        "severity": sev_name,
        "status": status,
    }
    if provider:
        metadata["provider"] = provider.lower()
    if service:
        metadata["service"] = service.lower()
    if region:
        metadata["region"] = region
    if account_id:
        metadata["account_id"] = account_id
    if resource_id:
        metadata["resource_id"] = resource_id
    if record.get("Compliance") is not None and isinstance(
        record.get("Compliance"), Mapping
    ):
        metadata["compliance"] = {
            str(k): str(v)[:128]
            for k, v in list(record["Compliance"].items())[:16]
        }

    finding_info: dict[str, Any] = {
        "uid": check_id,
        "title": title,
        "category": "cloud_misconfiguration",
    }
    if status_ext:
        finding_info["description"] = status_ext
    if remediation:
        finding_info["remediation"] = remediation

    return _base_security_finding(
        time_iso=time_iso,
        time_ms=time_ms,
        severity_id=sev_id,
        metadata=metadata,
        finding_info=finding_info,
        device={"hostname": resource_id} if resource_id else {},
        entities=_dedupe_entities(
            [
                ("finding", check_id),
                ("resource", resource_id),
                ("service", service),
                ("account", account_id),
            ]
        ),
    )


def _normalize_dns_tls_dmarc(record: Mapping[str, Any]) -> dict[str, Any]:
    domain = _clean_str(record.get("domain") or record.get("hostname"))
    if not domain:
        raise ValueError("DNS/TLS/DMARC posture record requires non-empty 'domain'")
    ts_raw = record.get("timestamp") or record.get("time") or record.get("@timestamp")
    time_iso, time_ms = _parse_timestamp(ts_raw)

    dangling_raw = record.get("dangling_cname")
    dangling = bool(dangling_raw) if isinstance(dangling_raw, bool) else False
    dmarc_policy = _clean_str(record.get("dmarc_policy"))
    cname_target = _clean_str(record.get("cname_target"))
    tls_version = _clean_str(record.get("tls_version"))
    cert_expiry_days = _strict_optional_int(
        record.get("cert_expiry_days"), "cert_expiry_days"
    )

    default_sev = 3
    default_check = "DNS-TLS-HYGIENE"
    default_title = f"DNS/TLS/DMARC posture check for {domain}"
    if dangling:
        default_sev = 4
        default_check = "DNS-DANGLING-CNAME"
        default_title = f"Dangling CNAME detected for {domain}"
    elif dmarc_policy is not None and "p=reject" not in dmarc_policy.lower():
        default_sev = 3
        default_check = "DNS-DMARC-WEAK"
        default_title = f"DMARC policy missing p=reject for {domain}"
    elif (tls_version and tls_version.strip() in {"1.0", "1.1", "TLSv1.0", "TLSv1.1"}) or (
        cert_expiry_days is not None and cert_expiry_days <= 14
    ):
        default_sev = 4
        default_check = "TLS-HYGIENE-RISK"
        default_title = f"TLS hygiene risk for {domain}"

    sev_id, sev_name = _map_severity(record.get("severity"), default_id=default_sev)
    check_id = _clean_str(record.get("check_id")) or default_check
    title = _clean_str(record.get("title")) or default_title
    status = (_clean_str(record.get("status")) or "FAIL").upper()
    remediation = _clean_str(record.get("remediation"))
    description = _clean_str(record.get("description") or record.get("message"))

    metadata: dict[str, Any] = {
        "product": "PostureHygiene",
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "event_code": "posture:dns_tls_dmarc",
        "scanner": "dns_tls_dmarc",
        "severity": sev_name,
        "status": status,
    }
    if dmarc_policy is not None:
        metadata["dmarc_policy"] = dmarc_policy
    if cname_target is not None:
        metadata["cname_target"] = cname_target
    if isinstance(dangling_raw, bool):
        metadata["dangling_cname"] = dangling
    if tls_version is not None:
        metadata["tls_version"] = tls_version
    if cert_expiry_days is not None:
        metadata["cert_expiry_days"] = cert_expiry_days

    finding_info: dict[str, Any] = {
        "uid": check_id,
        "title": title,
        "category": "dns_tls_dmarc",
    }
    if description:
        finding_info["description"] = description
    if remediation:
        finding_info["remediation"] = remediation

    return _base_security_finding(
        time_iso=time_iso,
        time_ms=time_ms,
        severity_id=sev_id,
        metadata=metadata,
        finding_info=finding_info,
        dst_endpoint={"domain": domain},
        entities=_dedupe_entities(
            [("finding", check_id), ("domain", domain), ("domain", cname_target)]
        ),
    )


def _normalize_ad_acl_delegation(record: Mapping[str, Any]) -> dict[str, Any]:
    obj_dn = _clean_str(record.get("object_dn") or record.get("distinguished_name"))
    if not obj_dn:
        raise ValueError("AD ACL/delegation posture record requires 'object_dn'")
    ts_raw = record.get("timestamp") or record.get("time") or record.get("@timestamp")
    time_iso, time_ms = _parse_timestamp(ts_raw)

    principal = _clean_str(record.get("principal") or record.get("trustee"))
    rights_raw = record.get("ace_rights", record.get("rights"))
    ace_rights: list[str] = []
    if isinstance(rights_raw, str) and rights_raw.strip():
        ace_rights = [rights_raw.strip()[:128]]
    elif isinstance(rights_raw, Sequence) and not isinstance(rights_raw, (str, bytes)):
        ace_rights = [str(r).strip()[:128] for r in rights_raw if str(r).strip()]
    delegation_type = _clean_str(record.get("delegation_type"))
    allowed_delegate = record.get("allowed_to_delegate_to")
    allowed_list = (
        [str(x).strip()[:256] for x in allowed_delegate if str(x).strip()]
        if isinstance(allowed_delegate, Sequence)
        and not isinstance(allowed_delegate, (str, bytes))
        else []
    )
    dc = _clean_str(record.get("domain_controller") or record.get("domain"))

    sev_id, sev_name = _map_severity(record.get("severity"), default_id=4)
    check_id = _clean_str(record.get("check_id")) or "AD-ACL-DELEGATION"
    title = (
        _clean_str(record.get("title"))
        or f"Risky AD ACL/delegation on {obj_dn}"
    )
    status = (_clean_str(record.get("status")) or "FAIL").upper()
    remediation = _clean_str(record.get("remediation"))
    description = _clean_str(record.get("description") or record.get("message"))

    metadata: dict[str, Any] = {
        "product": "ADPostureAudit",
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "event_code": "posture:ad_acl_delegation",
        "scanner": "ad_acl_delegation",
        "severity": sev_name,
        "status": status,
        "object_dn": obj_dn,
    }
    if principal:
        metadata["principal"] = principal
    if ace_rights:
        metadata["ace_rights"] = ace_rights
    if delegation_type:
        metadata["delegation_type"] = delegation_type
    if allowed_list:
        metadata["allowed_to_delegate_to"] = allowed_list
    if dc:
        metadata["domain"] = dc

    finding_info: dict[str, Any] = {
        "uid": check_id,
        "title": title,
        "category": "ad_acl_delegation",
    }
    if description:
        finding_info["description"] = description
    if remediation:
        finding_info["remediation"] = remediation

    return _base_security_finding(
        time_iso=time_iso,
        time_ms=time_ms,
        severity_id=sev_id,
        metadata=metadata,
        finding_info=finding_info,
        device={"hostname": dc} if dc else {},
        actor={"user": {"name": principal}} if principal else {},
        entities=_dedupe_entities(
            [
                ("finding", check_id),
                ("ad_object", obj_dn),
                ("user", principal),
                ("host", dc),
            ]
        ),
    )


def normalize_posture_audit_report(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Normalize a posture audit mapping or Trivy misconfig report into OCSF list."""
    if not isinstance(report, Mapping):
        raise TypeError(f"Expected posture mapping, got {type(report).__name__}")
    _check_depth(report)
    scanner = _detect_scanner(report)

    if scanner == "trivy_misconfig":
        if "AVDID" in report or ("ID" in report and "Results" not in report):
            return [_normalize_single_trivy_misconfig(report)]
        artifact_name = _clean_str(report.get("ArtifactName"))
        fallback_ts = (
            report.get("CreatedAt") or report.get("timestamp") or report.get("time")
        )
        if isinstance(report.get("Misconfigurations"), Sequence) and not isinstance(
            report.get("Misconfigurations"), (str, bytes)
        ):
            return [
                _normalize_single_trivy_misconfig(
                    m, artifact_name=artifact_name, fallback_ts=fallback_ts
                )
                for m in report["Misconfigurations"]
                if isinstance(m, Mapping)
            ]
        results = report.get("Results")
        if not isinstance(results, Sequence) or isinstance(results, (str, bytes)):
            raise ValueError(
                "Trivy misconfig report missing 'Results' list or 'AVDID'"
            )
        events: list[dict[str, Any]] = []
        for res in results:
            if not isinstance(res, Mapping):
                continue
            target_name = _clean_str(res.get("Target"))
            misconfigs = res.get("Misconfigurations") or ()
            if not isinstance(misconfigs, Sequence) or isinstance(
                misconfigs, (str, bytes)
            ):
                raise TypeError("Trivy Result 'Misconfigurations' must be a list")
            for item in misconfigs:
                if not isinstance(item, Mapping):
                    raise TypeError("Trivy misconfiguration entry must be a mapping")
                events.append(
                    _normalize_single_trivy_misconfig(
                        item,
                        artifact_name=artifact_name,
                        target_name=target_name,
                        fallback_ts=fallback_ts,
                    )
                )
        return events

    if scanner == "prowler":
        return [_normalize_prowler(report)]
    if scanner == "dns_tls_dmarc":
        return [_normalize_dns_tls_dmarc(report)]
    if scanner == "ad_acl_delegation":
        return [_normalize_ad_acl_delegation(report)]
    raise ValueError(f"Unsupported posture scanner: {scanner!r}")


def normalize_posture_audit(record: Mapping[str, Any] | str) -> dict[str, Any]:
    """Normalize a posture audit JSON string or dict into one OCSF Security Finding."""
    if isinstance(record, str):
        stripped = record.strip()
        if not stripped:
            raise ValueError("Empty posture audit string record")
        if len(stripped) > MAX_LINE_LEN:
            raise ValueError(f"Posture audit string exceeds max length {MAX_LINE_LEN}")
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid posture audit JSON: {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise TypeError("Posture audit JSON must decode to an object")
        record = parsed

    if not isinstance(record, Mapping):
        raise TypeError(
            f"Expected mapping or str for posture_audit record, got {type(record).__name__}"
        )
    findings = normalize_posture_audit_report(record)
    if findings:
        return findings[0]

    ts_raw = record.get("CreatedAt") or record.get("timestamp") or record.get("time")
    time_iso, time_ms = _parse_timestamp(ts_raw)
    artifact_name = _clean_str(record.get("ArtifactName"))
    return _base_security_finding(
        time_iso=time_iso,
        time_ms=time_ms,
        severity_id=1,
        metadata={
            "product": "Trivy",
            "event_source": POSTURE_AUDIT_EVENT_SOURCE,
            "event_code": "posture:trivy_misconfig",
            "scanner": "trivy_misconfig",
            "status": "PASS",
            "misconfiguration_count": 0,
        },
        finding_info={
            "uid": "TRIVY-MISCONFIG-CLEAN",
            "title": "No misconfigurations reported in Trivy scan",
            "category": "misconfiguration",
        },
        device={"hostname": artifact_name} if artifact_name else {},
        entities=_dedupe_entities([("host", artifact_name)]),
    )


def parse_posture_audit_safe(record: Any) -> dict[str, Any]:
    """Parse one posture audit record safely without raising."""
    try:
        event = normalize_posture_audit(record)
        return {"ok": True, "dropped": False, "event": event}
    except Exception as exc:  # noqa: BLE001 — fail closed per record
        return {
            "ok": False,
            "dropped": True,
            "error_type": type(exc).__name__,
            "error": str(exc).strip()[:240] or type(exc).__name__,
        }


def normalize_posture_audit_stream(records: Iterable[Any]) -> dict[str, Any]:
    """Normalize a stream of posture audit records with reconciliation math."""
    events: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    input_count = 0
    for idx, rec in enumerate(records):
        input_count += 1
        res = parse_posture_audit_safe(rec)
        if res["ok"]:
            events.append(res["event"])
        else:
            dropped.append(
                {
                    "index": idx,
                    "error_type": res["error_type"],
                    "error": res["error"],
                }
            )
    assert input_count == len(events) + len(dropped)
    return {
        "schema": "posture_audit_reconciliation_v1",
        "event_source": POSTURE_AUDIT_EVENT_SOURCE,
        "input_count": input_count,
        "normalized_count": len(events),
        "dropped_count": len(dropped),
        "reconciled": True,
        "events": events,
        "dropped": dropped,
    }
