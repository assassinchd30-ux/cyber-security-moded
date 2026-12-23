"""Fetch strictly allowlisted public defensive datasets and normalize to JSONL.

PROTOTYPE / LAB — strictly defensive metadata only (CISA KEV catalog entries
and defensive SigmaHQ detection rules), or synthetic fallback fixtures for
offline testing. Never fetch unapproved URLs or customer/tenant telemetry.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
SIGMAHQ_TARBALL_URL = (
    "https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master"
)
SIGMAHQ_RULE_PREFIX = (
    "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/"
)
APPROVED_EXACT_URLS: frozenset[str] = frozenset({CISA_KEV_URL, SIGMAHQ_TARBALL_URL})
APPROVED_URL_PREFIXES: tuple[str, ...] = (SIGMAHQ_RULE_PREFIX,)
APPROVED_HOSTS: frozenset[str] = frozenset(
    {"www.cisa.gov", "raw.githubusercontent.com", "codeload.github.com"}
)
SIGMA_LEVEL_ORDER: tuple[str, ...] = (
    "informational",
    "low",
    "medium",
    "high",
    "critical",
)
_MAX_SIGMA_RULE_BYTES = 256 * 1024
DEFAULT_SIGMA_SAMPLE_URLS: tuple[str, ...] = (
    SIGMAHQ_RULE_PREFIX + "linux/process_creation/proc_creation_lnx_at_command.yml",
    SIGMAHQ_RULE_PREFIX + "linux/process_creation/proc_creation_lnx_base64_decode.yml",
    SIGMAHQ_RULE_PREFIX + "linux/process_creation/proc_creation_lnx_capa_discovery.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_chroot_execution.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_auditctl_clear_rules.yml",
    SIGMAHQ_RULE_PREFIX + "linux/process_creation/proc_creation_lnx_clear_logs.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_apt_shell_execution.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_awk_shell_spawn.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_bash_interactive_shell.yml",
    SIGMAHQ_RULE_PREFIX
    + "linux/process_creation/proc_creation_lnx_chattr_immutable_removal.yml",
    SIGMAHQ_RULE_PREFIX + "windows/process_creation/proc_creation_win_nltest_recon.yml",
    SIGMAHQ_RULE_PREFIX + "windows/process_creation/proc_creation_win_net_user_add.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_7zip_exfil_dmp_files.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_7zip_password_compression.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_acccheckconsole_execution.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_addinutil_suspicious_cmdline.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_addinutil_uncommon_cmdline.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_adplus_memory_dump.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_amsi_registry_tampering.yml",
    SIGMAHQ_RULE_PREFIX
    + "windows/process_creation/proc_creation_win_attrib_hiding_files.yml",
)
_HIGH_SEVERITY_LEVELS = frozenset({"critical", "high"})
_USER_AGENT = "cyber-security-moded-lab-fetcher/0.1 (defensive research)"


def _slug(value: Any, fallback: str = "unknown") -> str:
    text = str(value or "").strip().lower()
    if not text:
        return fallback
    chars = [ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in text]
    collapsed = "".join(chars).strip("_")
    return collapsed or fallback


def validate_public_url(
    url: str,
    *,
    exact_urls: frozenset[str] = APPROVED_EXACT_URLS,
    url_prefixes: tuple[str, ...] = APPROVED_URL_PREFIXES,
) -> str:
    """Validate that a URL strictly matches the approved public HTTPS allowlist."""
    if not isinstance(url, str):
        raise TypeError(f"Expected URL string, got {type(url).__name__}")
    candidate = url.strip()
    if not candidate:
        raise ValueError("URL must not be blank")

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Disallowed URL scheme {parsed.scheme!r}; HTTPS required")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded URL credentials are not allowed")

    host = (parsed.hostname or "").lower()
    if not host or host not in APPROVED_HOSTS:
        raise ValueError(f"Host {host!r} is not in the approved public host list")

    decoded_path = urllib.parse.unquote(parsed.path)
    segments = [part for part in decoded_path.split("/") if part]
    if any(part == ".." for part in segments) or "\\" in decoded_path:
        raise ValueError(f"Path traversal rejected in URL: {candidate}")

    if candidate in exact_urls:
        return candidate
    if any(candidate.startswith(prefix) for prefix in url_prefixes):
        return candidate

    raise ValueError(f"URL is not on the approved public allowlist: {candidate}")


def fetch_approved_url(
    url: str,
    *,
    timeout: int = 20,
    max_bytes: int = 50 * 1024 * 1024,
) -> bytes:
    """Fetch bytes from an allowlisted HTTPS URL with a strict response size cap."""
    approved = validate_public_url(url)
    request = urllib.request.Request(
        approved,
        headers={"User-Agent": _USER_AGENT},
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(
            f"Response from {approved} exceeded max_bytes limit ({max_bytes})"
        )
    return data


def normalize_cisa_kev(
    payload: Mapping[str, Any],
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Normalize CISA KEV JSON vulnerabilities into build_splits JSONL records."""
    if not isinstance(payload, Mapping):
        raise TypeError("CISA KEV payload must be a mapping")
    vulns = payload.get("vulnerabilities", [])
    if not isinstance(vulns, Sequence) or isinstance(vulns, (str, bytes)):
        raise TypeError("CISA KEV 'vulnerabilities' field must be a list")

    rows: list[dict[str, Any]] = []
    for entry in vulns[: max(0, limit)]:
        if not isinstance(entry, Mapping):
            continue
        cve_id = str(entry.get("cveID", "")).strip() or None
        vendor = _slug(entry.get("vendorProject"), "vendor")
        product = _slug(entry.get("product"), "product")
        family = f"{vendor}:{product}"
        name = str(entry.get("vulnerabilityName", "")).strip()
        desc = str(entry.get("shortDescription", "")).strip()
        action = str(entry.get("requiredAction", "")).strip()
        ransomware = str(entry.get("knownRansomwareCampaignUse", "Unknown")).strip()
        group_id = cve_id if cve_id else f"kev:{family}"

        text_parts = [
            f"Source: CISA KEV advisory {cve_id or 'unspecified'}.",
            f"Affected software: {vendor} {product}.",
        ]
        if name:
            text_parts.append(f"Title: {name}.")
        if desc:
            text_parts.append(f"Summary: {desc}")
        if action:
            text_parts.append(f"Remediation: {action}")
        text_parts.append(f"Known ransomware campaign use: {ransomware}.")

        rows.append(
            {
                "source": "cisa_kev",
                "family": family,
                "cve_id": cve_id,
                "group_id": group_id,
                "text": " ".join(text_parts),
                "label": "high_priority_alert",
            }
        )
    return rows


def _strip_yaml_quotes(value: str) -> str:
    cleaned = value.strip()
    if (
        len(cleaned) >= 2
        and cleaned[0] == cleaned[-1]
        and cleaned[0] in {"'", '"'}
    ):
        return cleaned[1:-1]
    return cleaned


def parse_sigma_yaml_minimal(yaml_text: str) -> dict[str, Any]:
    """Parse defensive metadata fields from a Sigma YAML rule using stdlib only."""
    rule: dict[str, Any] = {"logsource": {}, "tags": []}
    section: str | None = None
    multiline_key: str | None = None
    multiline_parts: list[str] = []

    def _flush_multiline() -> None:
        nonlocal multiline_key, multiline_parts
        if multiline_key is not None:
            rule[multiline_key] = " ".join(multiline_parts).strip()
            multiline_key = None
            multiline_parts = []

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if multiline_key is not None:
            if indent > 0:
                multiline_parts.append(stripped)
                continue
            _flush_multiline()

        if indent == 0 and ":" in stripped:
            section = None
            key, raw_val = stripped.split(":", 1)
            key = key.strip()
            val = raw_val.strip()
            if key in {"logsource", "tags"} and not val:
                section = key
            elif key in {"title", "id", "status", "description", "level"}:
                if val in {"|", ">", "|-", ">-"}:
                    multiline_key = key
                    multiline_parts = []
                else:
                    rule[key] = _strip_yaml_quotes(val)
        elif indent > 0 and section == "logsource" and ":" in stripped:
            sub_key, sub_val = stripped.split(":", 1)
            sub_key = sub_key.strip()
            if sub_key in {"product", "category", "service"}:
                rule["logsource"][sub_key] = _strip_yaml_quotes(sub_val)
        elif indent > 0 and section == "tags" and stripped.startswith("-"):
            tag = _strip_yaml_quotes(stripped[1:])
            if tag:
                rule["tags"].append(tag)

    _flush_multiline()
    return rule


def normalize_sigma_rule(
    rule: Mapping[str, Any],
    source: str = "sigmahq",
) -> dict[str, Any]:
    """Normalize a parsed Sigma rule mapping into the build_splits JSONL schema."""
    if not isinstance(rule, Mapping):
        raise TypeError("Sigma rule must be a mapping")

    rule_id = str(rule.get("id", "")).strip() or "unknown_rule"
    title = str(rule.get("title", "")).strip() or "Untitled Sigma rule"
    description = str(rule.get("description", "")).strip()
    level = str(rule.get("level", "medium")).strip().lower() or "medium"
    logsource = (
        rule.get("logsource") if isinstance(rule.get("logsource"), Mapping) else {}
    )
    product = _slug(logsource.get("product"), "generic")
    category = _slug(logsource.get("category"), "general")
    tags = rule.get("tags") if isinstance(rule.get("tags"), Sequence) else []
    tag_list = [
        str(tag).strip()
        for tag in tags
        if not isinstance(tags, (str, bytes)) and str(tag).strip()
    ]

    family = f"sigma:{product}:{category}"
    label = (
        "high_priority_alert"
        if level in _HIGH_SEVERITY_LEVELS
        else "routine_benign"
    )
    text_parts = [
        f"Source: Sigma detection rule ({product}/{category}).",
        f"Severity: {level}.",
        f"Title: {title}.",
    ]
    if description:
        text_parts.append(f"Description: {description}")
    if tag_list:
        text_parts.append(f"Tags: {', '.join(tag_list)}.")

    return {
        "source": source,
        "family": family,
        "cve_id": None,
        "group_id": f"sigma:{rule_id}",
        "severity": level,
        "text": " ".join(text_parts),
        "label": label,
    }


def extract_sigma_rules_from_tarball(
    tar_bytes: bytes,
    *,
    limit: int = 300,
) -> list[dict[str, Any]]:
    """Extract and stratify Sigma YAML rules in memory without writing archive paths."""
    if limit <= 0:
        return []

    buckets: dict[str, list[dict[str, Any]]] = {
        level: [] for level in SIGMA_LEVEL_ORDER
    }
    seen_ids: set[str] = set()

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as archive:
        members = sorted(
            (m for m in archive.getmembers() if m.isfile()),
            key=lambda m: m.name,
        )
        for member in members:
            name = member.name
            if (
                name.startswith("/")
                or "\\" in name
                or any(part == ".." for part in name.split("/"))
                or "/rules/" not in name
                or not name.endswith((".yml", ".yaml"))
                or member.size > _MAX_SIGMA_RULE_BYTES
            ):
                continue

            handle = archive.extractfile(member)
            if handle is None:
                continue
            raw_text = handle.read(_MAX_SIGMA_RULE_BYTES + 1).decode(
                "utf-8", errors="replace"
            )
            parsed = parse_sigma_yaml_minimal(raw_text)
            if not str(parsed.get("id", "")).strip():
                rel_path = name.split("/rules/", 1)[1]
                parsed["id"] = _slug(rel_path)

            normalized = normalize_sigma_rule(parsed, source="sigmahq")
            gid = normalized["group_id"]
            if gid in seen_ids:
                continue
            seen_ids.add(gid)

            level = str(normalized.get("severity", "medium")).lower()
            bucket_key = level if level in buckets else "medium"
            buckets[bucket_key].append(normalized)

    selected: list[dict[str, Any]] = []
    cursors = dict.fromkeys(SIGMA_LEVEL_ORDER, 0)
    while len(selected) < limit:
        added_this_round = False
        for level in SIGMA_LEVEL_ORDER:
            idx = cursors[level]
            if idx < len(buckets[level]):
                selected.append(buckets[level][idx])
                cursors[level] = idx + 1
                added_this_round = True
                if len(selected) >= limit:
                    break
        if not added_this_round:
            break
    return selected


def build_synthetic_fallback_records(count_per_class: int = 12) -> list[dict[str, Any]]:
    """Build strictly synthetic defensive records for offline testing and dry runs."""
    if count_per_class < 1:
        raise ValueError(f"count_per_class must be >= 1, got {count_per_class}")

    records: list[dict[str, Any]] = []
    for idx in range(count_per_class):
        cve_num = 1000 + idx
        cve_id = f"CVE-2099-{cve_num:04d}"
        if idx % 2 == 0:
            records.append(
                {
                    "source": "synthetic_kev",
                    "family": f"lab_vendor_{idx % 4}:lab_service_{idx % 3}",
                    "cve_id": cve_id,
                    "group_id": cve_id,
                    "text": (
                        f"Source: Synthetic KEV advisory {cve_id}. "
                        f"Critical unpatched service exposure detected on "
                        f"node-{idx:02d}.lab.invalid (192.0.2.{(idx % 200) + 10}). "
                        "Immediate patching, isolation triage, and log review required."
                    ),
                    "label": "high_priority_alert",
                }
            )
        else:
            rule_id = f"syn-high-{idx:04d}"
            records.append(
                {
                    "source": "synthetic_sigma",
                    "family": f"sigma:lab_os_{idx % 3}:process_creation",
                    "cve_id": None,
                    "group_id": f"sigma:{rule_id}",
                    "text": (
                        f"Source: Synthetic Sigma rule {rule_id}. Severity: high. "
                        "Title: Unexpected privileged token modification alert on "
                        f"workstation-{idx:02d}.lab.invalid "
                        f"(198.51.100.{(idx % 200) + 10}). "
                        "Escalate for defensive triage and credential rotation."
                    ),
                    "label": "high_priority_alert",
                }
            )

        benign_id = f"syn-benign-{idx:04d}"
        records.append(
            {
                "source": "synthetic_benign",
                "family": f"sigma:lab_ops_{idx % 3}:healthcheck",
                "cve_id": None,
                "group_id": f"benign:{benign_id}",
                "text": (
                    f"Source: Synthetic routine telemetry {benign_id}. Severity: low. "
                    "Title: Scheduled inventory backup and certificate status check "
                    f"completed cleanly on host-{idx:02d}.lab.invalid "
                    f"(203.0.113.{(idx % 200) + 10}). "
                    "No policy violation or remediation required."
                ),
                "label": "routine_benign",
            }
        )
    return records


def write_jsonl(records: Sequence[Mapping[str, Any]], output_path: Path) -> Path:
    """Write normalized records to JSONL with deterministic key sorting."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for row in records:
            handle.write(json.dumps(dict(row), sort_keys=True) + "\n")
    return output_path


def fetch_and_normalize(
    *,
    raw_dir: Path = Path("data/raw_open"),
    output_path: Path = Path("data/raw_open/open_defensive.jsonl"),
    kev_limit: int = 300,
    sigma_limit: int = 300,
    sigma_urls: Sequence[str] = DEFAULT_SIGMA_SAMPLE_URLS,
    use_sigma_tarball: bool = True,
    synthetic_fallback: bool = False,
) -> list[dict[str, Any]]:
    """Fetch approved public defensive data (or synthetic fallback) into JSONL."""
    if synthetic_fallback:
        records = build_synthetic_fallback_records()
        write_jsonl(records, output_path)
        return records

    raw_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    try:
        kev_bytes = fetch_approved_url(CISA_KEV_URL)
        kev_path = raw_dir / "cisa_kev.json"
        kev_path.write_bytes(kev_bytes)
        kev_payload = json.loads(kev_bytes.decode("utf-8"))
        records.extend(normalize_cisa_kev(kev_payload, limit=kev_limit))

        if use_sigma_tarball:
            tar_bytes = fetch_approved_url(SIGMAHQ_TARBALL_URL)
            tar_path = raw_dir / "sigmahq_master.tar.gz"
            tar_path.write_bytes(tar_bytes)
            records.extend(
                extract_sigma_rules_from_tarball(tar_bytes, limit=sigma_limit)
            )
        else:
            sigma_dir = raw_dir / "sigmahq"
            sigma_dir.mkdir(parents=True, exist_ok=True)
            for idx, rule_url in enumerate(sigma_urls[: max(0, sigma_limit)]):
                rule_bytes = fetch_approved_url(rule_url)
                rule_name = Path(urllib.parse.urlparse(rule_url).path).name
                (sigma_dir / f"{idx:02d}_{rule_name}").write_bytes(rule_bytes)
                parsed_rule = parse_sigma_yaml_minimal(rule_bytes.decode("utf-8"))
                records.append(normalize_sigma_rule(parsed_rule, source="sigmahq"))
    except (urllib.error.URLError, TimeoutError, OSError, tarfile.TarError) as exc:
        raise RuntimeError(
            f"Public open-data fetch failed ({exc}). "
            "Re-run with --synthetic-fallback for offline testing."
        ) from exc

    write_jsonl(records, output_path)
    return records


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch allowlisted public defensive datasets into data/raw_open/ "
            "and normalize to JSONL for data/build_splits.py."
        )
    )
    parser.add_argument(
        "--raw-dir",
        type=Path,
        default=Path("data/raw_open"),
        help="Directory for downloaded public slices (default: data/raw_open)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/raw_open/open_defensive.jsonl"),
        help="Normalized JSONL output path",
    )
    parser.add_argument(
        "--kev-limit",
        type=int,
        default=300,
        help="Maximum CISA KEV entries to normalize (default: 300)",
    )
    parser.add_argument(
        "--sigma-limit",
        type=int,
        default=300,
        help="Maximum SigmaHQ sample rules to extract/fetch (default: 300)",
    )
    parser.add_argument(
        "--sigma-per-file",
        action="store_true",
        help="Fetch individual SigmaHQ sample URLs instead of the master tarball",
    )
    parser.add_argument(
        "--synthetic-fallback",
        action="store_true",
        help="Generate synthetic defensive fallback JSONL offline without network",
    )
    parser.add_argument(
        "--check-url",
        default=None,
        help="Validate a URL against the allowlist and exit without fetching",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.check_url is not None:
        approved = validate_public_url(args.check_url)
        sys.stdout.write(f"ALLOWED: {approved}\n")
        return 0

    records = fetch_and_normalize(
        raw_dir=args.raw_dir,
        output_path=args.output,
        kev_limit=args.kev_limit,
        sigma_limit=args.sigma_limit,
        use_sigma_tarball=not args.sigma_per_file,
        synthetic_fallback=args.synthetic_fallback,
    )
    sys.stdout.write(f"Wrote {len(records)} normalized records to {args.output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
