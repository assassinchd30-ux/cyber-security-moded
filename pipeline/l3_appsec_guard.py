"""Pure-stdlib ReDoS-safe L3 AppSec defensive guard across 11 attack classes.

PROTOTYPE / LAB — strictly defensive analyzer over normalized HTTP/API OCSF
v1.1.0 events. Uses bounded input slicing, multi-pass URL/HTML/null-byte
canonicalization (catching double-encoded `%252e%252e%252f` bypasses),
linear-time bounded regexes, and verbatim `cited_evidence` grounding (every
cited substring is guaranteed to appear verbatim in the raw input field).

Attack classes covered (11):
  1. `sqli`
  2. `xss`
  3. `ssrf`
  4. `path_traversal_lfi`
  5. `xxe`
  6. `ssti`
  7. `cmd_ldap_injection`
  8. `http_request_smuggling`
  9. `prototype_pollution`
  10. `graphql_abuse`
  11. `deser_open_redirect`
"""

from __future__ import annotations

import html
import ipaddress
import json
import math
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

APPSEC_ATTACK_CLASSES: tuple[str, ...] = (
    "sqli",
    "xss",
    "ssrf",
    "path_traversal_lfi",
    "xxe",
    "ssti",
    "cmd_ldap_injection",
    "http_request_smuggling",
    "prototype_pollution",
    "graphql_abuse",
    "deser_open_redirect",
)

DEFAULT_MAX_SCAN_CHARS = 8192
DEFAULT_MAX_DECODE_PASSES = 3
DEFAULT_MAX_GRAPHQL_BATCH = 10
DEFAULT_MAX_GRAPHQL_ALIASES = 20
DEFAULT_HIGH_CONFIDENCE_THRESHOLD = 0.85

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_METADATA_HOST_RE = re.compile(
    r"(?i)(?:\b169\.254\.169\.254\b|\b169\.254\.170\.2\b"
    r"|\bmetadata\.google\.internal\b|\bmetadata\.goog\b|\b100\.100\.100\.200\b)"
)
_SSRF_INTERNAL_URL_RE = re.compile(
    r"(?i)\b(?:https?|gopher|file|dict)://"
    r"(?:127(?:\.\d{1,3}){3}|localhost|0\.0\.0\.0|\[::1\]"
    r"|10(?:\.\d{1,3}){3}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
    r"|192\.168(?:\.\d{1,3}){2})"
    r"(?::\d{1,5})?(?:/|\b)"
)
_REDIRECT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "return_to",
        "returnurl",
        "return",
        "continue",
        "goto",
        "dest",
        "url",
    }
)
_GRAPHQL_ALIAS_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{0,32}\s*:\s*[A-Za-z_]")
_TOKEN_SPLIT_RE = re.compile(r"[\s&\"',;{}\[\]]+")

_CLASS_META: dict[str, tuple[str, str, str, float]] = {
    "sqli": ("high", "OWASP:A03", "T1190", 0.92),
    "xss": ("high", "OWASP:A03", "T1059.007", 0.90),
    "ssrf": ("critical", "OWASP:A10", "T1552.005", 0.94),
    "path_traversal_lfi": ("high", "OWASP:A01", "T1083", 0.93),
    "xxe": ("critical", "OWASP:A05", "T1190", 0.94),
    "ssti": ("critical", "OWASP:A03", "T1190", 0.92),
    "cmd_ldap_injection": ("critical", "OWASP:A03", "T1059", 0.93),
    "http_request_smuggling": ("critical", "OWASP:A05", "T1190", 0.96),
    "prototype_pollution": ("high", "OWASP:A08", "T1190", 0.91),
    "graphql_abuse": ("medium", "OWASP:A04", "T1595", 0.88),
    "deser_open_redirect": ("high", "OWASP:A08", "T1190", 0.91),
}

# Bounded linear-time regex signatures (no nested quantifiers).
_PATTERN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sqli",
        re.compile(
            r"(?i)(?:\bunion\s+(?:all\s+)?select\b"
            r"|'\s*(?:or|and)\s+(?:1\s*=\s*1|true\b|'[^']{1,16}'\s*=\s*'[^']{1,16}')"
            r"|\b(?:or|and)\s+1\s*=\s*1\b"
            r"|;\s*(?:drop|delete|truncate|alter)\s+(?:table|from|database)\b"
            r"|\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d{1,5}"
            r"|\bwaitfor\s+delay\s+['\"]\d)"
        ),
        "SQL injection syntax detected",
    ),
    (
        "xss",
        re.compile(
            r"(?i)(?:<\s*script(?:\s|>)"
            r"|\bjavascript\s*:"
            r"|\bon(?:error|load|mouseover|focus)\s*=\s*[\"']?[A-Za-z_(])"
        ),
        "Cross-site scripting pattern detected",
    ),
    (
        "path_traversal_lfi",
        re.compile(
            r"(?i)(?:\.\./|\.\.\\"
            r"|/etc/(?:passwd|shadow|proc/self/environ)"
            r"|\\windows\\win\.ini|\bwin\.ini\b|\bboot\.ini\b)"
        ),
        "Path traversal or LFI indicator detected",
    ),
    (
        "xxe",
        re.compile(
            r"(?i)(?:<!doctype\b[^>]{0,200}\["
            r"|<!entity\b[^>]{0,120}\b(?:system|public)\b)"
        ),
        "XML external entity declaration detected",
    ),
    (
        "ssti",
        re.compile(
            r"(?i)(?:\{\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}\}"
            r"|\$\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}"
            r"|#\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}"
            r"|__class__\s*\.?\s*__mro__|__subclasses__|__globals__"
            r"|T\(java\.lang\.Runtime\))"
        ),
        "Server-side template injection payload detected",
    ),
    (
        "cmd_ldap_injection",
        re.compile(
            r"(?i)(?:(?:;|\||&&)\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|chmod)\b"
            r"|\$\([^)]{1,64}\)"
            r"|\)\s*\(\s*\|\s*\([A-Za-z0-9_.-]{1,32}\s*=\s*\*"
            r"|\(\|\([A-Za-z0-9_.-]{1,32}=\*\)\))"
        ),
        "OS command or LDAP filter injection detected",
    ),
    (
        "prototype_pollution",
        re.compile(
            r"(?i)(?:__proto__"
            r"|constructor\s*\.\s*prototype"
            r"|constructor\s*\[\s*[\"']prototype[\"']\s*\])"
        ),
        "JavaScript prototype pollution key detected",
    ),
    (
        "deser_open_redirect",
        re.compile(
            r"(?:rO0AB[A-Za-z0-9+/=]{0,40}"
            r"|!!python/object(?:/apply|/new)?\b"
            r"|O:\d{1,5}:\"[A-Za-z0-9_\\]{1,64}\":\d{1,5}:)"
        ),
        "Insecure deserialization marker detected",
    ),
)


def canonicalize_http_input(
    text: str,
    *,
    max_passes: int = DEFAULT_MAX_DECODE_PASSES,
    max_len: int = DEFAULT_MAX_SCAN_CHARS,
) -> str:
    """Bounded multi-pass URL/HTML/null-byte canonicalization (ReDoS-safe)."""
    if not isinstance(text, str):
        return ""
    if isinstance(max_passes, bool) or not isinstance(max_passes, int) or max_passes < 1:
        raise ValueError("max_passes must be a strict int >= 1")
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 1:
        raise ValueError("max_len must be a strict int >= 1")

    cur = text[:max_len]
    for _ in range(max_passes):
        nxt = cur.replace("\x00", "")
        nxt = urllib.parse.unquote(nxt)
        nxt = html.unescape(nxt)
        nxt = nxt.replace("\x00", "")
        if nxt == cur:
            break
        cur = nxt[:max_len]
    return cur


def _is_rfc5737_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(ip in net for net in _RFC5737_NETS)


def _extract_verbatim_citation(
    raw: str,
    match_text: str,
    *,
    max_passes: int,
    max_len: int,
) -> str:
    """Guarantee cited_evidence is an exact verbatim substring of raw input."""
    bounded_raw = raw[:max_len]
    if not bounded_raw:
        return ""
    if match_text and match_text in bounded_raw:
        return match_text
    # Case-insensitive verbatim check.
    if match_text:
        idx = bounded_raw.lower().find(match_text.lower())
        if idx >= 0:
            return bounded_raw[idx : idx + len(match_text)]
    # Locate the shortest raw token whose canonicalized text contains match_text.
    if match_text:
        target_low = match_text.lower()
        candidates = [tok for tok in _TOKEN_SPLIT_RE.split(bounded_raw) if tok]
        candidates.sort(key=len)
        for tok in candidates:
            if "=" in tok:
                _, val = tok.split("=", 1)
                val_canon = canonicalize_http_input(
                    val, max_passes=max_passes, max_len=max_len
                )
                if val and target_low in val_canon.lower() and val in bounded_raw:
                    return val[:200]
            tok_canon = canonicalize_http_input(
                tok, max_passes=max_passes, max_len=max_len
            )
            if target_low in tok_canon.lower() and tok in bounded_raw:
                return tok[:200]
    return bounded_raw[: min(200, len(bounded_raw))]


def _make_finding(
    *,
    attack_class: str,
    field: str,
    raw_value: str,
    match_text: str,
    reason: str,
    max_passes: int,
    max_len: int,
    confidence: float | None = None,
) -> AppSecFinding:
    severity, owasp, mitre, default_conf = _CLASS_META[attack_class]
    cited = _extract_verbatim_citation(
        raw_value, match_text, max_passes=max_passes, max_len=max_len
    )
    return AppSecFinding(
        attack_class=attack_class,
        severity=severity,
        confidence=default_conf if confidence is None else float(confidence),
        field=field,
        cited_evidence=cited,
        canonical_match=match_text[:200],
        owasp=owasp,
        mitre=mitre,
        reason=reason,
    )


@dataclass(frozen=True)
class AppSecFinding:
    """One grounded L3 AppSec detection with verbatim cited_evidence."""

    attack_class: str
    severity: str
    confidence: float
    field: str
    cited_evidence: str
    canonical_match: str
    owasp: str
    mitre: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AppSecVerdict:
    """Aggregate L3 AppSec verdict for one event or batch."""

    schema: str
    malicious: bool
    max_severity: str
    max_confidence: float
    attack_classes: list[str]
    findings: list[AppSecFinding]
    events_scanned: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "malicious": self.malicious,
            "max_severity": self.max_severity,
            "max_confidence": self.max_confidence,
            "attack_classes": list(self.attack_classes),
            "findings": [f.to_dict() for f in self.findings],
            "events_scanned": self.events_scanned,
        }


class L3AppSecGuard:
    """Deterministic ReDoS-safe L3 AppSec analyzer over HTTP/API OCSF events."""

    def __init__(
        self,
        *,
        max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
        max_decode_passes: int = DEFAULT_MAX_DECODE_PASSES,
        max_graphql_batch_size: int = DEFAULT_MAX_GRAPHQL_BATCH,
        max_graphql_aliases: int = DEFAULT_MAX_GRAPHQL_ALIASES,
        high_confidence_threshold: float = DEFAULT_HIGH_CONFIDENCE_THRESHOLD,
        trusted_redirect_hosts: Sequence[str] = (),
    ) -> None:
        if (
            isinstance(max_scan_chars, bool)
            or not isinstance(max_scan_chars, int)
            or max_scan_chars < 64
        ):
            raise ValueError("max_scan_chars must be a strict int >= 64")
        if (
            isinstance(max_decode_passes, bool)
            or not isinstance(max_decode_passes, int)
            or max_decode_passes < 1
        ):
            raise ValueError("max_decode_passes must be a strict int >= 1")
        if (
            isinstance(max_graphql_batch_size, bool)
            or not isinstance(max_graphql_batch_size, int)
            or max_graphql_batch_size < 2
        ):
            raise ValueError("max_graphql_batch_size must be a strict int >= 2")
        if (
            isinstance(max_graphql_aliases, bool)
            or not isinstance(max_graphql_aliases, int)
            or max_graphql_aliases < 2
        ):
            raise ValueError("max_graphql_aliases must be a strict int >= 2")
        if isinstance(high_confidence_threshold, bool) or not isinstance(
            high_confidence_threshold, (int, float)
        ):
            raise TypeError("high_confidence_threshold must be a finite float")
        thr = float(high_confidence_threshold)
        if not math.isfinite(thr) or not 0.0 < thr <= 1.0:
            raise ValueError("high_confidence_threshold must be in (0.0, 1.0]")

        self.max_scan_chars = max_scan_chars
        self.max_decode_passes = max_decode_passes
        self.max_graphql_batch_size = max_graphql_batch_size
        self.max_graphql_aliases = max_graphql_aliases
        self.high_confidence_threshold = thr
        self.trusted_redirect_hosts: frozenset[str] = frozenset(
            str(h).strip().lower() for h in trusted_redirect_hosts if str(h).strip()
        )

    def _scan_text_patterns(
        self,
        *,
        field: str,
        raw_value: str,
        findings: list[AppSecFinding],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        if not raw_value:
            return
        bounded_raw = raw_value[: self.max_scan_chars]
        canon = canonicalize_http_input(
            bounded_raw,
            max_passes=self.max_decode_passes,
            max_len=self.max_scan_chars,
        )
        for attack_class, pattern, reason in _PATTERN_RULES:
            match = pattern.search(canon)
            if match is None:
                continue
            dedupe_key = (attack_class, field)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            findings.append(
                _make_finding(
                    attack_class=attack_class,
                    field=field,
                    raw_value=bounded_raw,
                    match_text=match.group(0),
                    reason=reason,
                    max_passes=self.max_decode_passes,
                    max_len=self.max_scan_chars,
                )
            )

    def _check_ssrf(
        self,
        *,
        field: str,
        raw_value: str,
        findings: list[AppSecFinding],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        if not raw_value:
            return
        bounded_raw = raw_value[: self.max_scan_chars]
        canon = canonicalize_http_input(
            bounded_raw,
            max_passes=self.max_decode_passes,
            max_len=self.max_scan_chars,
        )
        match = _METADATA_HOST_RE.search(canon)
        reason = "Cloud metadata SSRF target detected"
        if match is None:
            match = _SSRF_INTERNAL_URL_RE.search(canon)
            reason = "Internal/loopback SSRF URL target detected"
        if match is None:
            return
        matched_text = match.group(0)
        parsed = urllib.parse.urlsplit(matched_text)
        host = parsed.hostname or matched_text
        if _is_rfc5737_ip(host):
            return
        dedupe_key = ("ssrf", field)
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        findings.append(
            _make_finding(
                attack_class="ssrf",
                field=field,
                raw_value=bounded_raw,
                match_text=matched_text,
                reason=reason,
                max_passes=self.max_decode_passes,
                max_len=self.max_scan_chars,
            )
        )

    def _check_smuggling(
        self,
        network: Mapping[str, Any],
        findings: list[AppSecFinding],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        raw_headers = network.get("http_raw_headers")
        headers_map = network.get("http_headers")
        cl_values: list[str] = []
        te_values: list[str] = []
        raw_entries: list[str] = []

        if isinstance(raw_headers, Sequence) and not isinstance(
            raw_headers, (str, bytes)
        ):
            for pair in raw_headers:
                if (
                    isinstance(pair, Sequence)
                    and not isinstance(pair, (str, bytes))
                    and len(pair) == 2
                ):
                    name = str(pair[0]).strip()
                    val = str(pair[1]).strip()
                    line = f"{name}: {val}"
                    low = name.lower()
                    if low == "content-length":
                        cl_values.append(val)
                        raw_entries.append(line)
                    elif low == "transfer-encoding":
                        te_values.append(val)
                        raw_entries.append(line)
        elif isinstance(headers_map, Mapping):
            for key, val in headers_map.items():
                low = str(key).strip().lower()
                vals = (
                    [str(v).strip() for v in val]
                    if isinstance(val, list)
                    else [str(val).strip()]
                )
                if low == "content-length":
                    cl_values.extend(vals)
                    raw_entries.extend(f"{key}: {v}" for v in vals)
                elif low == "transfer-encoding":
                    te_values.extend(vals)
                    raw_entries.extend(f"{key}: {v}" for v in vals)

        reason: str | None = None
        if cl_values and te_values:
            reason = "Conflicting Content-Length and Transfer-Encoding headers"
        elif len(cl_values) > 1:
            reason = "Duplicate Content-Length headers detected"
        elif any("," in v for v in cl_values):
            reason = "Multiple comma-separated Content-Length values detected"
        elif len(te_values) > 1:
            reason = "Duplicate Transfer-Encoding headers detected"
        elif any(
            "chunked" in v.lower() and v.strip().lower() != "chunked"
            for v in te_values
        ):
            reason = "Obfuscated Transfer-Encoding header detected"

        if reason and ("http_request_smuggling", "network.http_headers") not in seen_keys:
            seen_keys.add(("http_request_smuggling", "network.http_headers"))
            raw_joined = "\n".join(raw_entries)[: self.max_scan_chars]
            findings.append(
                _make_finding(
                    attack_class="http_request_smuggling",
                    field="network.http_headers",
                    raw_value=raw_joined,
                    match_text=raw_entries[0],
                    reason=reason,
                    max_passes=1,
                    max_len=self.max_scan_chars,
                )
            )

    def _check_graphql(
        self,
        *,
        path: str,
        query: str,
        body: str,
        findings: list[AppSecFinding],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        is_gql_path = "graphql" in path.lower()
        for field_name, raw_text in (
            ("network.http_query", query),
            ("network.http_body_snippet", body),
        ):
            if not raw_text:
                continue
            bounded = raw_text[: self.max_scan_chars]
            canon = canonicalize_http_input(
                bounded,
                max_passes=self.max_decode_passes,
                max_len=self.max_scan_chars,
            )
            if (
                (is_gql_path or "query" in canon.lower() or "{" in canon)
                and ("__schema" in canon or "__type(" in canon or "__type " in canon)
                and ("graphql_abuse", field_name) not in seen_keys
            ):
                token = "__schema" if "__schema" in canon else "__type"
                seen_keys.add(("graphql_abuse", field_name))
                findings.append(
                    _make_finding(
                        attack_class="graphql_abuse",
                        field=field_name,
                        raw_value=bounded,
                        match_text=token,
                        reason="GraphQL introspection probe detected",
                        max_passes=self.max_decode_passes,
                        max_len=self.max_scan_chars,
                    )
                )
                continue

            if field_name == "network.http_body_snippet":
                stripped = bounded.strip()
                if stripped.startswith("["):
                    try:
                        parsed = json.loads(stripped)
                    except (json.JSONDecodeError, RecursionError):
                        parsed = None
                    if (
                        isinstance(parsed, list)
                        and len(parsed) >= self.max_graphql_batch_size
                        and all(
                            isinstance(item, Mapping) and "query" in item
                            for item in parsed
                        )
                        and ("graphql_abuse", field_name) not in seen_keys
                    ):
                        seen_keys.add(("graphql_abuse", field_name))
                        findings.append(
                            _make_finding(
                                attack_class="graphql_abuse",
                                field=field_name,
                                raw_value=bounded,
                                match_text='"query"',
                                reason=(
                                    f"GraphQL batching abuse ({len(parsed)} ops >= "
                                    f"{self.max_graphql_batch_size})"
                                ),
                                max_passes=1,
                                max_len=self.max_scan_chars,
                            )
                        )
                        continue
                if is_gql_path or "query" in canon.lower():
                    aliases = _GRAPHQL_ALIAS_RE.findall(canon)
                    if (
                        len(aliases) >= self.max_graphql_aliases
                        and ("graphql_abuse", field_name) not in seen_keys
                    ):
                        seen_keys.add(("graphql_abuse", field_name))
                        findings.append(
                            _make_finding(
                                attack_class="graphql_abuse",
                                field=field_name,
                                raw_value=bounded,
                                match_text=aliases[0],
                                reason=(
                                    f"GraphQL alias flooding ({len(aliases)} >= "
                                    f"{self.max_graphql_aliases})"
                                ),
                                max_passes=self.max_decode_passes,
                                max_len=self.max_scan_chars,
                            )
                        )

    def _check_open_redirect(
        self,
        *,
        query: str,
        request_host: str,
        findings: list[AppSecFinding],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        if not query:
            return
        bounded_q = query[: self.max_scan_chars]
        host_norm = request_host.strip().lower().split(":", 1)[0]
        trusted = self.trusted_redirect_hosts | ({host_norm} if host_norm else set())

        for part in bounded_q.split("&"):
            if "=" not in part:
                continue
            raw_k, raw_v = part.split("=", 1)
            key_low = urllib.parse.unquote(raw_k).strip().lower()
            if key_low not in _REDIRECT_PARAM_NAMES:
                continue
            canon_v = canonicalize_http_input(
                raw_v,
                max_passes=self.max_decode_passes,
                max_len=self.max_scan_chars,
            ).strip()
            target_host = ""
            if canon_v.lower().startswith(("http://", "https://")):
                target_host = (urllib.parse.urlsplit(canon_v).hostname or "").lower()
            elif canon_v.startswith("//"):
                target_host = (
                    urllib.parse.urlsplit(f"https:{canon_v}").hostname or ""
                ).lower()
            if target_host and target_host not in trusted:
                dedupe_key = ("deser_open_redirect", "network.http_query")
                if dedupe_key in seen_keys:
                    return
                seen_keys.add(dedupe_key)
                findings.append(
                    _make_finding(
                        attack_class="deser_open_redirect",
                        field="network.http_query",
                        raw_value=bounded_q,
                        match_text=raw_v if raw_v in bounded_q else part,
                        reason=f"External open redirect to untrusted host {target_host}",
                        max_passes=self.max_decode_passes,
                        max_len=self.max_scan_chars,
                    )
                )
                return

    def inspect_event(self, event: Mapping[str, Any]) -> AppSecVerdict:
        """Inspect one normalized OCSF event across all 11 AppSec classes."""
        if not isinstance(event, Mapping):
            raise TypeError(f"Expected mapping OCSF event, got {type(event).__name__}")
        raw_src = str(event.get("event_source") or event.get("raw_source") or "").lower()
        class_uid = event.get("class_uid")
        if raw_src not in {"http_api", "waf_http"} and class_uid != 4002:
            return AppSecVerdict(
                schema="l3_appsec_verdict_v1",
                malicious=False,
                max_severity="low",
                max_confidence=0.0,
                attack_classes=[],
                findings=[],
                events_scanned=0,
            )

        network = event.get("network")
        if not isinstance(network, Mapping):
            network = {}
        dst = event.get("dst_endpoint")
        request_host = (
            str(dst.get("domain", "")) if isinstance(dst, Mapping) else ""
        )
        if not request_host and isinstance(network.get("http_headers"), Mapping):
            h_val = network["http_headers"].get("host")
            if isinstance(h_val, str):
                request_host = h_val

        uri = str(network.get("http_uri", "") or "")
        path = str(network.get("http_path", "") or "")
        query = str(network.get("http_query", "") or "")
        body = str(network.get("http_body_snippet", "") or "")
        ua = str(network.get("http_user_agent", "") or "")

        findings: list[AppSecFinding] = []
        seen_keys: set[tuple[str, str]] = set()

        # Scan URL/path, query, body, and user-agent with bounded linear regexes.
        for field_name, val in (
            ("network.http_path", path),
            ("network.http_query", query),
            ("network.http_body_snippet", body),
            ("network.http_user_agent", ua),
        ):
            self._scan_text_patterns(
                field=field_name,
                raw_value=val,
                findings=findings,
                seen_keys=seen_keys,
            )
        # Fallback if uri holds query/path not broken out.
        if uri and not path and not query:
            self._scan_text_patterns(
                field="network.http_uri",
                raw_value=uri,
                findings=findings,
                seen_keys=seen_keys,
            )

        # SSRF checks ONLY query/body/uri params (never src_endpoint.ip or Host).
        for field_name, val in (
            ("network.http_query", query),
            ("network.http_body_snippet", body),
        ):
            self._check_ssrf(
                field=field_name,
                raw_value=val,
                findings=findings,
                seen_keys=seen_keys,
            )
        # Also catch metadata host injected in path (e.g. /proxy/169.254.169.254).
        if path and _METADATA_HOST_RE.search(
            canonicalize_http_input(
                path, max_passes=self.max_decode_passes, max_len=self.max_scan_chars
            )
        ):
            self._check_ssrf(
                field="network.http_path",
                raw_value=path,
                findings=findings,
                seen_keys=seen_keys,
            )

        self._check_smuggling(network, findings, seen_keys)
        self._check_graphql(
            path=path or uri,
            query=query,
            body=body,
            findings=findings,
            seen_keys=seen_keys,
        )
        self._check_open_redirect(
            query=query,
            request_host=request_host,
            findings=findings,
            seen_keys=seen_keys,
        )

        if not findings:
            return AppSecVerdict(
                schema="l3_appsec_verdict_v1",
                malicious=False,
                max_severity="low",
                max_confidence=0.0,
                attack_classes=[],
                findings=[],
                events_scanned=1,
            )

        max_sev = max(
            (f.severity for f in findings),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
        )
        max_conf = max(f.confidence for f in findings)
        classes = sorted({f.attack_class for f in findings})
        return AppSecVerdict(
            schema="l3_appsec_verdict_v1",
            malicious=True,
            max_severity=max_sev,
            max_confidence=round(max_conf, 6),
            attack_classes=classes,
            findings=findings,
            events_scanned=1,
        )

    def inspect_batch(self, events: Sequence[Mapping[str, Any]]) -> AppSecVerdict:
        """Inspect a batch of OCSF events and aggregate grounded AppSec findings."""
        all_findings: list[AppSecFinding] = []
        scanned = 0
        for ev in events:
            verdict = self.inspect_event(ev)
            scanned += verdict.events_scanned
            all_findings.extend(verdict.findings)

        if not all_findings:
            return AppSecVerdict(
                schema="l3_appsec_verdict_v1",
                malicious=False,
                max_severity="low",
                max_confidence=0.0,
                attack_classes=[],
                findings=[],
                events_scanned=scanned,
            )

        max_sev = max(
            (f.severity for f in all_findings),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
        )
        max_conf = max(f.confidence for f in all_findings)
        classes = sorted({f.attack_class for f in all_findings})
        return AppSecVerdict(
            schema="l3_appsec_verdict_v1",
            malicious=True,
            max_severity=max_sev,
            max_confidence=round(max_conf, 6),
            attack_classes=classes,
            findings=all_findings,
            events_scanned=scanned,
        )
