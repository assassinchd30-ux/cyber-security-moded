"""Pure-stdlib ReDoS-safe deterministic Sigma and YARA-lite rule engine.

PROTOTYPE / LAB — strictly defensive matcher operating over normalized OCSF
v1.1.0 events. Supports structured Sigma-style `selection` / `filter` rules
(`equals`, `contains`, `startswith`, `endswith`, bounded `regex`, `all`/`any`,
negation) and YARA-lite literal/hex byte patterns (`??` wildcard).
Every `RuleMatch` guarantees exact verbatim `cited_evidence` substrings.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

DEFAULT_MAX_SCAN_CHARS = 8192
DEFAULT_MAX_REGEX_LEN = 256
DEFAULT_MAX_HEX_BYTES = 256
DEFAULT_HIGH_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})

_SEVERITY_RANK: dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_VALID_OPS: frozenset[str] = frozenset(
    {"equals", "contains", "startswith", "endswith", "regex"}
)
_VALID_MODIFIERS: frozenset[str] = frozenset({"all", "any", "not", "cased"})

# Reject nested quantifiers, consecutive quantifiers, and backreferences.
_NESTED_QUANT_RE = re.compile(r"\([^)]*[+*?][^)]*\)[+*?{]")
_CONSEC_QUANT_RE = re.compile(r"[+*?}]\s*[+*?]")
_BACKREF_RE = re.compile(r"\\[1-9]")
_HEX_BYTE_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{2}$")


@dataclass(frozen=True)
class RuleMatch:
    """One deterministic rule hit with exact verbatim cited evidence."""

    rule_id: str
    title: str
    rule_type: str
    severity: str
    mitre_attack: str
    mitre_tags: list[str]
    event_index: int
    cited_evidence: list[dict[str, str]]
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuleEvalResult:
    """Batch evaluation result emitted by `DeterministicRuleEngine`."""

    matched: bool
    total_events_evaluated: int
    total_rules_evaluated: int
    match_count: int
    high_severity_match_count: int
    max_severity: str | None
    matched_rule_ids: list[str]
    mitre_tags: list[str]
    matches: list[RuleMatch]

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "total_events_evaluated": self.total_events_evaluated,
            "total_rules_evaluated": self.total_rules_evaluated,
            "match_count": self.match_count,
            "high_severity_match_count": self.high_severity_match_count,
            "max_severity": self.max_severity,
            "matched_rule_ids": list(self.matched_rule_ids),
            "mitre_tags": list(self.mitre_tags),
            "matches": [m.to_dict() for m in self.matches],
        }


def _compile_safe_regex(
    pattern: str,
    *,
    cased: bool = False,
    max_regex_len: int = DEFAULT_MAX_REGEX_LEN,
) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("Regex pattern must be a non-empty string")
    if len(pattern) > max_regex_len:
        raise ValueError(
            f"Regex pattern exceeds max length {max_regex_len}: {len(pattern)}"
        )
    if (
        _NESTED_QUANT_RE.search(pattern)
        or _CONSEC_QUANT_RE.search(pattern)
        or _BACKREF_RE.search(pattern)
    ):
        raise ValueError(f"Unsafe regex pattern rejected (ReDoS guard): {pattern!r}")
    flags = 0 if cased else re.IGNORECASE
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc


def _resolve_field_values(
    event: Mapping[str, Any],
    field_path: str,
) -> list[tuple[str, Any]]:
    """Resolve dotted path across nested dicts and lists of dicts."""
    parts = [p for p in field_path.split(".") if p]
    if not parts:
        return []
    current: list[tuple[str, Any]] = [("", event)]
    for part in parts:
        nxt: list[tuple[str, Any]] = []
        for prefix, obj in current:
            if isinstance(obj, Mapping) and part in obj:
                child_path = f"{prefix}.{part}" if prefix else part
                val = obj[part]
                if isinstance(val, list) and not all(
                    isinstance(x, (str, int, float, bool)) for x in val
                ):
                    for idx, elem in enumerate(val):
                        nxt.append((f"{child_path}[{idx}]", elem))
                else:
                    nxt.append((child_path, val))
            elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes)):
                for idx, elem in enumerate(obj):
                    if isinstance(elem, Mapping) and part in elem:
                        child_path = f"{prefix}[{idx}].{part}" if prefix else part
                        nxt.append((child_path, elem[part]))
        current = nxt
        if not current:
            break
    # Flatten scalar list leaves (e.g. metadata.privileges).
    out: list[tuple[str, Any]] = []
    for path, val in current:
        if isinstance(val, list):
            for elem in val:
                out.append((path, elem))
        else:
            out.append((path, val))
    return out


def _iter_all_string_leaves(
    node: Any,
    prefix: str = "",
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(node, str):
        if prefix and node:
            out.append((prefix, node))
    elif isinstance(node, Mapping):
        for k, v in node.items():
            child = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_iter_all_string_leaves(v, child))
    elif isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        for idx, elem in enumerate(node):
            child = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            out.extend(_iter_all_string_leaves(elem, child))
    return out


def _dedupe_evidence(items: Sequence[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for entry in items:
        key = (entry["field"], entry["value"])
        if key not in seen and entry["value"]:
            seen.add(key)
            out.append({"field": entry["field"], "value": entry["value"]})
    return out


def _parse_predicate_key(raw_key: str) -> tuple[str, str, set[str]]:
    segments = [seg.strip() for seg in raw_key.split("|") if seg.strip()]
    if not segments:
        raise ValueError(f"Empty Sigma predicate key: {raw_key!r}")
    field_path = segments[0]
    op = "equals"
    modifiers: set[str] = set()
    for seg in segments[1:]:
        low = seg.lower()
        if low in _VALID_OPS:
            op = low
        elif low in _VALID_MODIFIERS:
            modifiers.add(low)
        else:
            raise ValueError(f"Unsupported Sigma operator/modifier {seg!r} in {raw_key!r}")
    return field_path, op, modifiers


def _match_scalar(
    actual_path: str,
    actual_val: Any,
    *,
    op: str,
    expected: Any,
    cased: bool,
    max_scan_chars: int,
    compiled_regex: re.Pattern[str] | None,
) -> dict[str, str] | None:
    if actual_val is None:
        return None
    if isinstance(actual_val, bool):
        if op == "equals" and isinstance(expected, bool) and actual_val is expected:
            return {"field": actual_path, "value": str(actual_val)}
        return None
    raw_str = str(actual_val)[:max_scan_chars]
    if op == "regex":
        if compiled_regex is None:
            return None
        match = compiled_regex.search(raw_str)
        if match is not None:
            return {"field": actual_path, "value": match.group(0)}
        return None

    needle = str(expected)
    if not needle:
        return None
    hay = raw_str if cased else raw_str.lower()
    tgt = needle if cased else needle.lower()

    if op == "equals":
        if hay == tgt:
            return {"field": actual_path, "value": raw_str}
        return None
    if op == "contains":
        idx = hay.find(tgt)
        if idx >= 0:
            return {"field": actual_path, "value": raw_str[idx : idx + len(needle)]}
        return None
    if op == "startswith":
        if hay.startswith(tgt):
            return {"field": actual_path, "value": raw_str[: len(needle)]}
        return None
    if op == "endswith":
        if hay.endswith(tgt):
            return {"field": actual_path, "value": raw_str[len(raw_str) - len(needle) :]}
        return None
    return None


def _compile_hex_pattern(raw_hex: str) -> list[int | None]:
    tokens = [tok for tok in raw_hex.strip().replace("-", " ").split() if tok]
    if not tokens:
        raise ValueError("YARA-lite hex pattern must not be empty")
    if len(tokens) > DEFAULT_MAX_HEX_BYTES:
        raise ValueError(
            f"YARA-lite hex pattern exceeds max {DEFAULT_MAX_HEX_BYTES} bytes"
        )
    pattern: list[int | None] = []
    for tok in tokens:
        if tok == "??":
            pattern.append(None)
        elif _HEX_BYTE_TOKEN_RE.fullmatch(tok):
            pattern.append(int(tok, 16))
        else:
            raise ValueError(f"Invalid YARA-lite hex byte token: {tok!r}")
    return pattern


def _hex_pattern_to_text_regex(byte_pattern: Sequence[int | None]) -> re.Pattern[str]:
    parts: list[str] = []
    for item in byte_pattern:
        if item is None:
            parts.append(r"[0-9a-fA-F]{2}")
        else:
            parts.append(f"{item:02x}")
    # Match compact hex (4d5a) or space/colon-separated hex (4D 5A).
    return re.compile(r"[\s:]{0,2}".join(parts), re.IGNORECASE)


def _match_hex_in_raw_string(
    raw_str: str,
    byte_pattern: Sequence[int | None],
    text_regex: re.Pattern[str],
    *,
    max_scan_chars: int,
) -> str | None:
    bounded = raw_str[:max_scan_chars]
    if not bounded:
        return None
    # 1. Match literal hex-encoded representation directly in field text.
    text_match = text_regex.search(bounded)
    if text_match is not None:
        return text_match.group(0)

    # 2. Match UTF-8 bytes of the raw field string; return verbatim substring.
    pat_len = len(byte_pattern)
    raw_bytes = bounded.encode("utf-8")
    limit = len(raw_bytes) - pat_len
    if limit < 0:
        return None
    for start in range(limit + 1):
        ok = True
        for offset, expected_byte in enumerate(byte_pattern):
            if expected_byte is not None and raw_bytes[start + offset] != expected_byte:
                ok = False
                break
        if ok:
            try:
                decoded = raw_bytes[start : start + pat_len].decode("utf-8")
            except UnicodeDecodeError:
                # Expand to enclosing valid UTF-8 codepoint boundaries.
                lo = start
                hi = start + pat_len
                while lo > 0 and (raw_bytes[lo] & 0xC0) == 0x80:
                    lo -= 1
                while hi < len(raw_bytes) and (raw_bytes[hi] & 0xC0) == 0x80:
                    hi += 1
                decoded = raw_bytes[lo:hi].decode("utf-8", errors="ignore")
            if decoded and decoded in bounded:
                return decoded
    return None


BUILTIN_AD_AND_CORE_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "RULE-AD-KERBEROASTING",
        "title": "Kerberoasting RC4 TGS Request (non-machine SPN)",
        "description": (
            "Detects Windows Security 4769 Kerberos TGS requests using RC4 (0x17/23) "
            "for non-machine, non-krbtgt service accounts."
        ),
        "rule_type": "sigma",
        "severity": "high",
        "mitre_attack": "T1558.003",
        "mitre_tags": ["T1558.003"],
        "selection": {
            "raw_source": "win_security_evtx",
            "metadata.event_code": "win_security:4769",
            "metadata.ticket_encryption_type": ["0x17", "23"],
            "metadata.service_name|regex": r".+",
        },
        "filter": [
            {"metadata.service_name|endswith": "$"},
            {"metadata.service_name|equals": "krbtgt"},
            {"metadata.status_code|regex": r"^0x[1-9a-fA-F]"},
        ],
    },
    {
        "rule_id": "RULE-AD-ASREP-ROASTING",
        "title": "AS-REP Roasting Kerberos TGT Pre-Auth Disabled",
        "description": (
            "Detects Windows Security 4768 TGT requests with PreAuthType=0 "
            "for non-machine accounts."
        ),
        "rule_type": "sigma",
        "severity": "high",
        "mitre_attack": "T1558.004",
        "mitre_tags": ["T1558.004"],
        "selection": {
            "raw_source": "win_security_evtx",
            "metadata.event_code": "win_security:4768",
            "metadata.pre_auth_type": ["0", "0x0"],
        },
        "filter": [
            {"metadata.target_user|endswith": "$"},
            {"metadata.status_code|regex": r"^0x[1-9a-fA-F]"},
        ],
    },
    {
        "rule_id": "RULE-AD-DCSYNC",
        "title": "DCSync Directory Replication GUID from Non-DC Account",
        "description": (
            "Detects Windows Security 4662 events requesting DS-Replication-Get-Changes "
            "GUIDs from a non-machine, non-SYSTEM account."
        ),
        "rule_type": "sigma",
        "severity": "critical",
        "mitre_attack": "T1003.006",
        "mitre_tags": ["T1003.006"],
        "selection": {
            "raw_source": "win_security_evtx",
            "metadata.event_code": "win_security:4662",
            "metadata.properties|contains": [
                "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                "89e95b76-444d-4c62-991a-0facbeda640c",
            ],
        },
        "filter": [
            {"metadata.subject_user|endswith": "$"},
            {
                "metadata.subject_user|equals": [
                    "SYSTEM",
                    "LOCAL SERVICE",
                    "NETWORK SERVICE",
                ]
            },
        ],
    },
    {
        "rule_id": "RULE-AD-GPO-ACL-MOD",
        "title": "Active Directory GPO or ACL Modification",
        "description": (
            "Detects Windows Security 5136 directory service modifications targeting "
            "groupPolicyContainer/domainDNS objects or nTSecurityDescriptor/GPO attributes."
        ),
        "rule_type": "sigma",
        "severity": "high",
        "mitre_attack": "T1484.001",
        "mitre_tags": ["T1484.001"],
        "selection": {
            "raw_source": "win_security_evtx",
            "metadata.event_code": "win_security:5136",
            "any": [
                {
                    "metadata.object_class|contains": [
                        "groupPolicyContainer",
                        "domainDNS",
                    ]
                },
                {
                    "metadata.attribute_ldap_display_name|equals": [
                        "nTSecurityDescriptor",
                        "gPCFileSysPath",
                        "gPLink",
                        "gPCMachineExtensionNames",
                        "gPCUserExtensionNames",
                    ]
                },
            ],
        },
        "filter": [
            {"metadata.subject_user|endswith": "$"},
        ],
    },
    {
        "rule_id": "RULE-LINUX-AUDIT-TAMPER",
        "title": "Linux auditd Rules Flushed or Disabled",
        "description": (
            "Detects Linux auditd executions invoking auditctl to delete or disable "
            "audit rules."
        ),
        "rule_type": "sigma",
        "severity": "critical",
        "mitre_attack": "T1562.001",
        "mitre_tags": ["T1562.001"],
        "selection": {
            "raw_source": "linux_auditd",
            "process.cmd_line|regex": (
                r"(?i)\bauditctl\s+(?:-[A-Za-z]*D\b|--delete-all\b|-e\s*0\b)"
            ),
        },
    },
)


class DeterministicRuleEngine:
    """Pure-stdlib, ReDoS-safe deterministic Sigma and YARA-lite rule evaluator."""

    def __init__(
        self,
        rules: Sequence[Mapping[str, Any]] | None = None,
        *,
        include_builtins: bool = True,
        max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
        max_regex_len: int = DEFAULT_MAX_REGEX_LEN,
        high_severities: frozenset[str] = DEFAULT_HIGH_SEVERITIES,
    ) -> None:
        if (
            isinstance(max_scan_chars, bool)
            or not isinstance(max_scan_chars, int)
            or max_scan_chars < 1
        ):
            raise ValueError("max_scan_chars must be a strict int >= 1")
        if (
            isinstance(max_regex_len, bool)
            or not isinstance(max_regex_len, int)
            or max_regex_len < 1
        ):
            raise ValueError("max_regex_len must be a strict int >= 1")

        self.max_scan_chars = max_scan_chars
        self.max_regex_len = max_regex_len
        self.high_severities = frozenset(s.lower() for s in high_severities)

        combined_raw: list[Mapping[str, Any]] = []
        if include_builtins:
            combined_raw.extend(BUILTIN_AD_AND_CORE_RULES)
        if rules is not None:
            combined_raw.extend(rules)
        self._rules: list[dict[str, Any]] = [
            self._compile_rule(rule) for rule in combined_raw
        ]

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def _compile_sigma_block(self, block: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(block, Mapping):
            raise TypeError(
                f"Sigma selection/filter block must be a mapping, got {type(block).__name__}"
            )
        compiled_items: list[tuple[str, Any]] = []
        for raw_key, raw_val in block.items():
            key = str(raw_key)
            if key == "all":
                if not isinstance(raw_val, Sequence) or isinstance(
                    raw_val, (str, bytes)
                ):
                    raise TypeError("Sigma 'all' combinator requires a list of blocks")
                compiled_items.append(
                    ("all", [self._compile_sigma_block(sub) for sub in raw_val])
                )
            elif key == "any":
                if not isinstance(raw_val, Sequence) or isinstance(
                    raw_val, (str, bytes)
                ):
                    raise TypeError("Sigma 'any' combinator requires a list of blocks")
                compiled_items.append(
                    ("any", [self._compile_sigma_block(sub) for sub in raw_val])
                )
            elif key == "not":
                if not isinstance(raw_val, Mapping):
                    raise TypeError("Sigma 'not' combinator requires a mapping block")
                compiled_items.append(("not", self._compile_sigma_block(raw_val)))
            else:
                field_path, op, modifiers = _parse_predicate_key(key)
                values = (
                    list(raw_val)
                    if isinstance(raw_val, Sequence)
                    and not isinstance(raw_val, (str, bytes))
                    else [raw_val]
                )
                if not values:
                    raise ValueError(f"Sigma predicate {key!r} must have >= 1 value")
                cased = "cased" in modifiers
                compiled_regexes: list[re.Pattern[str] | None] = []
                for val in values:
                    if op == "regex":
                        compiled_regexes.append(
                            _compile_safe_regex(
                                str(val),
                                cased=cased,
                                max_regex_len=self.max_regex_len,
                            )
                        )
                    else:
                        compiled_regexes.append(None)
                compiled_items.append(
                    (
                        "pred",
                        {
                            "field": field_path,
                            "op": op,
                            "require_all": "all" in modifiers,
                            "negate": "not" in modifiers,
                            "cased": cased,
                            "values": values,
                            "regexes": compiled_regexes,
                        },
                    )
                )
        return {"items": compiled_items}

    def _compile_rule(self, rule: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(rule, Mapping):
            raise TypeError(f"Rule must be a mapping, got {type(rule).__name__}")
        rule_id = str(rule.get("rule_id", "")).strip()
        if not rule_id:
            raise ValueError("Rule missing non-empty 'rule_id'")
        title = str(rule.get("title", rule_id)).strip() or rule_id
        rule_type = str(rule.get("rule_type", "sigma")).strip().lower()
        severity = str(rule.get("severity", "medium")).strip().lower()
        if severity not in _SEVERITY_RANK:
            raise ValueError(f"Invalid rule severity {severity!r} in {rule_id}")
        mitre_attack = str(rule.get("mitre_attack", "")).strip()
        raw_tags = rule.get("mitre_tags")
        mitre_tags = (
            [str(t).strip() for t in raw_tags if str(t).strip()]
            if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes))
            else ([mitre_attack] if mitre_attack else [])
        )
        if not mitre_attack and mitre_tags:
            mitre_attack = mitre_tags[0]

        compiled: dict[str, Any] = {
            "rule_id": rule_id,
            "title": title,
            "description": str(rule.get("description", "")).strip(),
            "rule_type": rule_type,
            "severity": severity,
            "mitre_attack": mitre_attack,
            "mitre_tags": mitre_tags,
        }

        if rule_type == "sigma":
            selection = rule.get("selection")
            if not isinstance(selection, Mapping):
                raise ValueError(f"Sigma rule {rule_id} requires mapping 'selection'")
            compiled["selection"] = self._compile_sigma_block(selection)
            raw_filter = rule.get("filter")
            if raw_filter is None:
                compiled["filters"] = []
            elif isinstance(raw_filter, Mapping):
                compiled["filters"] = [self._compile_sigma_block(raw_filter)]
            elif isinstance(raw_filter, Sequence) and not isinstance(
                raw_filter, (str, bytes)
            ):
                compiled["filters"] = [
                    self._compile_sigma_block(f) for f in raw_filter
                ]
            else:
                raise TypeError(f"Sigma rule {rule_id} 'filter' must be dict or list")
        elif rule_type == "yara_lite":
            raw_strings = rule.get("strings")
            if (
                not isinstance(raw_strings, Sequence)
                or isinstance(raw_strings, (str, bytes))
                or not raw_strings
            ):
                raise ValueError(
                    f"YARA-lite rule {rule_id} requires non-empty 'strings' list"
                )
            compiled_strings: list[dict[str, Any]] = []
            for entry in raw_strings:
                if not isinstance(entry, Mapping):
                    raise TypeError(
                        f"YARA-lite string entry in {rule_id} must be a mapping"
                    )
                stype = str(entry.get("type", "literal")).strip().lower()
                sval = entry.get("value")
                if not isinstance(sval, str) or not sval:
                    raise ValueError(
                        f"YARA-lite string entry in {rule_id} requires non-empty 'value'"
                    )
                if stype == "literal":
                    compiled_strings.append(
                        {
                            "type": "literal",
                            "value": sval,
                            "nocase": bool(entry.get("nocase", False)),
                        }
                    )
                elif stype == "hex":
                    byte_pat = _compile_hex_pattern(sval)
                    compiled_strings.append(
                        {
                            "type": "hex",
                            "bytes": byte_pat,
                            "text_regex": _hex_pattern_to_text_regex(byte_pat),
                        }
                    )
                else:
                    raise ValueError(
                        f"Unsupported YARA-lite string type {stype!r} in {rule_id}"
                    )
            raw_fields = rule.get("fields")
            if raw_fields is None:
                fields: list[str] = ["*"]
            elif isinstance(raw_fields, Sequence) and not isinstance(
                raw_fields, (str, bytes)
            ):
                fields = [str(f).strip() for f in raw_fields if str(f).strip()]
            else:
                raise TypeError(f"YARA-lite rule {rule_id} 'fields' must be a list")

            condition = rule.get("condition", "any")
            if isinstance(condition, bool):
                raise TypeError(
                    f"YARA-lite rule {rule_id} condition must not be a bool"
                )
            if isinstance(condition, int):
                if condition < 1:
                    raise ValueError(
                        f"YARA-lite rule {rule_id} int condition must be >= 1"
                    )
                req_count = condition
            elif isinstance(condition, str):
                clow = condition.strip().lower()
                if clow == "any":
                    req_count = 1
                elif clow == "all":
                    req_count = len(compiled_strings)
                else:
                    raise ValueError(
                        f"Unsupported YARA-lite condition {condition!r} in {rule_id}"
                    )
            else:
                raise TypeError(
                    f"Unsupported YARA-lite condition type in {rule_id}"
                )
            compiled["strings"] = compiled_strings
            compiled["fields"] = fields or ["*"]
            compiled["required_count"] = req_count
        else:
            raise ValueError(f"Unsupported rule_type {rule_type!r} in {rule_id}")
        return compiled

    def _eval_sigma_block(
        self,
        block: Mapping[str, Any],
        event: Mapping[str, Any],
    ) -> tuple[bool, list[dict[str, str]]]:
        evidence: list[dict[str, str]] = []
        for kind, payload in block["items"]:
            if kind == "all":
                for sub in payload:
                    matched, sub_ev = self._eval_sigma_block(sub, event)
                    if not matched:
                        return False, []
                    evidence.extend(sub_ev)
            elif kind == "any":
                any_hit = False
                any_ev: list[dict[str, str]] = []
                for sub in payload:
                    matched, sub_ev = self._eval_sigma_block(sub, event)
                    if matched:
                        any_hit = True
                        any_ev.extend(sub_ev)
                if not any_hit:
                    return False, []
                evidence.extend(any_ev)
            elif kind == "not":
                matched, _ = self._eval_sigma_block(payload, event)
                if matched:
                    return False, []
            elif kind == "pred":
                resolved = _resolve_field_values(event, payload["field"])
                values = payload["values"]
                regexes = payload["regexes"]
                pred_ev: list[dict[str, str]] = []
                if payload["require_all"]:
                    all_ok = True
                    for exp_val, creg in zip(values, regexes, strict=True):
                        val_hit: dict[str, str] | None = None
                        for act_path, act_val in resolved:
                            hit = _match_scalar(
                                act_path,
                                act_val,
                                op=payload["op"],
                                expected=exp_val,
                                cased=payload["cased"],
                                max_scan_chars=self.max_scan_chars,
                                compiled_regex=creg,
                            )
                            if hit is not None:
                                val_hit = hit
                                break
                        if val_hit is None:
                            all_ok = False
                            break
                        pred_ev.append(val_hit)
                    matched = all_ok
                else:
                    matched = False
                    for exp_val, creg in zip(values, regexes, strict=True):
                        for act_path, act_val in resolved:
                            hit = _match_scalar(
                                act_path,
                                act_val,
                                op=payload["op"],
                                expected=exp_val,
                                cased=payload["cased"],
                                max_scan_chars=self.max_scan_chars,
                                compiled_regex=creg,
                            )
                            if hit is not None:
                                matched = True
                                pred_ev.append(hit)
                                break
                if payload["negate"]:
                    if matched:
                        return False, []
                else:
                    if not matched:
                        return False, []
                    evidence.extend(pred_ev)
        return True, evidence

    def _eval_yara_lite(
        self,
        rule: Mapping[str, Any],
        event: Mapping[str, Any],
    ) -> tuple[bool, list[dict[str, str]]]:
        candidates: list[tuple[str, str]] = []
        if rule["fields"] == ["*"]:
            candidates = _iter_all_string_leaves(event)
        else:
            for field_path in rule["fields"]:
                for act_path, act_val in _resolve_field_values(event, field_path):
                    if act_val is not None:
                        candidates.append((act_path, str(act_val)))

        hit_count = 0
        evidence: list[dict[str, str]] = []
        for entry in rule["strings"]:
            entry_hit: dict[str, str] | None = None
            if entry["type"] == "literal":
                needle = entry["value"]
                nocase = entry["nocase"]
                tgt = needle.lower() if nocase else needle
                for path, raw_val in candidates:
                    bounded = raw_val[: self.max_scan_chars]
                    hay = bounded.lower() if nocase else bounded
                    idx = hay.find(tgt)
                    if idx >= 0:
                        entry_hit = {
                            "field": path,
                            "value": bounded[idx : idx + len(needle)],
                        }
                        break
            else:
                byte_pat = entry["bytes"]
                text_re = entry["text_regex"]
                for path, raw_val in candidates:
                    verbatim = _match_hex_in_raw_string(
                        raw_val,
                        byte_pat,
                        text_re,
                        max_scan_chars=self.max_scan_chars,
                    )
                    if verbatim is not None:
                        entry_hit = {"field": path, "value": verbatim}
                        break
            if entry_hit is not None:
                hit_count += 1
                evidence.append(entry_hit)

        if hit_count >= rule["required_count"]:
            return True, evidence
        return False, []

    def evaluate_event(
        self,
        event: Mapping[str, Any],
        *,
        event_index: int = 0,
    ) -> list[RuleMatch]:
        """Evaluate all compiled rules against a single normalized OCSF event."""
        if not isinstance(event, Mapping):
            raise TypeError(
                f"Expected mapping OCSF event, got {type(event).__name__}"
            )
        hits: list[RuleMatch] = []
        for rule in self._rules:
            if rule["rule_type"] == "sigma":
                matched, ev_items = self._eval_sigma_block(rule["selection"], event)
                if matched:
                    for flt in rule["filters"]:
                        flt_matched, _ = self._eval_sigma_block(flt, event)
                        if flt_matched:
                            matched = False
                            break
            else:
                matched, ev_items = self._eval_yara_lite(rule, event)

            if matched:
                hits.append(
                    RuleMatch(
                        rule_id=rule["rule_id"],
                        title=rule["title"],
                        rule_type=rule["rule_type"],
                        severity=rule["severity"],
                        mitre_attack=rule["mitre_attack"],
                        mitre_tags=list(rule["mitre_tags"]),
                        event_index=event_index,
                        cited_evidence=_dedupe_evidence(ev_items),
                        description=rule["description"],
                    )
                )
        return hits

    def evaluate_batch(
        self,
        events: Sequence[Mapping[str, Any]],
    ) -> RuleEvalResult:
        """Evaluate all compiled rules across a batch of normalized OCSF events."""
        all_matches: list[RuleMatch] = []
        for idx, ev in enumerate(events):
            all_matches.extend(self.evaluate_event(ev, event_index=idx))

        high_count = sum(
            1 for m in all_matches if m.severity in self.high_severities
        )
        max_sev: str | None = None
        if all_matches:
            max_sev = max(
                (m.severity for m in all_matches),
                key=lambda s: _SEVERITY_RANK.get(s, 0),
            )
        matched_ids = sorted({m.rule_id for m in all_matches})
        mitre_tags = sorted({tag for m in all_matches for tag in m.mitre_tags})
        return RuleEvalResult(
            matched=bool(all_matches),
            total_events_evaluated=len(events),
            total_rules_evaluated=len(self._rules),
            match_count=len(all_matches),
            high_severity_match_count=high_count,
            max_severity=max_sev,
            matched_rule_ids=matched_ids,
            mitre_tags=mitre_tags,
            matches=all_matches,
        )
