"""5-gate offline OCSF leakage and token-cap auditor (pure Python stdlib).

PROTOTYPE / LAB — strictly defensive dataset-integrity verifier.
Refuses locked-test filenames unless `--allow-locked-test` is explicitly supplied,
and never prints individual rows or raw telemetry payloads (`rows_printed: false`).

Gates:
  1. Zero Sysmon `RuleName` / MITRE `technique_id=` / `technique_name=` answer-key tags.
  2. Zero Windows SIDs, lab usernames/domains, or raw non-RFC5737 IPv4 addresses.
  3. Timestamp separability AUC <= 0.65 (epoch rank AUC & day-bucket 5-fold CV AUC).
  4. Metadata-only source-classifier ROC-AUC <= 0.60 (5-fold L2 logistic regression).
  5. Zero cross-split `split_group_hash` leaks + 512 (L1b) / 1024 (SecureBERT2.0) token caps.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import random
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_TOKEN_PROXY_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_SID_RE = re.compile(r"\bS-1-(?:5-\d+(?:-\d+)*|[0-4]-\d+(?:-\d+)*)\b", re.IGNORECASE)
_WELL_KNOWN_SID_RE = re.compile(r"^S-1-5-(?:18|19|20|32(?:-\d+)*)$", re.IGNORECASE)
_RULE_NAME_TEXT_RE = re.compile(
    r"(?i)(?:\brule_?name\s*[=:]\s*['\"]?[^'\",}\s]+|"
    r"\btechnique_id\s*=\s*T\d{4}(?:\.\d{3})?|"
    r"\btechnique_name\s*=\s*[^,;|}\n]+)"
)
_ATTACK_TECH_RE = re.compile(r"(?i)\battack\.t\d{4}(?:\.\d{3})?\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_VERSION_PREFIX_RE = re.compile(
    r"(?i)(?:(?:version|ver|build|release|fileversion)\s*[=:]\s*|\bv)$"
)
_DOMAIN_USER_RE = re.compile(r"\b([A-Za-z0-9_.-]{2,32})\\([A-Za-z0-9_.$@-]{1,48})\b")
_USERS_PATH_RE = re.compile(r"(?i)\\users\\([A-Za-z0-9_.-]{2,32})\\")

_RFC5737_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_ALLOWED_SPECIAL_IPS: frozenset[str] = frozenset(
    {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
)
_LAB_DOMAIN_PREFIXES: frozenset[str] = frozenset(
    {
        "attackrange",
        "pandalab",
        "mordor",
        "warden",
        "shire",
        "windomain",
        "aptdomain",
    }
)
_LAB_USERNAMES: frozenset[str] = frozenset({"pgustavo", "cbrown", "nromanoff"})
_ALLOWED_ACTOR_DOMAINS: frozenset[str] = frozenset(
    {
        "corp-m14",
        "corp-domain",
        "nt authority",
        "builtin",
        "nt service",
        "window manager",
        "font driver host",
        "lab",
        "synth-lab",
        "example",
    }
)
_REGISTRY_ROOTS: frozenset[str] = frozenset(
    {"hklm", "hku", "hkcu", "hkcr", "hkcc", "registry"}
)


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(len(_TOKEN_PROXY_RE.findall(text)), (len(text) + 3) // 4)


def _percentile(sorted_vals: Sequence[int], pct: float) -> int:
    if not sorted_vals:
        return 0
    idx = round((pct / 100.0) * (len(sorted_vals) - 1))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return int(sorted_vals[idx])


def _label_to_binary(row: Mapping[str, Any]) -> int | None:
    raw = str(row.get("label", "")).strip().lower()
    if raw in {"high_priority_alert", "hostile", "malicious", "1", "true"}:
        return 1
    if raw in {"routine_benign", "benign", "0", "false"}:
        return 0
    return None


def compute_roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Compute exact Mann-Whitney U ROC-AUC with average rank tie handling."""
    if len(y_true) != len(y_score):
        raise ValueError("y_true and y_score must have the same length")
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = sum(1 for y in y_true if y == 0)
    if n_pos == 0 or n_neg == 0:
        return 0.5
    paired = sorted(
        ((float(s), int(y)) for s, y in zip(y_score, y_true, strict=True)),
        key=lambda item: item[0],
    )
    rank_sum_pos = 0.0
    i = 0
    n = len(paired)
    while i < n:
        j = i
        while j + 1 < n and paired[j + 1][0] == paired[i][0]:
            j += 1
        avg_rank = ((i + 1) + (j + 1)) / 2.0
        pos_in_tie = sum(1 for k in range(i, j + 1) if paired[k][1] == 1)
        rank_sum_pos += avg_rank * pos_in_tie
        i = j + 1
    u_stat = rank_sum_pos - (n_pos * (n_pos + 1)) / 2.0
    return round(u_stat / (n_pos * n_neg), 6)


def _extract_input_text_and_blob(row: Mapping[str, Any]) -> tuple[str, str]:
    """Collect model-visible input text only (never assistant gold targets)."""
    parts: list[str] = []
    ev = row.get("ocsf_event")
    if isinstance(ev, Mapping):
        ev_blob = json.dumps(ev, sort_keys=True, ensure_ascii=False)
        parts.append(ev_blob)
    else:
        ev_blob = ""
    if isinstance(row.get("text"), str) and row["text"].strip():
        parts.append(row["text"])
    messages = row.get("messages")
    if isinstance(messages, Sequence) and not isinstance(messages, (str, bytes)):
        for msg in messages:
            if (
                isinstance(msg, Mapping)
                and str(msg.get("role", "")).lower() == "user"
                and isinstance(msg.get("content"), str)
            ):
                parts.append(msg["content"])
    return "\n".join(parts), ev_blob


def _is_sysmon_row(row: Mapping[str, Any]) -> bool:
    if str(row.get("raw_source", "")).strip().lower() == "sysmon":
        return True
    if "sysmon" in str(row.get("source_stream", "")).strip().lower():
        return True
    ev = row.get("ocsf_event")
    return (
        isinstance(ev, Mapping)
        and str(ev.get("raw_source", "")).strip().lower() == "sysmon"
    )


def _has_rulename_key(obj: Any) -> bool:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in {"rulename", "rule_name"} and v is not None and str(v).strip():
                return True
            if _has_rulename_key(v):
                return True
    elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes, bytearray)):
        for item in obj:
            if _has_rulename_key(item):
                return True
    return False


def gate_1_rulename_mitre(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Gate 1: Zero Sysmon RuleName or MITRE technique answer-key tags in inputs."""
    rulename_key_hits = 0
    rulename_text_hits = 0
    attack_tag_hits = 0
    affected_rows = 0
    for row in rows:
        ev = row.get("ocsf_event")
        input_text, _ = _extract_input_text_and_blob(row)
        hit = False
        if isinstance(ev, Mapping) and _has_rulename_key(ev):
            rulename_key_hits += 1
            hit = True
        if _RULE_NAME_TEXT_RE.search(input_text) is not None:
            rulename_text_hits += 1
            hit = True
        if _is_sysmon_row(row) and _ATTACK_TECH_RE.search(input_text) is not None:
            attack_tag_hits += 1
            hit = True
        if hit:
            affected_rows += 1
    total_hits = rulename_key_hits + rulename_text_hits + attack_tag_hits
    return {
        "gate": "gate_1_rulename_mitre",
        "passed": total_hits == 0,
        "total_rows": len(rows),
        "affected_rows": affected_rows,
        "rulename_key_hits": rulename_key_hits,
        "rulename_text_hits": rulename_text_hits,
        "sysmon_attack_tag_hits": attack_tag_hits,
        "total_hits": total_hits,
    }


def _is_disallowed_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ipaddress.AddressValueError:
        return False
    if ip_str in _ALLOWED_SPECIAL_IPS:
        return False
    return not any(addr in net for net in _RFC5737_NETS)


def _collect_structured_ips(ev: Mapping[str, Any]) -> list[str]:
    ips: list[str] = []
    for key in ("device", "src_endpoint", "dst_endpoint"):
        sub = ev.get(key)
        if isinstance(sub, Mapping):
            raw_ip = sub.get("ip")
            if isinstance(raw_ip, str) and raw_ip.strip():
                ips.append(raw_ip.strip())
    entities = ev.get("entities")
    if isinstance(entities, Sequence) and not isinstance(entities, (str, bytes)):
        for entry in entities:
            if (
                isinstance(entry, Mapping)
                and str(entry.get("type", "")).lower() == "ip"
            ):
                val = entry.get("value")
                if isinstance(val, str) and val.strip():
                    ips.append(val.strip())
    return ips


def gate_2_pii_sid_ip_scrub(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Gate 2: Zero non-well-known SIDs, lab usernames/domains, or non-RFC5737 IPv4s."""
    sid_hits = 0
    well_known_sid_info_hits = 0
    lab_username_hits = 0
    raw_non_rfc5737_ip_hits = 0
    affected_rows = 0

    for row in rows:
        input_text, _ = _extract_input_text_and_blob(row)
        ev = row.get("ocsf_event") if isinstance(row.get("ocsf_event"), Mapping) else {}
        row_hit = False

        sids = _SID_RE.findall(input_text)
        if sids:
            if any(_WELL_KNOWN_SID_RE.fullmatch(tok) for tok in sids):
                well_known_sid_info_hits += 1
            if any(not _WELL_KNOWN_SID_RE.fullmatch(tok) for tok in sids):
                sid_hits += 1
                row_hit = True

        user_hit = False
        lower_text = input_text.lower()
        for prefix in _LAB_DOMAIN_PREFIXES:
            if f"{prefix}\\" in lower_text or f"{prefix}\\\\" in lower_text:
                user_hit = True
                break
        if not user_hit:
            for uname in _LAB_USERNAMES:
                if re.search(rf"(?i)\b{re.escape(uname)}\b", input_text):
                    user_hit = True
                    break
        if not user_hit:
            for m in _USERS_PATH_RE.finditer(input_text):
                acct = m.group(1).lower()
                if acct in _LAB_USERNAMES:
                    user_hit = True
                    break
        if not user_hit and isinstance(ev, Mapping):
            actor = ev.get("actor")
            if isinstance(actor, Mapping):
                uobj = actor.get("user")
                if isinstance(uobj, Mapping):
                    uname_raw = str(uobj.get("name", "")).strip()
                    if uname_raw:
                        m_dom = _DOMAIN_USER_RE.fullmatch(uname_raw)
                        if m_dom is not None:
                            dom = m_dom.group(1).lower()
                            if (
                                dom not in _ALLOWED_ACTOR_DOMAINS
                                and dom not in _REGISTRY_ROOTS
                            ):
                                user_hit = True
        if user_hit:
            lab_username_hits += 1
            row_hit = True

        ip_hit = False
        if isinstance(ev, Mapping):
            for sip in _collect_structured_ips(ev):
                if _is_disallowed_ipv4(sip):
                    ip_hit = True
                    break
        if not ip_hit:
            for m in _IPV4_RE.finditer(input_text):
                candidate = m.group(0)
                prefix_slice = input_text[max(0, m.start() - 24) : m.start()]
                if _VERSION_PREFIX_RE.search(prefix_slice) is not None:
                    continue
                if _is_disallowed_ipv4(candidate):
                    ip_hit = True
                    break
        if ip_hit:
            raw_non_rfc5737_ip_hits += 1
            row_hit = True

        if row_hit:
            affected_rows += 1

    total_hits = sid_hits + lab_username_hits + raw_non_rfc5737_ip_hits
    return {
        "gate": "gate_2_pii_sid_ip_scrub",
        "passed": total_hits == 0,
        "total_rows": len(rows),
        "affected_rows": affected_rows,
        "sid_hits": sid_hits,
        "well_known_sid_info_hits": well_known_sid_info_hits,
        "lab_username_hits": lab_username_hits,
        "raw_non_rfc5737_ip_hits": raw_non_rfc5737_ip_hits,
        "total_hits": total_hits,
    }


def _parse_epoch_and_day(row: Mapping[str, Any]) -> tuple[float | None, str | None]:
    ev = row.get("ocsf_event") if isinstance(row.get("ocsf_event"), Mapping) else {}
    time_ms = ev.get("time_ms")
    if isinstance(time_ms, (int, float)) and not isinstance(time_ms, bool):
        val = float(time_ms) / 1000.0
        if math.isfinite(val) and val > 0:
            day = datetime.fromtimestamp(val, tz=UTC).strftime("%Y-%m-%d")
            return val, day
    for raw in (ev.get("time"), ev.get("timestamp"), row.get("timestamp")):
        if isinstance(raw, str) and raw.strip():
            text = raw.strip()
            iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
            try:
                dt = datetime.fromisoformat(iso)
            except ValueError:
                continue
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            else:
                dt = dt.astimezone(UTC)
            return dt.timestamp(), dt.strftime("%Y-%m-%d")
    return None, None


def _stratified_folds(
    labels: Sequence[int],
    groups: Sequence[str] | None = None,
    *,
    n_folds: int = 5,
    seed: int = 42,
) -> list[int]:
    rng = random.Random(seed)
    n = len(labels)
    if n == 0:
        return []
    pos_groups: set[str] = set()
    neg_groups: set[str] = set()
    if groups is not None and len(groups) == n:
        for g, y in zip(groups, labels, strict=True):
            if y == 1:
                pos_groups.add(g)
            else:
                neg_groups.add(g)
    use_groups = (
        groups is not None
        and len(groups) == n
        and len(pos_groups) >= n_folds
        and len(neg_groups) >= n_folds
    )
    folds = [0] * n
    if use_groups and groups is not None:
        by_group: dict[str, list[int]] = defaultdict(list)
        for idx, g in enumerate(groups):
            by_group[g].append(idx)
        pos_only_g: list[str] = []
        neg_only_g: list[str] = []
        for g, idxs in sorted(by_group.items()):
            pos_c = sum(1 for i in idxs if labels[i] == 1)
            if pos_c >= len(idxs) - pos_c:
                pos_only_g.append(g)
            else:
                neg_only_g.append(g)
        rng.shuffle(pos_only_g)
        rng.shuffle(neg_only_g)
        for k, g in enumerate(pos_only_g):
            f = k % n_folds
            for i in by_group[g]:
                folds[i] = f
        for k, g in enumerate(neg_only_g):
            f = k % n_folds
            for i in by_group[g]:
                folds[i] = f
        return folds

    pos_idx = [i for i, y in enumerate(labels) if y == 1]
    neg_idx = [i for i, y in enumerate(labels) if y == 0]
    rng.shuffle(pos_idx)
    rng.shuffle(neg_idx)
    for k, i in enumerate(pos_idx):
        folds[i] = k % n_folds
    for k, i in enumerate(neg_idx):
        folds[i] = k % n_folds
    return folds


def gate_3_timestamp_separability(
    rows: Sequence[Mapping[str, Any]],
    *,
    max_auc: float = 0.65,
    seed: int = 42,
) -> dict[str, Any]:
    """Gate 3: Timestamp separability AUC <= 0.65 (epoch rank & day-bucket CV)."""
    epochs: list[float] = []
    days: list[str] = []
    labels: list[int] = []
    groups: list[str] = []

    for row in rows:
        y = _label_to_binary(row)
        ep, day = _parse_epoch_and_day(row)
        if y is None or ep is None or day is None:
            continue
        epochs.append(ep)
        days.append(day)
        labels.append(y)
        groups.append(str(row.get("split_group_hash") or row.get("group_id") or ""))

    if len(set(labels)) < 2:
        return {
            "gate": "gate_3_timestamp_separability",
            "passed": True,
            "rows_with_timestamp": len(labels),
            "unique_days": len(set(days)),
            "epoch_raw_auc": 0.5,
            "epoch_rank_auc": 0.5,
            "day_bucket_cv_auc": 0.5,
            "separability_auc": 0.5,
            "threshold": max_auc,
        }

    raw_auc = compute_roc_auc(labels, epochs)
    epoch_rank_auc = round(max(raw_auc, 1.0 - raw_auc), 6)

    folds = _stratified_folds(labels, groups, n_folds=5, seed=seed)
    oof_scores = [0.5] * len(labels)
    for f in range(5):
        day_pos: Counter[str] = Counter()
        day_tot: Counter[str] = Counter()
        tr_pos = 0
        tr_tot = 0
        for i, fi in enumerate(folds):
            if fi == f:
                continue
            tr_tot += 1
            tr_pos += labels[i]
            day_tot[days[i]] += 1
            day_pos[days[i]] += labels[i]
        global_prior = (tr_pos + 1.0) / (tr_tot + 2.0)
        for i, fi in enumerate(folds):
            if fi != f:
                continue
            dt = day_tot[days[i]]
            if dt > 0:
                oof_scores[i] = (day_pos[days[i]] + 1.0) / (dt + 2.0)
            else:
                oof_scores[i] = global_prior

    day_cv_auc = compute_roc_auc(labels, oof_scores)
    separability_auc = round(max(epoch_rank_auc, day_cv_auc), 6)
    return {
        "gate": "gate_3_timestamp_separability",
        "passed": separability_auc <= max_auc,
        "rows_with_timestamp": len(labels),
        "unique_days": len(set(days)),
        "epoch_raw_auc": raw_auc,
        "epoch_rank_auc": epoch_rank_auc,
        "day_bucket_cv_auc": day_cv_auc,
        "separability_auc": separability_auc,
        "threshold": max_auc,
    }


def _extract_metadata_features(row: Mapping[str, Any]) -> list[str]:
    feats: list[str] = []
    ev = row.get("ocsf_event") if isinstance(row.get("ocsf_event"), Mapping) else {}
    raw_src = ev.get("raw_source") if ev.get("raw_source") is not None else row.get("raw_source")
    if raw_src is not None and str(raw_src).strip():
        feats.append(f"raw_source={str(raw_src).strip().lower()}")
    for key in ("class_uid", "category_uid", "activity_id", "severity_id", "ocsf_version"):
        if key in ev and ev[key] is not None and str(ev[key]).strip():
            feats.append(f"{key}={str(ev[key]).strip().lower()}")
    meta = ev.get("metadata")
    if isinstance(meta, Mapping):
        for key in ("product", "event_code", "event_type"):
            val = meta.get(key)
            if val is not None and str(val).strip():
                feats.append(f"metadata.{key}={str(val).strip().lower()}")
    non_empty_keys = sorted(
        str(k)
        for k, v in ev.items()
        if v is not None and v != "" and v != {} and v != []
    )
    if non_empty_keys:
        feats.append(f"key_sig={','.join(non_empty_keys)}")
    return feats


def _sigmoid(x: float) -> float:
    clamped = max(-30.0, min(30.0, x))
    return 1.0 / (1.0 + math.exp(-clamped))


def _fit_predict_logreg_cv(
    feature_lists: Sequence[Sequence[str]],
    labels: Sequence[int],
    groups: Sequence[str] | None,
    *,
    n_folds: int = 5,
    l2_reg: float = 1.0,
    lr: float = 0.5,
    epochs: int = 160,
    seed: int = 42,
) -> float:
    if len(set(labels)) < 2:
        return 0.5
    folds = _stratified_folds(labels, groups, n_folds=n_folds, seed=seed)
    oof = [0.5] * len(labels)
    for f in range(n_folds):
        tr_idx = [i for i, fi in enumerate(folds) if fi != f]
        va_idx = [i for i, fi in enumerate(folds) if fi == f]
        if not tr_idx or not va_idx:
            continue
        vocab: dict[str, int] = {}
        for i in tr_idx:
            for feat in feature_lists[i]:
                if feat not in vocab:
                    vocab[feat] = len(vocab)
        dim = len(vocab)
        x_tr = [
            sorted({vocab[feat] for feat in feature_lists[i] if feat in vocab})
            for i in tr_idx
        ]
        y_tr = [float(labels[i]) for i in tr_idx]
        weights = [0.0] * dim
        bias = 0.0
        inv_n = 1.0 / len(tr_idx)
        for _ in range(epochs):
            grad_w = [l2_reg * inv_n * weights[j] for j in range(dim)]
            grad_b = 0.0
            for idxs, yi in zip(x_tr, y_tr, strict=True):
                z = bias
                for j in idxs:
                    z += weights[j]
                err = _sigmoid(z) - yi
                grad_b += err
                for j in idxs:
                    grad_w[j] += err
            bias -= lr * grad_b * inv_n
            for j in range(dim):
                weights[j] -= lr * grad_w[j]
        for i in va_idx:
            z = bias
            for feat in feature_lists[i]:
                j = vocab.get(feat)
                if j is not None:
                    z += weights[j]
            oof[i] = _sigmoid(z)
    return compute_roc_auc(labels, oof)


def gate_4_metadata_source_auc(
    rows: Sequence[Mapping[str, Any]],
    *,
    max_auc: float = 0.60,
    seed: int = 42,
) -> dict[str, Any]:
    """Gate 4: Metadata-only source classifier ROC-AUC <= 0.60 (5-fold CV)."""
    feats: list[list[str]] = []
    outer_stream_feats: list[list[str]] = []
    labels: list[int] = []
    groups: list[str] = []
    has_source_stream = False

    for row in rows:
        y = _label_to_binary(row)
        if y is None:
            continue
        feats.append(_extract_metadata_features(row))
        ss = str(row.get("source_stream", "")).strip().lower()
        if ss:
            has_source_stream = True
        outer_stream_feats.append([f"source_stream={ss}"] if ss else [])
        labels.append(y)
        groups.append(str(row.get("split_group_hash") or row.get("group_id") or ""))

    roc_auc = _fit_predict_logreg_cv(feats, labels, groups, seed=seed)
    outer_auc = (
        _fit_predict_logreg_cv(outer_stream_feats, labels, groups, seed=seed)
        if has_source_stream
        else None
    )
    return {
        "gate": "gate_4_metadata_source_auc",
        "passed": roc_auc <= max_auc,
        "rows_scored": len(labels),
        "roc_auc": roc_auc,
        "threshold": max_auc,
        "outer_source_stream_auc_info": outer_auc,
    }


def _row_token_text(row: Mapping[str, Any]) -> str:
    if isinstance(row.get("text"), str) and row["text"].strip():
        return row["text"]
    messages = row.get("messages")
    if isinstance(messages, Sequence) and not isinstance(messages, (str, bytes)):
        for msg in messages:
            if (
                isinstance(msg, Mapping)
                and str(msg.get("role", "")).lower() == "user"
                and isinstance(msg.get("content"), str)
            ):
                return msg["content"]
    ev = row.get("ocsf_event")
    if isinstance(ev, Mapping):
        return json.dumps(ev, sort_keys=True, ensure_ascii=False)
    return ""


def _compute_event_template_hash(ocsf_event: Mapping[str, Any]) -> str:
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from data.fetch_m14_real_telemetry import masked_template_hash

    return masked_template_hash(ocsf_event)


def gate_5_split_leak_and_token_caps(
    splits: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, Any]:
    """Gate 5: Zero cross-split group & masked-template leaks + 512/1024 token caps."""
    split_names = sorted(splits.keys())
    group_sets: dict[str, set[str]] = {}
    template_sets: dict[str, set[str]] = {}
    info_sets: dict[str, dict[str, set[str]]] = {
        k: {} for k in ("record_id", "ocsf_event_sha256", "prompt_sha256")
    }
    token_stats_by_split: dict[str, dict[str, Any]] = {}
    all_toks: list[int] = []

    for sname in split_names:
        rows = splits[sname]
        gset: set[str] = set()
        tset: set[str] = set()
        for bucket in info_sets.values():
            bucket[sname] = set()
        stoks: list[int] = []
        for row in rows:
            gid = str(row.get("split_group_hash") or row.get("group_id") or "").strip()
            if gid:
                gset.add(gid)
            ev = row.get("ocsf_event")
            if isinstance(ev, Mapping):
                tset.add(_compute_event_template_hash(ev))
            for k in info_sets:
                val = str(row.get(k, "")).strip()
                if val:
                    info_sets[k][sname].add(val)
            stoks.append(_estimate_tokens(_row_token_text(row)))
        group_sets[sname] = gset
        template_sets[sname] = tset
        all_toks.extend(stoks)
        sorted_stoks = sorted(stoks)
        ov_512 = sum(1 for t in sorted_stoks if t > 512)
        ov_1024 = sum(1 for t in sorted_stoks if t > 1024)
        n = len(sorted_stoks)
        token_stats_by_split[sname] = {
            "count": n,
            "overflow_512_count": ov_512,
            "overflow_512_rate": round(ov_512 / n, 6) if n else 0.0,
            "overflow_1024_count": ov_1024,
            "overflow_1024_rate": round(ov_1024 / n, 6) if n else 0.0,
            "token_p50": _percentile(sorted_stoks, 50.0),
            "token_p95": _percentile(sorted_stoks, 95.0),
            "token_max": sorted_stoks[-1] if sorted_stoks else 0,
        }

    group_overlaps: dict[str, int] = {}
    template_overlaps: dict[str, int] = {}
    total_group_overlap = 0
    total_template_overlap = 0
    info_overlaps: dict[str, dict[str, int]] = {k: {} for k in info_sets}
    for i, s1 in enumerate(split_names):
        for s2 in split_names[i + 1 :]:
            pair = f"{s1}<->{s2}"
            ov = len(group_sets[s1] & group_sets[s2])
            group_overlaps[pair] = ov
            total_group_overlap += ov
            t_ov = len(template_sets[s1] & template_sets[s2])
            template_overlaps[pair] = t_ov
            total_template_overlap += t_ov
            for k in info_sets:
                info_overlaps[k][pair] = len(info_sets[k][s1] & info_sets[k][s2])

    sorted_all = sorted(all_toks)
    ov512_all = sum(1 for t in sorted_all if t > 512)
    ov1024_all = sum(1 for t in sorted_all if t > 1024)
    n_all = len(sorted_all)
    return {
        "gate": "gate_5_split_leak_and_token_caps",
        "passed": total_group_overlap == 0 and total_template_overlap == 0,
        "cross_split_group_overlap_count": total_group_overlap,
        "pairwise_group_overlaps": group_overlaps,
        "cross_split_masked_template_overlap_count": total_template_overlap,
        "pairwise_masked_template_overlaps": template_overlaps,
        "informational_overlaps": info_overlaps,
        "token_caps_overall": {
            "count": n_all,
            "overflow_512_count": ov512_all,
            "overflow_512_rate": round(ov512_all / n_all, 6) if n_all else 0.0,
            "overflow_1024_count": ov1024_all,
            "overflow_1024_rate": round(ov1024_all / n_all, 6) if n_all else 0.0,
            "token_p50": _percentile(sorted_all, 50.0),
            "token_p95": _percentile(sorted_all, 95.0),
            "token_max": sorted_all[-1] if sorted_all else 0,
        },
        "token_caps_by_split": token_stats_by_split,
    }


def _evaluate_gates(
    splits: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    seed: int = 42,
) -> dict[str, Any]:
    combined: list[dict[str, Any]] = []
    for sname in sorted(splits.keys()):
        combined.extend(dict(r) for r in splits[sname])
    g1 = gate_1_rulename_mitre(combined)
    g2 = gate_2_pii_sid_ip_scrub(combined)
    g3 = gate_3_timestamp_separability(combined, seed=seed)
    g4 = gate_4_metadata_source_auc(combined, seed=seed)
    g5 = gate_5_split_leak_and_token_caps(splits)
    gates = {
        "gate_1_rulename_mitre": g1,
        "gate_2_pii_sid_ip_scrub": g2,
        "gate_3_timestamp_separability": g3,
        "gate_4_metadata_source_auc": g4,
        "gate_5_split_leak_and_token_caps": g5,
    }
    return {
        "total_rows": len(combined),
        "all_gates_passed": all(bool(g["passed"]) for g in gates.values()),
        "gates": gates,
    }


def audit_ocsf_splits(
    splits: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    seed: int = 42,
) -> dict[str, Any]:
    """Run all 5 leakage/token-cap gates, separating real_only when replay exists."""
    has_replay = any(
        bool(r.get("is_replay")) for rows in splits.values() for r in rows
    )
    all_report = _evaluate_gates(splits, seed=seed)
    if has_replay:
        real_splits = {
            sname: [r for r in rows if not r.get("is_replay")]
            for sname, rows in splits.items()
        }
        real_report = _evaluate_gates(real_splits, seed=seed)
        primary = real_report
    else:
        real_report = all_report
        primary = all_report

    return {
        "schema": "m14c_ocsf_leakage_audit_v1",
        "rows_printed": False,
        "has_replay_rows": has_replay,
        "primary_scope": "real_only" if has_replay else "all_rows",
        "split_row_counts": {k: len(v) for k, v in sorted(splits.items())},
        "all_gates_passed": primary["all_gates_passed"],
        "gates": primary["gates"],
        "real_only": real_report,
        "all_rows": all_report,
    }


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line:
            continue
        item = json.loads(line)
        if not isinstance(item, dict):
            raise TypeError(f"Expected JSON object on line {line_no} of {path}")
        rows.append(item)
    return rows


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="5-gate offline OCSF leakage and token-cap auditor"
    )
    parser.add_argument(
        "--split",
        action="append",
        required=True,
        help="Split spec in name=path format (repeatable)",
    )
    parser.add_argument("--output", default=None, help="Optional JSON report path")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any gate fails",
    )
    parser.add_argument(
        "--allow-locked-test",
        action="store_true",
        help="Explicitly allow auditing a gold_locked_test file (default: refused)",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    splits: dict[str, list[dict[str, Any]]] = {}
    for spec in args.split:
        if "=" not in spec:
            print(
                f"ERROR: --split must be name=path, got {spec!r}",
                file=sys.stderr,
            )
            return 2
        sname, raw_path = spec.split("=", 1)
        sname = sname.strip()
        path = Path(raw_path.strip())
        if not sname or not path.is_file():
            print(f"ERROR: invalid split or missing file: {spec!r}", file=sys.stderr)
            return 2
        if "gold_locked_test" in path.name.lower() and not args.allow_locked_test:
            print(
                f"ERROR: refusing to open locked holdout {path.name!r} without "
                "--allow-locked-test",
                file=sys.stderr,
            )
            return 2
        splits[sname] = _load_jsonl(path)

    report = audit_ocsf_splits(splits, seed=args.seed)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    if args.strict and not report["all_gates_passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
