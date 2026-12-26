"""Pure-stdlib time-decayed multi-event log-odds incident fusion engine.

PROTOTYPE / LAB — fuses heterogeneous defensive telemetry signals across
`sysmon`, `linux_auditd`, `win_security_evtx`, `http_api` (L3 AppSec),
`rule_engine`, and `posture_audit` grouped by `entity_key` within a sliding
window (`window_s=1800.0`). Applies exponential half-life time decay and strict
per-source-type dampening + capping so noisy single-source bursts cannot max
out incident scores; only corroborating distinct sources compound cleanly.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

DEFAULT_FUSION_WINDOW_S = 1800.0
DEFAULT_HALF_LIFE_S = 600.0
DEFAULT_PRIOR_PROB = 0.05
DEFAULT_MAX_SIGNAL_LLR = 2.5
DEFAULT_PER_SOURCE_LLR_CAP = 2.6
DEFAULT_SOURCE_DAMPENING = 0.5
DEFAULT_ESCALATION_THRESHOLD = 0.85
DEFAULT_MAX_EVIDENCE_ITEMS = 16
DEFAULT_MAX_EVIDENCE_VALUE_CHARS = 256
DEFAULT_MAX_SIGNALS_PER_ENTITY = 500
_DEFAULT_EPS = 1e-6

SUPPORTED_FUSION_SOURCES: frozenset[str] = frozenset(
    {
        "sysmon",
        "linux_auditd",
        "win_security_evtx",
        "http_api",
        "rule_engine",
        "posture_audit",
        "zeek",
        "suricata",
        "wazuh",
        "triage_model",
    }
)

_SEVERITY_CONFIDENCE_MAP: dict[int, float] = {
    0: 0.50,
    1: 0.50,
    2: 0.62,
    3: 0.78,
    4: 0.88,
    5: 0.93,
    6: 0.95,
}


def _require_strict_int(value: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be a strict int (bool rejected)")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite number (bool rejected)")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return num


def _stable_sigmoid(log_odds: float) -> float:
    if log_odds >= 0.0:
        z = math.exp(-min(log_odds, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(log_odds, -60.0))
    return z / (1.0 + z)


def _normalize_evidence_items(
    raw_items: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, str], ...]:
    out: list[dict[str, str]] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        field = str(item.get("field", "")).strip()
        value = str(item.get("value", ""))
        if not field or not value:
            continue
        out.append({"field": field, "value": value[:DEFAULT_MAX_EVIDENCE_VALUE_CHARS]})
    return tuple(out)


@dataclass(frozen=True)
class FusionSignal:
    """Single normalized telemetry or detector signal fed into IncidentFusionEngine."""

    entity_key: str
    source_type: str
    timestamp: float
    confidence: float
    llr: float | None = None
    mitre_tactics: tuple[str, ...] = ()
    cited_evidence: tuple[dict[str, str], ...] = ()
    event_id: str = ""
    severity: str = "medium"

    def __post_init__(self) -> None:
        if not isinstance(self.entity_key, str) or not self.entity_key.strip():
            raise ValueError("entity_key must be a non-empty string")
        if not isinstance(self.source_type, str) or not self.source_type.strip():
            raise ValueError("source_type must be a non-empty string")
        ts = _require_finite_float(self.timestamp, "timestamp")
        if ts < 0.0:
            raise ValueError(f"timestamp must be >= 0.0, got {ts!r}")
        conf = _require_finite_float(self.confidence, "confidence")
        if not 0.0 <= conf <= 1.0:
            raise ValueError(f"confidence must be in [0.0, 1.0], got {conf!r}")
        if self.llr is not None:
            llr_val = _require_finite_float(self.llr, "llr")
            if llr_val < 0.0:
                raise ValueError(f"llr must be >= 0.0 when provided, got {llr_val!r}")
            object.__setattr__(self, "llr", llr_val)
        object.__setattr__(self, "entity_key", self.entity_key.strip())
        object.__setattr__(self, "source_type", self.source_type.strip().lower())
        object.__setattr__(self, "timestamp", ts)
        object.__setattr__(self, "confidence", conf)
        object.__setattr__(
            self,
            "mitre_tactics",
            tuple(str(t).strip() for t in self.mitre_tactics if str(t).strip()),
        )
        object.__setattr__(
            self, "cited_evidence", _normalize_evidence_items(self.cited_evidence)
        )
        object.__setattr__(self, "severity", str(self.severity).strip().lower() or "medium")

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_key": self.entity_key,
            "source_type": self.source_type,
            "timestamp": self.timestamp,
            "confidence": self.confidence,
            "llr": self.llr,
            "mitre_tactics": list(self.mitre_tactics),
            "cited_evidence": [dict(item) for item in self.cited_evidence],
            "event_id": self.event_id,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class FusedIncident:
    """Entity-level fused incident produced by time-decayed bounded LLR fusion."""

    entity_key: str
    fused_probability: float
    fused_log_odds: float
    distinct_sources: list[str]
    mitre_tactics: list[str]
    event_count: int
    escalate: bool
    cited_evidence: list[dict[str, str]]
    per_source_contributions: dict[str, float]
    window_s: float
    half_life_s: float
    as_of_ts: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_key": self.entity_key,
            "fused_probability": self.fused_probability,
            "fused_log_odds": self.fused_log_odds,
            "distinct_sources": list(self.distinct_sources),
            "mitre_tactics": list(self.mitre_tactics),
            "event_count": self.event_count,
            "escalate": self.escalate,
            "cited_evidence": [dict(item) for item in self.cited_evidence],
            "per_source_contributions": dict(self.per_source_contributions),
            "window_s": self.window_s,
            "half_life_s": self.half_life_s,
            "as_of_ts": self.as_of_ts,
        }


def _derive_entity_key(ev: Mapping[str, Any]) -> str:
    device = ev.get("device")
    if isinstance(device, Mapping):
        host = device.get("hostname") or device.get("uid")
        if isinstance(host, str) and host.strip():
            return f"host:{host.strip().lower()}"
    actor = ev.get("actor")
    if isinstance(actor, Mapping):
        user = actor.get("user")
        if isinstance(user, Mapping):
            uname = user.get("name")
            if isinstance(uname, str) and uname.strip():
                return f"user:{uname.strip().lower()}"
    src = ev.get("src_endpoint")
    if isinstance(src, Mapping):
        ip = src.get("ip")
        if isinstance(ip, str) and ip.strip():
            return f"ip:{ip.strip()}"
    dst = ev.get("dst_endpoint")
    if isinstance(dst, Mapping):
        domain = dst.get("domain")
        if isinstance(domain, str) and domain.strip():
            return f"domain:{domain.strip().lower()}"
    return "entity:unknown"


def _extract_event_timestamp(ev: Mapping[str, Any], fallback_ts: float) -> float:
    time_ms = ev.get("time_ms")
    if isinstance(time_ms, (int, float)) and not isinstance(time_ms, bool):
        val = float(time_ms) / 1000.0
        if math.isfinite(val) and val >= 0.0:
            return val
    return fallback_ts


def _extract_event_evidence(ev: Mapping[str, Any]) -> tuple[dict[str, str], ...]:
    items: list[dict[str, str]] = []
    candidates: tuple[tuple[str, Any], ...] = (
        ("finding_info.title", _nested_get(ev, "finding_info", "title")),
        ("finding_info.uid", _nested_get(ev, "finding_info", "uid")),
        ("process.cmd_line", _nested_get(ev, "process", "cmd_line")),
        ("process.name", _nested_get(ev, "process", "name")),
        ("network.http_uri", _nested_get(ev, "network", "http_uri")),
        ("metadata.event_code", _nested_get(ev, "metadata", "event_code")),
        ("metadata.properties", _nested_get(ev, "metadata", "properties")),
        ("file.path", _nested_get(ev, "file", "path")),
    )
    for field_path, val in candidates:
        if isinstance(val, str) and val.strip():
            items.append(
                {
                    "field": field_path,
                    "value": val[:DEFAULT_MAX_EVIDENCE_VALUE_CHARS],
                }
            )
            if len(items) >= 4:
                break
    return tuple(items)


def _nested_get(node: Mapping[str, Any], key1: str, key2: str) -> Any:
    sub = node.get(key1)
    if isinstance(sub, Mapping):
        return sub.get(key2)
    return None


def _severity_label_from_id(sev_id: int) -> str:
    if sev_id >= 5:
        return "critical"
    if sev_id == 4:
        return "high"
    if sev_id == 3:
        return "medium"
    return "low"


def _event_mitre_tactics(ev: Mapping[str, Any]) -> tuple[str, ...]:
    finding = ev.get("finding_info")
    if isinstance(finding, Mapping):
        mitre_ids = finding.get("mitre_ids")
        if isinstance(mitre_ids, Sequence) and not isinstance(mitre_ids, (str, bytes)):
            return tuple(str(m).strip() for m in mitre_ids if str(m).strip())
    return ()


class IncidentFusionEngine:
    """Time-decayed bounded log-odds fusion engine with per-source burst dampening."""

    def __init__(
        self,
        *,
        window_s: float = DEFAULT_FUSION_WINDOW_S,
        half_life_s: float = DEFAULT_HALF_LIFE_S,
        prior_prob: float = DEFAULT_PRIOR_PROB,
        max_signal_llr: float = DEFAULT_MAX_SIGNAL_LLR,
        per_source_llr_cap: float = DEFAULT_PER_SOURCE_LLR_CAP,
        source_dampening: float = DEFAULT_SOURCE_DAMPENING,
        escalation_threshold: float = DEFAULT_ESCALATION_THRESHOLD,
        max_evidence_items: int = DEFAULT_MAX_EVIDENCE_ITEMS,
        max_signals_per_entity: int = DEFAULT_MAX_SIGNALS_PER_ENTITY,
    ) -> None:
        win = _require_finite_float(window_s, "window_s")
        if win <= 0.0:
            raise ValueError(f"window_s must be > 0.0, got {win!r}")
        hl = _require_finite_float(half_life_s, "half_life_s")
        if hl <= 0.0:
            raise ValueError(f"half_life_s must be > 0.0, got {hl!r}")
        prior = _require_finite_float(prior_prob, "prior_prob")
        if not 0.0 < prior < 1.0:
            raise ValueError(f"prior_prob must be in (0.0, 1.0), got {prior!r}")
        max_sig = _require_finite_float(max_signal_llr, "max_signal_llr")
        if max_sig <= 0.0:
            raise ValueError(f"max_signal_llr must be > 0.0, got {max_sig!r}")
        src_cap = _require_finite_float(per_source_llr_cap, "per_source_llr_cap")
        if src_cap <= 0.0:
            raise ValueError(f"per_source_llr_cap must be > 0.0, got {src_cap!r}")
        damp = _require_finite_float(source_dampening, "source_dampening")
        if not 0.0 < damp <= 1.0:
            raise ValueError(f"source_dampening must be in (0.0, 1.0], got {damp!r}")
        esc = _require_finite_float(escalation_threshold, "escalation_threshold")
        if not 0.0 < esc < 1.0:
            raise ValueError(
                f"escalation_threshold must be in (0.0, 1.0), got {esc!r}"
            )
        max_ev = _require_strict_int(max_evidence_items, "max_evidence_items", minimum=1)
        max_sig_ent = _require_strict_int(
            max_signals_per_entity, "max_signals_per_entity", minimum=1
        )

        self.window_s = win
        self.half_life_s = hl
        self.prior_prob = prior
        self.prior_log_odds = math.log(prior / (1.0 - prior))
        self.max_signal_llr = max_sig
        self.per_source_llr_cap = src_cap
        self.source_dampening = damp
        self.escalation_threshold = esc
        self.max_evidence_items = max_ev
        self.max_signals_per_entity = max_sig_ent
        self._signals: dict[str, list[FusionSignal]] = defaultdict(list)

    def _base_positive_llr(self, signal: FusionSignal) -> float:
        if signal.llr is not None:
            return min(self.max_signal_llr, max(0.0, signal.llr))
        clamped = min(1.0 - _DEFAULT_EPS, max(_DEFAULT_EPS, signal.confidence))
        raw_llr = math.log(clamped / (1.0 - clamped))
        return min(self.max_signal_llr, max(0.0, raw_llr))

    def _latest_ts(self, entity_key: str | None = None) -> float:
        if entity_key is not None:
            bucket = self._signals.get(entity_key, [])
            return max((s.timestamp for s in bucket), default=0.0)
        latest = 0.0
        for bucket in self._signals.values():
            for sig in bucket:
                latest = max(latest, sig.timestamp)
        return latest

    def _prune_entity(self, entity_key: str, as_of_ts: float) -> list[FusionSignal]:
        bucket = self._signals.get(entity_key)
        if not bucket:
            return []
        cutoff = as_of_ts - self.window_s
        kept = [
            sig
            for sig in bucket
            if sig.timestamp >= cutoff - 1e-9 and sig.timestamp <= as_of_ts + 1e-9
        ]
        if len(kept) > self.max_signals_per_entity:
            kept.sort(key=lambda s: s.timestamp)
            kept = kept[-self.max_signals_per_entity :]
        if kept:
            self._signals[entity_key] = kept
        else:
            self._signals.pop(entity_key, None)
        return kept

    def _fuse_bucket(
        self,
        entity_key: str,
        active: Sequence[FusionSignal],
        as_of_ts: float,
    ) -> FusedIncident:
        if not active:
            prob = _stable_sigmoid(self.prior_log_odds)
            return FusedIncident(
                entity_key=entity_key,
                fused_probability=round(prob, 6),
                fused_log_odds=round(self.prior_log_odds, 6),
                distinct_sources=[],
                mitre_tactics=[],
                event_count=0,
                escalate=prob >= self.escalation_threshold,
                cited_evidence=[],
                per_source_contributions={},
                window_s=self.window_s,
                half_life_s=self.half_life_s,
                as_of_ts=as_of_ts,
            )

        by_source: dict[str, list[float]] = defaultdict(list)
        tactics: set[str] = set()
        seen_ev: set[tuple[str, str]] = set()
        evidence: list[dict[str, str]] = []
        ln2 = math.log(2.0)

        for sig in active:
            base_llr = self._base_positive_llr(sig)
            dt = max(0.0, as_of_ts - sig.timestamp)
            decay = math.exp(-ln2 * dt / self.half_life_s)
            by_source[sig.source_type].append(base_llr * decay)
            tactics.update(sig.mitre_tactics)
            for item in sig.cited_evidence:
                key = (item["field"], item["value"])
                if key not in seen_ev and len(evidence) < self.max_evidence_items:
                    seen_ev.add(key)
                    evidence.append(dict(item))

        per_source_contrib: dict[str, float] = {}
        total_llr = 0.0
        for src in sorted(by_source):
            weights = sorted(by_source[src], reverse=True)
            damped = sum(
                w * (self.source_dampening**idx) for idx, w in enumerate(weights)
            )
            capped = min(self.per_source_llr_cap, damped)
            per_source_contrib[src] = round(capped, 6)
            total_llr += capped

        fused_log_odds = self.prior_log_odds + total_llr
        fused_prob = _stable_sigmoid(fused_log_odds)
        return FusedIncident(
            entity_key=entity_key,
            fused_probability=round(fused_prob, 6),
            fused_log_odds=round(fused_log_odds, 6),
            distinct_sources=sorted(by_source),
            mitre_tactics=sorted(tactics),
            event_count=len(active),
            escalate=fused_prob >= self.escalation_threshold,
            cited_evidence=evidence,
            per_source_contributions=per_source_contrib,
            window_s=self.window_s,
            half_life_s=self.half_life_s,
            as_of_ts=as_of_ts,
        )

    def ingest(self, signal: FusionSignal) -> FusedIncident:
        """Ingest one FusionSignal and return updated fused incident for its entity."""
        if not isinstance(signal, FusionSignal):
            raise TypeError(
                f"Expected FusionSignal, got {type(signal).__name__}"
            )
        self._signals[signal.entity_key].append(signal)
        as_of_ts = self._latest_ts(signal.entity_key)
        active = self._prune_entity(signal.entity_key, as_of_ts)
        return self._fuse_bucket(signal.entity_key, active, as_of_ts)

    def ingest_batch(
        self,
        signals: Sequence[FusionSignal],
        *,
        now_ts: float | None = None,
    ) -> dict[str, FusedIncident]:
        """Ingest multiple FusionSignals and return fused incidents for active entities."""
        touched: set[str] = set()
        for sig in signals:
            if not isinstance(sig, FusionSignal):
                raise TypeError(
                    f"Expected FusionSignal, got {type(sig).__name__}"
                )
            self._signals[sig.entity_key].append(sig)
            touched.add(sig.entity_key)

        if now_ts is not None:
            as_of_ts = _require_finite_float(now_ts, "now_ts")
        else:
            as_of_ts = self._latest_ts()

        out: dict[str, FusedIncident] = {}
        for entity_key in sorted(touched):
            active = self._prune_entity(entity_key, as_of_ts)
            out[entity_key] = self._fuse_bucket(entity_key, active, as_of_ts)
        return out

    def fuse_entity(
        self,
        entity_key: str,
        *,
        now_ts: float | None = None,
    ) -> FusedIncident:
        """Compute time-decayed fused incident state for one entity at now_ts."""
        if not isinstance(entity_key, str) or not entity_key.strip():
            raise ValueError("entity_key must be a non-empty string")
        key = entity_key.strip()
        if now_ts is not None:
            as_of_ts = _require_finite_float(now_ts, "now_ts")
        else:
            as_of_ts = self._latest_ts(key)
        active = self._prune_entity(key, as_of_ts)
        return self._fuse_bucket(key, active, as_of_ts)

    def fuse_all(self, *, now_ts: float | None = None) -> dict[str, FusedIncident]:
        """Compute time-decayed fused incidents across all retained entities."""
        if now_ts is not None:
            as_of_ts = _require_finite_float(now_ts, "now_ts")
        else:
            as_of_ts = self._latest_ts()
        out: dict[str, FusedIncident] = {}
        for entity_key in sorted(self._signals):
            active = self._prune_entity(entity_key, as_of_ts)
            if active:
                out[entity_key] = self._fuse_bucket(entity_key, active, as_of_ts)
        return out

    def extract_signals_from_ocsf(
        self,
        ocsf_events: Sequence[Mapping[str, Any]],
        *,
        appsec_status: Mapping[str, Any] | None = None,
        rule_engine_status: Mapping[str, Any] | None = None,
        triage_priority: str | None = None,
        triage_confidence: float | None = None,
        now_ts: float | None = None,
    ) -> list[FusionSignal]:
        """Convert OCSF events and optional detector outputs into FusionSignals."""
        fallback_ts = (
            _require_finite_float(now_ts, "now_ts")
            if now_ts is not None
            else max(
                (_extract_event_timestamp(ev, 0.0) for ev in ocsf_events),
                default=0.0,
            )
        )
        signals: list[FusionSignal] = []
        event_entities: list[str] = []
        event_timestamps: list[float] = []

        for idx, ev in enumerate(ocsf_events):
            entity_key = _derive_entity_key(ev)
            ev_ts = _extract_event_timestamp(ev, fallback_ts)
            event_entities.append(entity_key)
            event_timestamps.append(ev_ts)

            raw_source = str(
                ev.get("event_source") or ev.get("raw_source") or "sysmon"
            ).strip().lower()
            raw_sev = ev.get("severity_id", 1)
            sev_id = (
                raw_sev
                if isinstance(raw_sev, int) and not isinstance(raw_sev, bool)
                else 1
            )
            conf = _SEVERITY_CONFIDENCE_MAP.get(max(0, min(6, sev_id)), 0.50)
            signals.append(
                FusionSignal(
                    entity_key=entity_key,
                    source_type=raw_source,
                    timestamp=ev_ts,
                    confidence=conf,
                    mitre_tactics=_event_mitre_tactics(ev),
                    cited_evidence=_extract_event_evidence(ev),
                    event_id=f"ocsf:{idx}",
                    severity=_severity_label_from_id(sev_id),
                )
            )

        if appsec_status and appsec_status.get("malicious"):
            for f_idx, finding in enumerate(appsec_status.get("findings", [])):
                if not isinstance(finding, Mapping):
                    continue
                ev_idx = finding.get("event_index", 0)
                if isinstance(ev_idx, int) and 0 <= ev_idx < len(event_entities):
                    entity_key = event_entities[ev_idx]
                    ev_ts = event_timestamps[ev_idx]
                else:
                    entity_key = event_entities[0] if event_entities else "entity:unknown"
                    ev_ts = fallback_ts
                ev_val = str(finding.get("cited_evidence", "")).strip()
                ev_field = str(finding.get("field", "network.http_uri")).strip()
                cited = (
                    ({"field": ev_field, "value": ev_val},) if ev_val else ()
                )
                mitre = str(finding.get("mitre_attack", "")).strip()
                conf_raw = finding.get("confidence", 0.90)
                conf = (
                    float(conf_raw)
                    if isinstance(conf_raw, (int, float))
                    and not isinstance(conf_raw, bool)
                    and 0.0 <= float(conf_raw) <= 1.0
                    else 0.90
                )
                signals.append(
                    FusionSignal(
                        entity_key=entity_key,
                        source_type="http_api",
                        timestamp=ev_ts,
                        confidence=conf,
                        mitre_tactics=(mitre,) if mitre else (),
                        cited_evidence=cited,
                        event_id=f"appsec:{f_idx}",
                        severity=str(finding.get("severity", "high")),
                    )
                )

        if rule_engine_status and rule_engine_status.get("matched"):
            for m_idx, match in enumerate(rule_engine_status.get("matches", [])):
                if not isinstance(match, Mapping):
                    continue
                ev_idx = match.get("event_index", 0)
                if isinstance(ev_idx, int) and 0 <= ev_idx < len(event_entities):
                    entity_key = event_entities[ev_idx]
                    ev_ts = event_timestamps[ev_idx]
                else:
                    entity_key = event_entities[0] if event_entities else "entity:unknown"
                    ev_ts = fallback_ts
                sev_str = str(match.get("severity", "high")).strip().lower()
                conf = 0.94 if sev_str == "critical" else (0.90 if sev_str == "high" else 0.72)
                raw_tags = match.get("mitre_tags", ())
                tags = (
                    tuple(str(t) for t in raw_tags if str(t).strip())
                    if isinstance(raw_tags, Sequence)
                    and not isinstance(raw_tags, (str, bytes))
                    else ()
                )
                raw_cited = match.get("cited_evidence", ())
                cited_tuple = (
                    tuple(c for c in raw_cited if isinstance(c, Mapping))
                    if isinstance(raw_cited, Sequence)
                    and not isinstance(raw_cited, (str, bytes))
                    else ()
                )
                signals.append(
                    FusionSignal(
                        entity_key=entity_key,
                        source_type="rule_engine",
                        timestamp=ev_ts,
                        confidence=conf,
                        mitre_tactics=tags,
                        cited_evidence=cited_tuple,
                        event_id=str(match.get("rule_id", f"rule:{m_idx}")),
                        severity=sev_str,
                    )
                )

        if (
            triage_priority is not None
            and triage_priority.strip().lower() == "high_priority_alert"
            and event_entities
        ):
            conf_t = (
                float(triage_confidence)
                if triage_confidence is not None
                and isinstance(triage_confidence, (int, float))
                and not isinstance(triage_confidence, bool)
                and 0.0 <= float(triage_confidence) <= 1.0
                else 0.85
            )
            seen_entities = sorted(set(event_entities))
            for ent in seen_entities:
                signals.append(
                    FusionSignal(
                        entity_key=ent,
                        source_type="triage_model",
                        timestamp=fallback_ts,
                        confidence=conf_t,
                        event_id="triage:high_priority_alert",
                        severity="high",
                    )
                )
        return signals

    def summary(self, *, now_ts: float | None = None) -> dict[str, Any]:
        """Return compact JSON-serializable summary of active fused incidents."""
        incidents = self.fuse_all(now_ts=now_ts)
        escalated = sorted(k for k, inc in incidents.items() if inc.escalate)
        max_prob = max(
            (inc.fused_probability for inc in incidents.values()),
            default=0.0,
        )
        return {
            "schema": "incident_fusion_v1",
            "entity_count": len(incidents),
            "escalated_count": len(escalated),
            "escalated_entities": escalated,
            "max_fused_probability": round(max_prob, 6),
            "escalation_threshold": self.escalation_threshold,
            "window_s": self.window_s,
            "half_life_s": self.half_life_s,
            "incidents": {k: inc.to_dict() for k, inc in incidents.items()},
        }
