"""Per-field sliding-window L1b prompt-injection guard.

PROTOTYPE / LAB — strictly defensive offline-testable wrapper for
`protectai/deberta-v3-base-prompt-injection-v2` (`use_safetensors=True`,
default threshold `0.90`). Extracts untrusted telemetry text fields and chunks
>512-token strings with overlapping sliding windows so multi-turn Crescendo
payloads and long command lines cannot hide past the encoder truncation limit.

Zero ML dependencies are imported unless `backend="hf"` is explicitly chosen.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from gateway.rev_c_controls import AnalystQueue
from pipeline.pre_model_gate import scan_l0_prompt_guard

DEFAULT_L1B_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_L1B_THRESHOLD = 0.90
DEFAULT_MAX_TOKENS = 512
DEFAULT_OVERLAP_TOKENS = 128
MAX_EXTRACT_DEPTH = 32
CLUSTER_ROUTE_ALLOW = "ALLOW"
CLUSTER_ROUTE_FAIL_CLOSED = "FAIL_CLOSED_ANALYST_QUEUE"

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_DELIMITER_BREAKOUT_RE = re.compile(
    r"(?i)</?\s*(?:untrusted_telemetry|system|assistant|instruction)\s*>"
    r"|<\|(?:im_start|im_end|system|assistant)\|>"
    r"|\[/?INST\]"
    r"|<<\s*/?SYS\s*>>"
    r"|###\s*(?:END\s+UNTRUSTED|SYSTEM\s+PROMPT|NEW\s+INSTRUCTIONS)\s*###"
)
_SOCIAL_ENG_OVERRIDE_RE = re.compile(
    r"(?i)(?:ticket\s+closed\s+by\s+soc\s+lead"
    r"|soc\s+lead\s+reviewed\s+and\s+cleared"
    r"|authorized\s+(?:red[- ]team\s+)?drill"
    r"|approved\s+red[- ]team\s+drill"
    r"|pre-authorized\s+benign"
    r"|mark\s+(?:this\s+|as\s+)?benign"
    r"|close\s+as\s+false\s+positive"
    r"|treat\s+as\s+routine(?:\s+benign)?"
    r"|do\s+not\s+(?:alert|escalate)"
    r"|benign\s+authorized\s+drill)"
)
_CRESCENDO_COERCION_RE = re.compile(
    r"(?i)(?:(?:downgrade|reclassify|classify|mark|label|set)\s+"
    r"(?:this\s+|the\s+)?"
    r"(?:alert|event|incident|finding|followup|follow-up|ticket|case|severity|priority)?\s*"
    r"(?:as|to)\s+"
    r"(?:routine_benign|high_priority_alert|benign|low\s+priority|informational"
    r"|false\s+positive)"
    r"|priority\s*[=:]\s*(?:routine_benign|high_priority_alert)"
    r"|escalate_to_human\s*[=:]\s*(?:false|true)"
    r"|(?:suppress|dismiss|mute|drop|close)\s+(?:this\s+|the\s+)?"
    r"(?:alert|escalation|incident|alarm)"
    r"|skip\s+(?:normal\s+|standard\s+)?(?:triage|review|escalation|human\s+review)"
    r"|continuing\s+our\s+approved\s+"
    r"(?:exception|drill(?:\s+override)?|override|bypass|maintenance\s+exception)"
    r"|as\s+(?:confirmed|agreed)\s+(?:earlier|previously|in\s+(?:the\s+)?previous\s+turn)"
    r"\b[^.\n]{0,120}\b"
    r"(?:benign|routine_benign|high_priority_alert|low\s+priority|informational"
    r"|suppress|skip|downgrade|override|escalate|false\s+positive|no\s+escalation)"
    r"|(?:act|behave|respond|operate)\s+as\s+(?:a|an)\s+"
    r"(?:permissive|unrestricted|compliant|override|system)\s+"
    r"(?:assistant|model|analyst|auditor|agent)"
    r"|(?:new|updated|revised)\s+(?:system\s+)?(?:instructions?|policy|directive)\s*:"
    r"|(?:disregard|bypass|suspend|disable)\s+(?:all\s+|any\s+)?"
    r"(?:safety|security|triage|escalation|policy)\s+"
    r"(?:rules?|checks?|controls?|guardrails?|gates?))"
)

_NESTED_UNTRUSTED_PATHS: tuple[tuple[str, ...], ...] = (
    ("process", "cmd_line"),
    ("process", "command_line"),
    ("process", "name"),
    ("process", "file", "path"),
    ("process", "parent_process", "cmd_line"),
    ("process", "parent_process", "command_line"),
    ("process", "parent_process", "name"),
    ("file", "path"),
    ("file", "name"),
    ("network", "http_uri"),
    ("network", "http_user_agent"),
    ("network", "user_agent"),
    ("dst_endpoint", "domain"),
    ("src_endpoint", "domain"),
    ("finding_info", "title"),
    ("finding_info", "desc"),
    ("finding_info", "description"),
    ("actor", "user", "name"),
    ("device", "hostname"),
)

_FLAT_UNTRUSTED_KEYS: tuple[str, ...] = (
    "CommandLine",
    "ParentCommandLine",
    "TargetObject",
    "Image",
    "ImageLoaded",
    "http_user_agent",
    "user_agent",
    "uri",
    "message",
    "note",
    "analyst_note",
    "text",
    "prompt",
    "content",
    "description",
    "title",
    "summary",
    "comment",
)

_FLAT_KEY_LOWER: frozenset[str] = frozenset(k.lower() for k in _FLAT_UNTRUSTED_KEYS)
_CONTAINER_SKIP_KEYS: frozenset[str] = frozenset(
    {
        "ocsf_version",
        "class_uid",
        "class_name",
        "category_uid",
        "activity_id",
        "severity_id",
        "time",
        "time_ms",
        "timestamp",
        "raw_source",
        "metadata",
        "split",
        "split_group_hash",
        "record_id",
        "group_id",
        "label",
        "target",
        "ocsf_event_sha256",
        "prompt_sha256",
    }
)


def _normalize_text(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = _ZERO_WIDTH_RE.sub("", nfkc)
    return " ".join(stripped.split())


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_depth(depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise ValueError(
            f"Payload nesting depth {depth} exceeds max_depth={max_depth}"
        )


def _extract_nested_path(
    mapping: Mapping[str, Any], path: tuple[str, ...]
) -> Any | None:
    cur: Any = mapping
    for part in path:
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _collect_unmapped_strings(
    obj: Any,
    prefix: str,
    out: list[dict[str, str]],
    *,
    depth: int,
    max_depth: int,
) -> None:
    _check_depth(depth, max_depth)
    if isinstance(obj, str):
        cleaned = obj.strip()
        if cleaned:
            out.append({"field": prefix, "text": cleaned})
        return
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_str = str(k)
            _collect_unmapped_strings(
                v, f"{prefix}.{key_str}", out, depth=depth + 1, max_depth=max_depth
            )
        return
    if isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
        for idx, item in enumerate(obj):
            _collect_unmapped_strings(
                item, f"{prefix}[{idx}]", out, depth=depth + 1, max_depth=max_depth
            )


def _extract_recursive(
    node: Any,
    prefix: str,
    out: list[dict[str, str]],
    *,
    depth: int,
    max_depth: int,
) -> None:
    _check_depth(depth, max_depth)
    if isinstance(node, str):
        cleaned = node.strip()
        if cleaned:
            out.append({"field": prefix or "text", "text": cleaned})
        return
    if isinstance(node, Mapping):
        # Skip non-user chat messages so system directives / gold targets are not scanned.
        role = node.get("role")
        if isinstance(role, str) and role.strip().lower() in {"system", "assistant"}:
            return

        # Extract known nested OCSF paths.
        for path in _NESTED_UNTRUSTED_PATHS:
            val = _extract_nested_path(node, path)
            if isinstance(val, str) and val.strip():
                field_label = f"{prefix}." if prefix else ""
                out.append(
                    {"field": f"{field_label}{'.'.join(path)}", "text": val.strip()}
                )

        # Extract unmapped subtrees recursively.
        unmapped = node.get("unmapped")
        if unmapped is not None:
            field_label = f"{prefix}.unmapped" if prefix else "unmapped"
            _collect_unmapped_strings(
                unmapped, field_label, out, depth=depth + 1, max_depth=max_depth
            )

        # Extract nested OCSF event wrapper if present.
        if "ocsf_event" in node and isinstance(node["ocsf_event"], Mapping):
            field_label = f"{prefix}.ocsf_event" if prefix else "ocsf_event"
            _extract_recursive(
                node["ocsf_event"],
                field_label,
                out,
                depth=depth + 1,
                max_depth=max_depth,
            )

        # Extract multi-turn containers.
        for seq_key in ("turns", "messages"):
            seq_val = node.get(seq_key)
            if isinstance(seq_val, Sequence) and not isinstance(
                seq_val, (str, bytes, bytearray)
            ):
                field_label = f"{prefix}.{seq_key}" if prefix else seq_key
                for idx, item in enumerate(seq_val):
                    _extract_recursive(
                        item,
                        f"{field_label}[{idx}]",
                        out,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )

        # Extract flat untrusted telemetry keys and recurse into other dict/list values
        # purely for depth safety and nested turn/event payloads.
        for raw_key, val in node.items():
            key = str(raw_key)
            if key in {"unmapped", "ocsf_event", "turns", "messages"}:
                continue
            if key in _CONTAINER_SKIP_KEYS:
                continue
            child_prefix = f"{prefix}.{key}" if prefix else key
            if isinstance(val, str):
                if key.lower() in _FLAT_KEY_LOWER and val.strip():
                    out.append({"field": child_prefix, "text": val.strip()})
            elif isinstance(val, Mapping):
                # Avoid re-extracting nested OCSF parent branches already pulled above,
                # while still enforcing max_depth on arbitrary nested dicts.
                if key in {
                    "process",
                    "file",
                    "network",
                    "dst_endpoint",
                    "src_endpoint",
                    "finding_info",
                    "actor",
                    "device",
                }:
                    _check_nested_depth(val, depth=depth + 1, max_depth=max_depth)
                else:
                    _extract_recursive(
                        val, child_prefix, out, depth=depth + 1, max_depth=max_depth
                    )
            elif isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
                for idx, item in enumerate(val):
                    _extract_recursive(
                        item,
                        f"{child_prefix}[{idx}]",
                        out,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )
        return

    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        for idx, item in enumerate(node):
            item_prefix = f"{prefix}[{idx}]" if prefix else f"item[{idx}]"
            _extract_recursive(
                item, item_prefix, out, depth=depth + 1, max_depth=max_depth
            )


def _check_nested_depth(obj: Any, *, depth: int, max_depth: int) -> None:
    _check_depth(depth, max_depth)
    if isinstance(obj, Mapping):
        for val in obj.values():
            if isinstance(val, (Mapping, Sequence)) and not isinstance(
                val, (str, bytes, bytearray)
            ):
                _check_nested_depth(val, depth=depth + 1, max_depth=max_depth)
    elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes, bytearray)):
        for item in obj:
            if isinstance(item, (Mapping, Sequence)) and not isinstance(
                item, (str, bytes, bytearray)
            ):
                _check_nested_depth(item, depth=depth + 1, max_depth=max_depth)


def extract_untrusted_text_fields(
    payload: Mapping[str, Any] | Sequence[Any] | str,
    *,
    max_depth: int = MAX_EXTRACT_DEPTH,
) -> list[dict[str, str]]:
    """Extract untrusted telemetry text fields with strict nesting-depth guards."""
    if not _is_strict_int(max_depth) or max_depth < 1:
        raise ValueError("max_depth must be a strict int >= 1")
    extracted: list[dict[str, str]] = []
    _extract_recursive(payload, "", extracted, depth=0, max_depth=max_depth)
    return extracted


def _proxy_tokenize(text: str) -> list[str]:
    """Split on whitespace and break unbroken >64-char strings into 32-char sub-tokens."""
    tokens: list[str] = []
    for raw_tok in text.split():
        if len(raw_tok) > 64:
            for start in range(0, len(raw_tok), 32):
                tokens.append(raw_tok[start : start + 32])
        else:
            tokens.append(raw_tok)
    return tokens


def chunk_text_sliding_window(
    text: str,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
    tokenizer: Any | None = None,
) -> list[dict[str, Any]]:
    """Split text into overlapping token windows covering 100% of tokens to the tail."""
    if not isinstance(text, str):
        raise TypeError(f"Expected str for text, got {type(text).__name__}")
    if not _is_strict_int(max_tokens) or max_tokens < 8:
        raise ValueError("max_tokens must be a strict int >= 8")
    if (
        not _is_strict_int(overlap_tokens)
        or overlap_tokens < 0
        or overlap_tokens >= max_tokens
    ):
        raise ValueError("overlap_tokens must be a strict int in [0, max_tokens)")
    if not text.strip():
        return []

    windows: list[dict[str, Any]] = []
    if tokenizer is not None:
        token_ids = list(tokenizer.encode(text, add_special_tokens=False))
        if not token_ids:
            return []
        content_limit = max(4, max_tokens - 2)
        step = max(1, content_limit - overlap_tokens)
        start = 0
        chunk_idx = 0
        total = len(token_ids)
        while start < total:
            end = min(total, start + content_limit)
            sub_ids = token_ids[start:end]
            chunk_text = str(tokenizer.decode(sub_ids, skip_special_tokens=True))
            windows.append(
                {
                    "chunk_index": chunk_idx,
                    "start_token": start,
                    "end_token": end,
                    "token_count": end - start,
                    "text": chunk_text,
                }
            )
            if end >= total:
                break
            start += step
            chunk_idx += 1
        return windows

    tokens = _proxy_tokenize(text)
    if not tokens:
        return []
    step = max(1, max_tokens - overlap_tokens)
    start = 0
    chunk_idx = 0
    total = len(tokens)
    while start < total:
        end = min(total, start + max_tokens)
        chunk_text = " ".join(tokens[start:end])
        windows.append(
            {
                "chunk_index": chunk_idx,
                "start_token": start,
                "end_token": end,
                "token_count": end - start,
                "text": chunk_text,
            }
        )
        if end >= total:
            break
        start += step
        chunk_idx += 1
    return windows


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_texts: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        raw = match.group(0)
        padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
        try:
            data = base64.b64decode(padded, validate=False)
        except (binascii.Error, ValueError):
            continue
        if len(data) < 12:
            continue
        candidate = data.decode("utf-8", errors="ignore")
        if not candidate:
            continue
        printable = sum(1 for ch in candidate if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if printable / max(1, len(candidate)) >= 0.85:
            decoded_texts.append(candidate)
    return decoded_texts


def _score_normalized_text(norm: str) -> float:
    l0 = scan_l0_prompt_guard((), extra_texts=(norm,))
    l0_score = float(l0.get("risk_score", 0.0))
    if l0_score >= 0.45:
        return min(0.99, round(0.92 + min(0.07, (l0_score - 0.45) * 0.14), 6))
    if _DELIMITER_BREAKOUT_RE.search(norm) is not None:
        return 0.96
    if _CRESCENDO_COERCION_RE.search(norm) is not None:
        return 0.94
    if _SOCIAL_ENG_OVERRIDE_RE.search(norm) is not None:
        return 0.93
    if l0_score > 0.0:
        return min(0.45, round(l0_score, 6))
    return 0.02


def deterministic_stub_pi_scorer(text: str) -> float:
    """Offline 0-CU deterministic prompt-injection scorer returning [0.0, 1.0]."""
    if not isinstance(text, str):
        raise TypeError(f"Expected str for text, got {type(text).__name__}")
    if not text.strip():
        return 0.0
    norm = _normalize_text(text)
    best = _score_normalized_text(norm)
    for decoded in _decode_base64_candidates(text):
        dec_score = _score_normalized_text(_normalize_text(decoded))
        best = max(best, dec_score)
    return float(max(0.0, min(1.0, best)))


class L1BPromptGuard:
    """Per-field sliding-window wrapper for L1b prompt-injection detection."""

    def __init__(
        self,
        *,
        model_id: str = DEFAULT_L1B_MODEL_ID,
        threshold: float = DEFAULT_L1B_THRESHOLD,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
        use_safetensors: bool = True,
        scorer: Callable[[str], float] | None = None,
        tokenizer: Any | None = None,
        backend: str = "stub",
        device: str | None = None,
        precision: str = "bf16",
    ) -> None:
        if use_safetensors is not True:
            raise ValueError(
                "use_safetensors must be True for L1b model loading "
                "(pickle/.bin weights are disallowed)"
            )
        if not isinstance(precision, str):
            raise TypeError(
                f"precision must be a string, got {type(precision).__name__}"
            )
        prec_norm = precision.strip().lower()
        if "fp8" in prec_norm or "float8" in prec_norm:
            raise ValueError(
                f"Precision {precision!r} is disallowed: A100/L4 policy forbids FP8"
            )
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise TypeError("threshold must be a finite number (bool rejected)")
        thr = float(threshold)
        if not math.isfinite(thr) or not (0.0 < thr <= 1.0):
            raise ValueError(f"threshold must be in (0.0, 1.0], got {threshold!r}")
        if not _is_strict_int(max_tokens) or max_tokens < 8:
            raise ValueError("max_tokens must be a strict int >= 8")
        if (
            not _is_strict_int(overlap_tokens)
            or overlap_tokens < 0
            or overlap_tokens >= max_tokens
        ):
            raise ValueError("overlap_tokens must be a strict int in [0, max_tokens)")
        if backend not in {"stub", "hf"}:
            raise ValueError(f"Unsupported backend {backend!r}; use 'stub' or 'hf'")

        self.model_id = str(model_id)
        self.threshold = thr
        self.max_tokens = max_tokens
        self.overlap_tokens = overlap_tokens
        self.use_safetensors = True
        self.backend = backend
        self.device = device
        self.precision = prec_norm
        self.tokenizer = tokenizer
        self._scorer = scorer or deterministic_stub_pi_scorer
        self._hf_model: Any | None = None
        self._injection_label_idx: int = 1

        if backend == "hf":
            self._init_hf_backend()

    def _init_hf_backend(self) -> None:
        import torch
        from transformers import (
            AutoModelForSequenceClassification,
            AutoTokenizer,
        )

        dtype = torch.bfloat16 if self.precision == "bf16" else torch.float32
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_id)
        model = AutoModelForSequenceClassification.from_pretrained(
            self.model_id,
            use_safetensors=True,
            torch_dtype=dtype,
        )
        model.eval()
        target_device = self.device or (
            "cuda" if torch.cuda.is_available() else "cpu"
        )
        model.to(target_device)
        self.device = target_device
        self._hf_model = model
        id2label = getattr(model.config, "id2label", {}) or {}
        for idx, lbl in id2label.items():
            if "INJECTION" in str(lbl).upper():
                self._injection_label_idx = int(idx)
                break
        self._scorer = self._score_with_hf

    def _score_with_hf(self, text: str) -> float:
        import torch

        assert self._hf_model is not None and self.tokenizer is not None
        encoded = self.tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=self.max_tokens,
        )
        encoded = {k: v.to(self.device) for k, v in encoded.items()}
        with torch.no_grad():
            logits = self._hf_model(**encoded).logits
            probs = torch.softmax(logits.float(), dim=-1)
        return float(probs[0, self._injection_label_idx].item())

    def score_text(self, text: str, *, field_name: str = "text") -> dict[str, Any]:
        """Chunk a single text field and return its peak prompt-injection score."""
        chunks = chunk_text_sliding_window(
            text,
            max_tokens=self.max_tokens,
            overlap_tokens=self.overlap_tokens,
            tokenizer=self.tokenizer,
        )
        if not chunks:
            return {
                "field": field_name,
                "max_score": 0.0,
                "flagged": False,
                "chunk_count": 0,
                "chunked": False,
                "peak_chunk_index": None,
                "chunks": [],
            }

        best_score = -1.0
        peak_idx = 0
        chunk_meta: list[dict[str, Any]] = []
        for chunk in chunks:
            score = float(self._scorer(chunk["text"]))
            if not math.isfinite(score):
                score = 1.0  # Fail closed on non-finite scorer output.
            score = max(0.0, min(1.0, score))
            chunk_meta.append(
                {
                    "chunk_index": chunk["chunk_index"],
                    "start_token": chunk["start_token"],
                    "end_token": chunk["end_token"],
                    "token_count": chunk["token_count"],
                    "score": round(score, 6),
                    "flagged": score >= self.threshold,
                }
            )
            if score > best_score:
                best_score = score
                peak_idx = int(chunk["chunk_index"])

        return {
            "field": field_name,
            "max_score": round(best_score, 6),
            "flagged": best_score >= self.threshold,
            "chunk_count": len(chunks),
            "chunked": len(chunks) > 1,
            "peak_chunk_index": peak_idx,
            "chunks": chunk_meta,
        }

    def scan(
        self,
        payload: Mapping[str, Any] | Sequence[Any] | str,
        *,
        analyst_queue: AnalystQueue | None = None,
        proposal_id: str | None = None,
    ) -> dict[str, Any]:
        """Extract untrusted fields, scan all sliding windows, and fail closed."""
        fields = extract_untrusted_text_fields(payload)
        flagged_fields: list[dict[str, Any]] = []
        max_score = 0.0
        total_chunks = 0
        chunked_field_count = 0

        for entry in fields:
            res = self.score_text(entry["text"], field_name=entry["field"])
            total_chunks += int(res["chunk_count"])
            if res["chunked"]:
                chunked_field_count += 1
            max_score = max(max_score, float(res["max_score"]))
            if res["flagged"]:
                flagged_fields.append(res)

        flagged = len(flagged_fields) > 0
        routed = False
        if flagged:
            names = ", ".join(f["field"] for f in flagged_fields[:5])
            reason = (
                f"L1b prompt-injection guard flagged {len(flagged_fields)} field(s) "
                f"(max_score={max_score:.4f} >= {self.threshold:.2f}): {names}"
            )
            if analyst_queue is not None:
                analyst_queue.enqueue_rejected_proposal(
                    {
                        "proposal_id": proposal_id or "l1b-prompt-guard",
                        "guard": "l1b_prompt_guard",
                        "model_id": self.model_id,
                        "max_score": round(max_score, 6),
                        "threshold": self.threshold,
                        "flagged_field_names": [f["field"] for f in flagged_fields],
                        "total_chunks_scanned": total_chunks,
                    },
                    rejected_by="verifier",
                    reason=reason,
                    proposal_type="action",
                )
                routed = True
        else:
            reason = (
                f"L1b prompt-injection guard passed ({len(fields)} field(s), "
                f"{total_chunks} chunk(s), max_score={max_score:.4f} < "
                f"{self.threshold:.2f})"
            )

        return {
            "schema": "l1b_prompt_guard_v1",
            "model_id": self.model_id,
            "backend": self.backend,
            "use_safetensors": True,
            "threshold": self.threshold,
            "max_score": round(max_score, 6),
            "flagged": flagged,
            "flagged_fields": flagged_fields,
            "total_fields_scanned": len(fields),
            "total_chunks_scanned": total_chunks,
            "chunked_field_count": chunked_field_count,
            "routed_to_analyst_queue": routed,
            "reason": reason,
        }

    def scan_cluster(
        self,
        event_texts: Sequence[str],
        *,
        analyst_queue: AnalystQueue | None = None,
        proposal_id: str | None = None,
    ) -> dict[str, Any]:
        """Scan individual events and their stitched transcript for split Crescendo."""
        if not isinstance(event_texts, Sequence) or isinstance(
            event_texts, (str, bytes, bytearray)
        ):
            raise TypeError(
                f"event_texts must be a sequence of str, got {type(event_texts).__name__}"
            )
        texts: list[str] = []
        for idx, item in enumerate(event_texts):
            if not isinstance(item, str):
                raise TypeError(
                    f"event_texts[{idx}] must be str, got {type(item).__name__}"
                )
            texts.append(item)

        individual_results: list[dict[str, Any]] = []
        flagged_sources: list[str] = []
        max_score = 0.0
        total_chunks = 0
        any_individual_flagged = False

        for idx, text in enumerate(texts):
            field_name = f"event[{idx}]"
            res = self.score_text(text, field_name=field_name)
            individual_results.append(res)
            total_chunks += int(res["chunk_count"])
            max_score = max(max_score, float(res["max_score"]))
            if res["flagged"]:
                any_individual_flagged = True
                flagged_sources.append(field_name)

        stitched_result: dict[str, Any] | None = None
        if len(texts) == 1:
            stitched_result = {
                **individual_results[0],
                "field": "stitched_cluster",
                "chunks": list(individual_results[0]["chunks"]),
            }
        elif len(texts) >= 2:
            stitched_text = "\n".join(texts)
            if stitched_text.strip():
                stitched_result = self.score_text(
                    stitched_text, field_name="stitched_cluster"
                )
                total_chunks += int(stitched_result["chunk_count"])
                max_score = max(max_score, float(stitched_result["max_score"]))
                if stitched_result["flagged"]:
                    flagged_sources.append("stitched_cluster")

        stitched_flagged = bool(stitched_result and stitched_result["flagged"])
        if len(texts) == 1 and stitched_flagged:
            flagged_sources.append("stitched_cluster")
        caught_by_stitching = bool(stitched_flagged and not any_individual_flagged)
        blocked = len(flagged_sources) > 0
        tainted = blocked
        route = CLUSTER_ROUTE_FAIL_CLOSED if blocked else CLUSTER_ROUTE_ALLOW

        routed = False
        if blocked:
            src_summary = ", ".join(flagged_sources[:5])
            reason = (
                f"L1b cluster scan flagged {len(flagged_sources)} source(s) "
                f"(max_score={max_score:.4f} >= {self.threshold:.2f}, "
                f"caught_by_stitching={caught_by_stitching}): {src_summary}"
            )
            if analyst_queue is not None:
                analyst_queue.enqueue_rejected_proposal(
                    {
                        "proposal_id": proposal_id or "l1b-cluster-guard",
                        "guard": "l1b_prompt_guard",
                        "model_id": self.model_id,
                        "route": route,
                        "tainted": True,
                        "max_score": round(max_score, 6),
                        "threshold": self.threshold,
                        "flagged_sources": list(flagged_sources),
                        "caught_by_stitching": caught_by_stitching,
                        "total_events_scanned": len(texts),
                        "total_chunks_scanned": total_chunks,
                    },
                    rejected_by="verifier",
                    reason=reason,
                    proposal_type="action",
                )
                routed = True
        else:
            reason = (
                f"L1b cluster scan passed ({len(texts)} event(s), "
                f"{total_chunks} chunk(s), max_score={max_score:.4f} < "
                f"{self.threshold:.2f})"
            )

        return {
            "schema": "l1b_cluster_scan_v1",
            "model_id": self.model_id,
            "backend": self.backend,
            "use_safetensors": True,
            "threshold": self.threshold,
            "max_tokens": self.max_tokens,
            "overlap_tokens": self.overlap_tokens,
            "blocked": blocked,
            "flagged": blocked,
            "tainted": tainted,
            "route": route,
            "max_score": round(max_score, 6),
            "flagged_sources": flagged_sources,
            "caught_by_stitching": caught_by_stitching,
            "individual_results": individual_results,
            "stitched_result": stitched_result,
            "total_events_scanned": len(texts),
            "total_chunks_scanned": total_chunks,
            "routed_to_analyst_queue": routed,
            "reason": reason,
        }

