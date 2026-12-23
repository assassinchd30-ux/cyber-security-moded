"""Convert `semgrep --json` output into structured source-to-sink slices.

Static analysis runs deterministically outside the LLM using Semgrep, CodeQL,
or Joern; this stdlib module parses Semgrep JSON output (including taint
`dataflow_trace` entries) into bounded source-to-sink slices.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


def _normalize_cwe(raw_cwe: Any) -> list[str]:
    if raw_cwe is None:
        return []
    if isinstance(raw_cwe, str):
        return [raw_cwe.strip()] if raw_cwe.strip() else []
    if isinstance(raw_cwe, Sequence) and not isinstance(raw_cwe, (str, bytes)):
        return [str(item).strip() for item in raw_cwe if str(item).strip()]
    return [str(raw_cwe)]


def _loc_dict(loc: Any, snippet: Any = "") -> dict[str, Any] | None:
    if not isinstance(loc, Mapping):
        return None
    start = loc.get("start") if isinstance(loc.get("start"), Mapping) else {}
    end = loc.get("end") if isinstance(loc.get("end"), Mapping) else {}
    path = loc.get("path")
    if not path or start.get("line") is None:
        return None
    end_line = end.get("line") if end.get("line") is not None else start["line"]
    return {
        "path": str(path),
        "start_line": int(start["line"]),
        "start_col": int(start.get("col", 1)),
        "end_line": int(end_line),
        "end_col": int(end.get("col", 1)),
        "code": str(snippet) if snippet is not None else "",
    }


def _extract_trace_node(node: Any, _depth: int = 0) -> dict[str, Any] | None:
    """Unwrap Semgrep CliLoc and nested CliCall dataflow trace nodes."""
    if _depth > 64:
        raise ValueError("Dataflow trace nesting depth exceeded")
    if not isinstance(node, Sequence) or isinstance(node, (str, bytes)):
        return None
    if len(node) != 2 or not isinstance(node[0], str):
        return None

    kind, body = node[0], node[1]
    if kind == "CliLoc":
        if (
            isinstance(body, Sequence)
            and not isinstance(body, (str, bytes))
            and len(body) >= 2
        ):
            return _loc_dict(body[0], body[1])
        return None

    if kind == "CliCall":
        if (
            isinstance(body, Sequence)
            and not isinstance(body, (str, bytes))
            and len(body) >= 3
        ):
            nested = _extract_trace_node(body[2], _depth=_depth + 1)
            if nested is not None:
                return nested
            return _loc_dict(body[0], "")
        return None

    return None


def _read_bounded_context(
    repo_root: Path | None,
    rel_path: str,
    start_line: int,
    end_line: int,
    context_lines: int,
) -> list[dict[str, Any]]:
    """Read bounded source lines safely within repo_root, blocking path traversal."""
    if repo_root is None or not rel_path or context_lines < 0 or "\x00" in rel_path:
        return []
    try:
        root_resolved = repo_root.resolve()
        candidate = Path(rel_path)
        target = (
            candidate.resolve()
            if candidate.is_absolute()
            else (root_resolved / candidate).resolve()
        )
        if not target.is_relative_to(root_resolved) or not target.is_file():
            return []
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if not lines:
        return []
    first = max(1, start_line - context_lines)
    last = min(len(lines), end_line + context_lines)
    if first > last:
        return []
    return [
        {"line": line_no, "text": lines[line_no - 1]}
        for line_no in range(first, last + 1)
    ]


def _enrich_step(
    role: str,
    node: Mapping[str, Any],
    repo_root: Path | None,
    context_lines: int,
) -> dict[str, Any]:
    step = {
        "role": role,
        "path": str(node["path"]),
        "start_line": int(node["start_line"]),
        "start_col": int(node["start_col"]),
        "end_line": int(node["end_line"]),
        "end_col": int(node["end_col"]),
        "code": str(node.get("code", "")),
        "context": _read_bounded_context(
            repo_root,
            str(node["path"]),
            int(node["start_line"]),
            int(node["end_line"]),
            context_lines,
        ),
    }
    return step


def _extract_intermediates(
    raw_vars: Any,
    repo_root: Path | None,
    context_lines: int,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if not isinstance(raw_vars, Sequence) or isinstance(raw_vars, (str, bytes)):
        return steps
    for item in raw_vars:
        if not isinstance(item, Mapping):
            continue
        parsed = _loc_dict(item.get("location"), item.get("content", ""))
        if parsed is not None:
            steps.append(_enrich_step("intermediate", parsed, repo_root, context_lines))
    return steps


def extract_slices_from_semgrep(
    payload: Mapping[str, Any],
    repo_root: Path | None = None,
    context_lines: int = 3,
) -> list[dict[str, Any]]:
    """Extract deterministic source-to-sink slices from Semgrep JSON output."""
    if not isinstance(payload, Mapping):
        raise TypeError(
            f"Expected mapping Semgrep payload, got {type(payload).__name__}"
        )
    results = payload.get("results", [])
    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)):
        raise TypeError("Semgrep JSON 'results' must be a list")

    slices: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, Mapping):
            continue
        rule_id = str(result.get("check_id", "unknown-rule"))
        extra = result.get("extra") if isinstance(result.get("extra"), Mapping) else {}
        metadata = (
            extra.get("metadata")
            if isinstance(extra.get("metadata"), Mapping)
            else {}
        )
        severity = str(extra.get("severity", "UNKNOWN"))
        message = str(extra.get("message", ""))
        cwe = _normalize_cwe(metadata.get("cwe"))

        fallback_sink = _loc_dict(result, extra.get("lines", ""))
        if fallback_sink is None:
            continue

        trace = extra.get("dataflow_trace")
        if isinstance(trace, Mapping):
            raw_source = _extract_trace_node(trace.get("taint_source"))
            raw_sink = _extract_trace_node(trace.get("taint_sink")) or fallback_sink
            source_step = (
                _enrich_step("source", raw_source, repo_root, context_lines)
                if raw_source is not None
                else None
            )
            intermediates = _extract_intermediates(
                trace.get("intermediate_vars"),
                repo_root,
                context_lines,
            )
            sink_step = _enrich_step("sink", raw_sink, repo_root, context_lines)
            slice_steps: list[dict[str, Any]] = []
            if source_step is not None:
                slice_steps.append(source_step)
            slice_steps.extend(intermediates)
            slice_steps.append(sink_step)
            has_trace = True
        else:
            source_step = None
            intermediates = []
            sink_step = _enrich_step("sink", fallback_sink, repo_root, context_lines)
            slice_steps = [sink_step]
            has_trace = False

        slices.append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "message": message,
                "path": sink_step["path"],
                "cwe": cwe,
                "has_dataflow_trace": has_trace,
                "source": source_step,
                "intermediate_vars": intermediates,
                "sink": sink_step,
                "slice_steps": slice_steps,
            }
        )

    slices.sort(key=lambda s: (s["path"], s["sink"]["start_line"], s["rule_id"]))
    return slices


extract_slices = extract_slices_from_semgrep


def build_slice_report(
    payload: Mapping[str, Any],
    repo_root: Path | None = None,
    context_lines: int = 3,
) -> dict[str, Any]:
    """Build a structured static_slice_v1 report from Semgrep JSON output."""
    slices = extract_slices_from_semgrep(
        payload,
        repo_root=repo_root,
        context_lines=context_lines,
    )
    taint_count = sum(1 for item in slices if item["has_dataflow_trace"])
    return {
        "schema": "static_slice_v1",
        "slice_count": len(slices),
        "taint_slice_count": taint_count,
        "slices": slices,
    }


def run_semgrep_json(
    target_path: Path,
    config: str = "auto",
    semgrep_bin: str = "semgrep",
) -> dict[str, Any]:
    """Invoke Semgrep safely without a shell and return parsed JSON output."""
    cmd = [semgrep_bin, "--json", "--config", config, str(target_path)]
    proc = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        shell=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"semgrep exited with code {proc.returncode}: {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Convert semgrep --json output into source-to-sink slices."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--input",
        type=Path,
        help="Path to existing semgrep --json output file",
    )
    source.add_argument(
        "--target",
        type=Path,
        help="Path to scan by invoking `semgrep --json`",
    )
    parser.add_argument(
        "--config",
        default="auto",
        help="Semgrep config when using --target (default: auto)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional repository root for reading bounded code context",
    )
    parser.add_argument(
        "--context-lines",
        type=int,
        default=3,
        help="Context lines before and after each slice location (default: 3)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON output path (defaults to stdout)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.input is not None:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
    else:
        payload = run_semgrep_json(args.target, config=args.config)

    report = build_slice_report(
        payload,
        repo_root=args.repo_root,
        context_lines=args.context_lines,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
