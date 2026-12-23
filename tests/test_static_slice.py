"""Unit tests for analysis.static_slice (synthetic Semgrep JSON fixtures)."""

from __future__ import annotations

from pathlib import Path

from analysis.static_slice import build_slice_report, extract_slices_from_semgrep


def test_taint_cliloc_slice_with_bounded_context(tmp_path: Path) -> None:
    sample = tmp_path / "app" / "handler.py"
    sample.parent.mkdir(parents=True)
    sample.write_text(
        "def handle(event):\n"
        "    raw_name = event.get('name', 'guest')\n"
        "    cleaned = raw_name.strip()\n"
        "    log_value = f'user={cleaned}'\n"
        "    audit_logger.info(log_value)\n"
        "    return True\n",
        encoding="utf-8",
    )

    payload = {
        "results": [
            {
                "check_id": "lab.python.taint.log-injection-check",
                "path": "app/handler.py",
                "start": {"line": 5, "col": 5},
                "end": {"line": 5, "col": 34},
                "extra": {
                    "severity": "WARNING",
                    "message": "Synthetic taint check for log sanitization.",
                    "lines": "    audit_logger.info(log_value)",
                    "metadata": {"cwe": "CWE-117"},
                    "dataflow_trace": {
                        "taint_source": [
                            "CliLoc",
                            [
                                {
                                    "path": "app/handler.py",
                                    "start": {"line": 2, "col": 16},
                                    "end": {"line": 2, "col": 42},
                                },
                                "event.get('name', 'guest')",
                            ],
                        ],
                        "intermediate_vars": [
                            {
                                "location": {
                                    "path": "app/handler.py",
                                    "start": {"line": 3, "col": 5},
                                    "end": {"line": 3, "col": 12},
                                },
                                "content": "cleaned",
                            }
                        ],
                        "taint_sink": [
                            "CliLoc",
                            [
                                {
                                    "path": "app/handler.py",
                                    "start": {"line": 5, "col": 23},
                                    "end": {"line": 5, "col": 32},
                                },
                                "log_value",
                            ],
                        ],
                    },
                },
            }
        ]
    }

    report = build_slice_report(payload, repo_root=tmp_path, context_lines=1)
    assert report["schema"] == "static_slice_v1"
    assert report["slice_count"] == 1
    assert report["taint_slice_count"] == 1

    item = report["slices"][0]
    assert item["has_dataflow_trace"] is True
    assert item["cwe"] == ["CWE-117"]
    assert [step["role"] for step in item["slice_steps"]] == [
        "source",
        "intermediate",
        "sink",
    ]
    assert item["source"]["start_line"] == 2
    assert item["sink"]["start_line"] == 5
    context_lines = [entry["line"] for entry in item["source"]["context"]]
    assert context_lines == [1, 2, 3]


def test_nested_clicall_trace_unwrapping() -> None:
    payload = {
        "results": [
            {
                "check_id": "lab.python.taint.nested",
                "path": "svc/reader.py",
                "start": {"line": 20, "col": 5},
                "end": {"line": 20, "col": 20},
                "extra": {
                    "severity": "ERROR",
                    "message": "Synthetic nested CliCall fixture.",
                    "lines": "sink_fn(val)",
                    "metadata": {"cwe": ["CWE-20"]},
                    "dataflow_trace": {
                        "taint_source": [
                            "CliCall",
                            [
                                {
                                    "path": "svc/reader.py",
                                    "start": {"line": 10, "col": 1},
                                    "end": {"line": 10, "col": 15},
                                },
                                [],
                                [
                                    "CliLoc",
                                    [
                                        {
                                            "path": "svc/input.py",
                                            "start": {"line": 4, "col": 12},
                                            "end": {"line": 4, "col": 24},
                                        },
                                        "read_header()",
                                    ],
                                ],
                            ],
                        ],
                        "intermediate_vars": [],
                        "taint_sink": [
                            "CliCall",
                            [
                                {
                                    "path": "svc/reader.py",
                                    "start": {"line": 20, "col": 5},
                                    "end": {"line": 20, "col": 20},
                                },
                                [],
                                [
                                    "CliLoc",
                                    [
                                        {
                                            "path": "svc/sink.py",
                                            "start": {"line": 8, "col": 9},
                                            "end": {"line": 8, "col": 19},
                                        },
                                        "emit(data)",
                                    ],
                                ],
                            ],
                        ],
                    },
                },
            }
        ]
    }

    slices = extract_slices_from_semgrep(payload)
    assert len(slices) == 1
    assert slices[0]["source"]["path"] == "svc/input.py"
    assert slices[0]["source"]["code"] == "read_header()"
    assert slices[0]["sink"]["path"] == "svc/sink.py"
    assert slices[0]["sink"]["code"] == "emit(data)"


def test_non_taint_finding_and_path_traversal_guard(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET_SYNTHETIC = 'do-not-read'\n", encoding="utf-8")

    payload = {
        "results": [
            {
                "check_id": "lab.python.pattern.missing-timeout",
                "path": "../outside.py",
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 10},
                "extra": {
                    "severity": "INFO",
                    "message": "Synthetic non-taint rule.",
                    "lines": "fetch(url)",
                },
            }
        ]
    }

    report = build_slice_report(payload, repo_root=repo, context_lines=2)
    assert report["slice_count"] == 1
    assert report["taint_slice_count"] == 0
    item = report["slices"][0]
    assert item["has_dataflow_trace"] is False
    assert item["source"] is None
    assert item["sink"]["context"] == []


def test_empty_results() -> None:
    report = build_slice_report({"results": []})
    assert report == {
        "schema": "static_slice_v1",
        "slice_count": 0,
        "taint_slice_count": 0,
        "slices": [],
    }
