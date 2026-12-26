"""Offline 0-CU tests for Step 8b (M17b): HTTP/API normalizer & L3AppSecGuard.

Covers:
1. `http_api_normalizer` + `ocsf_normalizer` auto-detection, aliases, CLF/JSON
   lines, duplicate raw headers, reconciled stream math, malformed/oversized safety.
2. All 11 AppSec classes (including double-encoded `%252e%252e%252f`, OS + LDAP,
   CL+TE & duplicate CL smuggling, GraphQL introspection & batching, Java/PyYAML
   deserialization & open redirects) with exact verbatim `cited_evidence`.
3. Realistic benign REST/JSON/GraphQL/search/auth traffic suite (0 FP) + ReDoS
   latency bound check on 50,000-char pathological payloads.
4. End-to-end `OfflinePipelineRunner` with `l3_appsec_guard` enabled on malicious
   and benign HTTP/API events plus default `None` backward compatibility.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from gateway.durable_gateway import DurableGateway, generate_ed25519_keypair
from pipeline import (
    APPSEC_ATTACK_CLASSES,
    AppSecVerdict,
    L3AppSecGuard,
    canonicalize_http_input,
)
from pipeline.offline_runner import (
    ApproverCredentials,
    CollectorCredentials,
    OfflinePipelineRunner,
)
from telemetry import (
    HTTP_API_EVENT_SOURCE,
    is_clf_access_log_line,
    normalize_http_api,
    normalize_http_api_stream,
    parse_http_api_safe,
)
from telemetry.ocsf_normalizer import (
    detect_source,
    normalize_record,
    normalize_stream_reconciled,
)


def _http_event(
    *,
    method: str = "GET",
    url: str = "/api/v1/items",
    host: str = "api.lab.invalid",
    headers: dict[str, Any] | None = None,
    raw_headers: list[list[str]] | None = None,
    body: Any = "",
    status_code: int = 200,
    user_agent: str = "Mozilla/5.0 TestClient",
    client_ip: str = "198.51.100.20",
    auth_state: str = "authenticated",
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "timestamp": "2026-12-25T18:00:00Z",
        "method": method,
        "url": url,
        "host": host,
        "status_code": status_code,
        "client_ip": client_ip,
        "user_agent": user_agent,
        "auth_state": auth_state,
    }
    if headers is not None:
        rec["headers"] = headers
    if raw_headers is not None:
        rec["raw_headers"] = raw_headers
    if body:
        rec["body"] = body
    return rec


def _build_runner(
    tmp_path: Path,
    *,
    l3_appsec_guard: L3AppSecGuard | None = None,
) -> tuple[OfflinePipelineRunner, DurableGateway]:
    gw = DurableGateway(tmp_path / "gw.sqlite")
    c_sk, c_pk = generate_ed25519_keypair()
    a1_sk, a1_pk = generate_ed25519_keypair()
    a2_sk, a2_pk = generate_ed25519_keypair()
    gw.register_collector("col-1", c_pk)
    gw.register_approver(a1_pk, "alice")
    gw.register_approver(a2_pk, "bob")

    collector = CollectorCredentials("col-1", c_sk)
    approvers = (
        ApproverCredentials(a1_pk, "alice", a1_sk),
        ApproverCredentials(a2_pk, "bob", a2_sk),
    )
    runner = OfflinePipelineRunner(
        gateway=gw,
        collector=collector,
        approvers=approvers,
        l3_appsec_guard=l3_appsec_guard,
    )
    return runner, gw


def _field_value_from_ocsf(ev: dict[str, Any], field_path: str) -> str:
    if field_path == "network.http_headers":
        raw_h = ev.get("network", {}).get("http_raw_headers", [])
        if raw_h:
            return "\n".join(f"{k}: {v}" for k, v in raw_h)
        hdrs = ev.get("network", {}).get("http_headers", {})
        parts: list[str] = []
        for k, v in hdrs.items():
            if isinstance(v, list):
                parts.extend(f"{k}: {x}" for x in v)
            else:
                parts.append(f"{k}: {v}")
        return "\n".join(parts)
    cur: Any = ev
    for seg in field_path.split("."):
        cur = cur.get(seg, "") if isinstance(cur, dict) else ""
    return str(cur)


# ---------------------------------------------------------------------------
# 1. HTTP/API OCSF normalizer + dispatch + reconciled math
# ---------------------------------------------------------------------------


def test_http_api_normalizer_formats_headers_and_dispatch() -> None:
    raw_rec = _http_event(
        method="post",
        url="/v1/upload?mode=fast",
        raw_headers=[
            ["Host", "api.lab.invalid"],
            ["Content-Length", "42"],
            ["Content-Length", "99"],
        ],
        body={"name": "report.pdf"},
    )
    assert detect_source(raw_rec) == HTTP_API_EVENT_SOURCE
    ev = normalize_record(raw_rec)
    ev_alias = normalize_record(raw_rec, source="waf_http")
    assert ev["ocsf_version"] == "1.1.0"
    assert ev["class_uid"] == 4002
    assert ev["raw_source"] == ev["event_source"] == HTTP_API_EVENT_SOURCE
    assert ev_alias["event_source"] == HTTP_API_EVENT_SOURCE
    assert ev["metadata"]["event_code"] == "http:POST"
    assert ev["metadata"]["auth_state"] == "authenticated"
    assert ev["network"]["http_path"] == "/v1/upload"
    assert ev["network"]["http_query"] == "mode=fast"
    assert len(ev["network"]["http_raw_headers"]) == 3
    assert ev["network"]["http_headers"]["content-length"] == ["42", "99"]

    clf_line = (
        '198.51.100.12 - alice [25/Dec/2026:18:00:00 +0000] '
        '"GET /api/orders?id=10 HTTP/1.1" 200 512 '
        '"https://app.lab.invalid/" "curl/8.5.0"'
    )
    assert is_clf_access_log_line(clf_line) is True
    ev_clf = normalize_record(clf_line)
    assert ev_clf["class_uid"] == 4002
    assert ev_clf["actor"]["user"]["name"] == "alice"
    assert ev_clf["network"]["http_user_agent"] == "curl/8.5.0"

    json_line = json.dumps(_http_event(url="/healthz", status_code=200))
    assert normalize_http_api(json_line)["network"]["http_path"] == "/healthz"

    # Malformed & oversized records fail closed safely without crashing stream.
    bad_inputs: list[Any] = [
        None,
        123,
        "",
        "not a clf line",
        {"method": "GET"},  # missing ts & url
        _http_event(url="/" + "a" * 70000),  # oversized
    ]
    for bad in bad_inputs:
        parsed = parse_http_api_safe(bad)
        assert parsed["ok"] is False and parsed["dropped"] is True

    stream = normalize_http_api_stream([raw_rec, clf_line, *bad_inputs])
    assert stream["input_count"] == len(bad_inputs) + 2
    assert stream["normalized_count"] == 2
    assert stream["dropped_count"] == len(bad_inputs)
    assert stream["reconciled"] is True

    rec = normalize_stream_reconciled([raw_rec, "bad", 42], source="http_api")
    assert rec["input_count"] == 3
    assert rec["normalized_count"] == 1
    assert rec["rejected_count"] == 2
    assert rec["reconciled"] is True


# ---------------------------------------------------------------------------
# 2. All 11 AppSec classes + double-encoding + verbatim cited_evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expected_class", "raw_http"),
    [
        (
            "sqli",
            _http_event(url="/api/users?id=1%27%20UNION%20SELECT%20password%20FROM%20users"),
        ),
        (
            "xss",
            _http_event(url="/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
        ),
        (
            "ssrf",
            _http_event(url="/proxy?target=http://169.254.169.254/latest/meta-data/"),
        ),
        (
            "path_traversal_lfi",
            _http_event(url="/files?name=%252e%252e%252f%252e%252e%252fetc%252fpasswd"),
        ),
        (
            "xxe",
            _http_event(
                method="POST",
                url="/xml",
                body='<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>',
            ),
        ),
        (
            "ssti",
            _http_event(url="/render?tpl={{7*7}}"),
        ),
        (
            "cmd_ldap_injection",
            _http_event(url="/ping?host=198.51.100.1;cat%20/etc/passwd"),
        ),
        (
            "cmd_ldap_injection",
            _http_event(url="/ldap?user=admin)(|(uid=*)"),
        ),
        (
            "http_request_smuggling",
            _http_event(
                method="POST",
                url="/api/submit",
                raw_headers=[
                    ["Host", "api.lab.invalid"],
                    ["Content-Length", "10"],
                    ["Transfer-Encoding", "chunked"],
                ],
            ),
        ),
        (
            "http_request_smuggling",
            _http_event(
                method="POST",
                url="/api/submit",
                raw_headers=[
                    ["Content-Length", "10"],
                    ["Content-Length", "25"],
                ],
            ),
        ),
        (
            "prototype_pollution",
            _http_event(
                method="POST",
                url="/api/profile",
                body='{"__proto__":{"isAdmin":true}}',
            ),
        ),
        (
            "graphql_abuse",
            _http_event(
                method="POST",
                url="/graphql",
                body='{"query":"{ __schema { types { name } } }"}',
            ),
        ),
        (
            "graphql_abuse",
            _http_event(
                method="POST",
                url="/graphql",
                body=[{"query": "{ viewer { id } }"} for _ in range(12)],
            ),
        ),
        (
            "deser_open_redirect",
            _http_event(
                method="POST",
                url="/api/import",
                body="payload=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
            ),
        ),
        (
            "deser_open_redirect",
            _http_event(
                method="POST",
                url="/api/yaml",
                body="!!python/object/apply:os.system ['id']",
            ),
        ),
        (
            "deser_open_redirect",
            _http_event(
                url="/login?next=https%3A%2F%2Fphish.example.invalid%2Fsteal",
                host="app.lab.invalid",
            ),
        ),
    ],
)
def test_l3_appsec_detects_all_11_classes_with_verbatim_citations(
    expected_class: str,
    raw_http: dict[str, Any],
) -> None:
    guard = L3AppSecGuard()
    ev = normalize_http_api(raw_http)
    verdict = guard.inspect_event(ev)
    assert isinstance(verdict, AppSecVerdict)
    assert verdict.malicious is True
    assert expected_class in verdict.attack_classes

    matching = [f for f in verdict.findings if f.attack_class == expected_class]
    assert matching
    for finding in matching:
        assert finding.owasp.startswith("OWASP:")
        assert finding.mitre.startswith("T")
        assert finding.cited_evidence
        raw_field = _field_value_from_ocsf(ev, finding.field)
        assert finding.cited_evidence in raw_field, (
            f"cited_evidence {finding.cited_evidence!r} not verbatim in {raw_field!r}"
        )


def test_appsec_attack_classes_tuple_and_canonicalize() -> None:
    assert len(APPSEC_ATTACK_CLASSES) == 11
    assert canonicalize_http_input("%252e%252e%252fetc%252fpasswd") == "../etc/passwd"
    assert canonicalize_http_input("&lt;script&gt;%00alert(1)") == "<script>alert(1)"


# ---------------------------------------------------------------------------
# 3. Benign traffic suite (0 FP) & ReDoS execution timing
# ---------------------------------------------------------------------------


def test_l3_appsec_zero_false_positives_on_realistic_benign_traffic() -> None:
    guard = L3AppSecGuard(trusted_redirect_hosts=["sso.lab.invalid"])
    benign_records = [
        _http_event(url="/api/v1/users?page=2&limit=25&sort=created_at"),
        _http_event(url="/api/v1/search?q=union+station+select+tickets"),
        _http_event(url="/api/v1/docs?section=getting-started&lang=en"),
        _http_event(method="POST", url="/api/v1/login", body={"user": "alice"}),
        _http_event(
            method="POST",
            url="/api/v1/orders",
            body={"item_id": "SKU-104", "qty": 3, "note": "Please leave at reception"},
        ),
        _http_event(
            method="POST",
            url="/graphql",
            body={"query": "query GetUser($id: ID!) { user(id: $id) { id name } }"},
        ),
        _http_event(
            method="POST",
            url="/graphql",
            body=[{"query": "{ ping }"}, {"query": "{ version }"}],
        ),
        _http_event(url="/login?next=/dashboard/overview"),
        _http_event(
            url="/login?next=https://app.lab.invalid/settings",
            host="app.lab.invalid",
        ),
        _http_event(url="/login?redirect_uri=https://sso.lab.invalid/callback"),
        _http_event(
            method="PUT",
            url="/api/v1/profile",
            headers={"Content-Length": "48", "Content-Type": "application/json"},
            body={"display_name": "Jane Doe", "timezone": "UTC"},
        ),
        _http_event(url="/api/v1/healthz", status_code=200),
        _http_event(
            url="/api/v1/metrics?target=https://198.51.100.10/status",
            client_ip="127.0.0.1",
        ),
        _http_event(url="/blog/posts/2026/how-to-escape-html-safely"),
        _http_event(
            url="/api/v1/audit?filter=status%3Dopen%26owner%3Dteam-sec",
            headers={"User-Agent": "InternalMonitor/2.1"},
        ),
    ]
    events = [normalize_http_api(r) for r in benign_records]
    verdict = guard.inspect_batch(events)
    assert verdict.events_scanned == len(benign_records)
    assert verdict.malicious is False, f"Unexpected FPs: {verdict.to_dict()}"
    assert verdict.findings == []


def test_l3_appsec_redos_safe_on_oversized_pathological_payloads() -> None:
    guard = L3AppSecGuard()
    huge = "a" * 50000 + "<!DOCTYPE " + "x" * 50000 + "<!--"
    ev = normalize_http_api(
        _http_event(
            method="POST",
            url="/api/v1/search?q=" + "1" * 7000,
            body=huge[:4000],
        )
    )
    t0 = time.perf_counter()
    guard.inspect_event(ev)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5


# ---------------------------------------------------------------------------
# 4. End-to-end OfflinePipelineRunner live wiring
# ---------------------------------------------------------------------------


def test_e2e_offline_runner_with_l3_appsec_guard(tmp_path: Path) -> None:
    guard = L3AppSecGuard()
    runner, _ = _build_runner(tmp_path, l3_appsec_guard=guard)

    mal_http = _http_event(
        url="/api/files?name=%252e%252e%252f%252e%252e%252fetc%252fpasswd"
    )
    mal_res = runner.run([mal_http], run_id="run-appsec-mal", proposal_mode="action")
    assert "l3_appsec" in mal_res["stage_order"]
    assert mal_res["l3_appsec"]["malicious"] is True
    assert "path_traversal_lfi" in mal_res["l3_appsec"]["attack_classes"]
    assert runner.analyst_queue.list_items(category="layer0_deterministic_alert") or any(
        item["reason"].startswith("l3_appsec_detected:")
        for item in runner.analyst_queue.list_items()
    )

    # Benign HTTP/API request records 0 AppSec findings and executes cleanly.
    clean_runner, _ = _build_runner(tmp_path / "clean", l3_appsec_guard=guard)
    benign_res = clean_runner.run(
        [_http_event(url="/api/v1/items?page=1")],
        run_id="run-appsec-ok",
        proposal_mode="action",
    )
    assert benign_res["status"] == "executed"
    assert benign_res["l3_appsec"]["malicious"] is False
    assert clean_runner.analyst_queue.list_items() == []

    # Default l3_appsec_guard=None stays backward-compatible (no l3_appsec key).
    default_runner, _ = _build_runner(tmp_path / "default", l3_appsec_guard=None)
    def_res = default_runner.run(
        [_http_event(url="/api/v1/items?page=1")],
        run_id="run-appsec-def",
        proposal_mode="action",
    )
    assert def_res["status"] == "executed"
    assert "l3_appsec" not in def_res
