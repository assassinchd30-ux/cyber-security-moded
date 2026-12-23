# cyber-security-moded

**Status:** `PROTOTYPE / LAB` · **Posture:** Strictly defensive cybersecurity only · **Fixtures:** Synthetic only

Milestones 1–8c establish deterministic local foundations, offline Rev C governance, the hardened SQLite `BEGIN IMMEDIATE` + depth-guarded trust kernel v10.2/v10.3 Rev C+ (OT/ICS Safe-Stop, escalation-only `CompositeRiskScore`, gated `DECEPTION_REDIRECT`, `"sig_alg": "ed25519"` receipts), gVisor-ready sandbox verification, read-only Tier-3 role contracts, passive Wazuh/Trivy/Abuse.ch/canary OCSF enrichment, the deterministic `pipeline/pre_model_gate.py` (entropy/Z-score + L0 Prompt-Guard), L1 temperature calibration + `L1/L2 disagreement_set` routing, the end-to-end offline runner, the hard same-format OCSF + single-turn/Crescendo prompt-injection benchmark, a stateful red-team judge (`13`-hole `--selftest`), a 6-stage offline self-hardening loop with `QuarantineQueue` routing, and the Python-stdlib-only `defense_ops/` operational suite (7 operational modules, exit codes `0`/`1`/`2`, 6 audit fixes, and hardened `deploy/` lab templates; **121/121 tests passing**). See [GEMINI.md](GEMINI.md) for full v10.2 project rules.

## Key v10.2 Guardrails

- **Defensive-only & PROTOTYPE/LAB:** Synthetic or approved sanitized open fixtures only; not cleared for live production SOC use without independent review.
- **Cloud training is NOT air-gapped + Egress Block:** Never send customer alerts, tenant telemetry, PII, or secrets to Google Colab or external cloud runtimes.
- **Hardware & precision:** A100 has no FP8 (use `bf16` or 4-bit). Tier targets: **L1 = L4**, **L2/L3 = A100-40GB**, **L4 MoE (~57B total) = multi-GPU required**.
- **Data integrity:** Deterministic SHA-256 grouped 80/10/10 (`train` / `val` / `locked_test`) splits with mandatory zero-overlap assertions.
- **Pipeline separation:** Minimal **OCSF** + **DuckDB** time-window subgraphs; **Semgrep / CodeQL / Joern** run outside the LLM; **gVisor** sandboxes for GRPO rewards.
- **Governance:** **Advisor API OFF** in offline mode; rejected proposals route to the **Analyst Queue**.

## Repository Layout

```text
.
├── .github/workflows/ci.yml        # ruff, py_compile, pytest -v on main
├── GEMINI.md                       # v10.2 project rules
├── data/
│   ├── fetch_open_data.py          # Allowlisted public CISA KEV + SigmaHQ fetcher
│   ├── build_splits.py             # Deterministic SHA-256 grouped 80/10/10 splitter
│   └── build_l2_triage_dataset.py  # EgressBlock-gated L2 SOC triage JSONL builder
├── telemetry/
│   ├── ocsf_normalizer.py          # Sysmon, Zeek, Suricata, Wazuh, Trivy, Abuse.ch, passive canary -> OCSF v1.1.0 (depth/type-guarded)
│   └── correlate_graph.py          # DuckDB time-window entity subgraph JSON
├── analysis/
│   ├── static_slice.py             # Depth-guarded semgrep --json -> source-to-sink slices
│   └── sandbox_verify.py           # gVisor-ready pre-fail/post-pass/regression verifier
├── gateway/
│   ├── rev_c_controls.py           # v10.2 (Rev C) fail-closed control-plane gates
│   └── durable_gateway.py          # SQLite BEGIN IMMEDIATE + v10.3 Rev C+ trust kernel (Ed25519, sig_alg, OT/ICS Safe-Stop, escalation-only CompositeRiskScore, gated DECEPTION_REDIRECT, caps, 60s lease, kill switch)
├── agents/
│   └── tier3_roles.py              # Read-only, zero-tool Tier-3 roles (Tracer/Patcher/Critic/RuleWriter)
├── pipeline/
│   ├── pre_model_gate.py           # Deterministic Shannon entropy, Z-score burst, and L0 Prompt-Guard pre-filter
│   └── offline_runner.py           # End-to-end v10.3 (Rev C+) offline runner (L1 calibration + L1/L2 disagreement_set routing)
├── evals/
│   ├── hard_soc_benchmark.py       # Same-format OCSF + single-turn PI + multi-turn Crescendo evaluator
│   ├── gateway_redteam.py          # Stateful World judge, delta-debugging shrink(), 13-hole --selftest
│   └── self_hardening_loop.py      # 6-stage offline hardening loop routing tainted findings to QuarantineQueue
├── colab/
│   ├── train_l1_guardrail.py       # Layer 1 ModernBERT-large L4 (bf16, no FP8) trainer
│   └── train_l2_triage_a100.py     # Layer 2 SOC triage QLoRA trainer (bf16 + 4-bit, no FP8)
├── defense_ops/                    # Stdlib-only operational add-ons (7 modules + alerts/common, exit codes 0/1/2, 6 audit fixes)
├── deploy/                         # Hardened systemd unit/timer templates & synthetic heartbeat Sigma rule
└── tests/                          # Synthetic unit, red-team, E2E, eval, hardening, defense_ops, and v10.3 synergy suite (121/121 passing)
```

## Verified Lab Results

Evaluated strictly on held-out, zero-overlap `locked_test` (`n=60`: 47 `high_priority_alert`, 13 `routine_benign`; `zero_overlap_verified: true`) from the 600-row public CISA KEV + SigmaHQ slice (`train=480`, `val=60`, `locked_test=60`):

| Run | Hardware / Precision | Accuracy | Macro F1 | Weighted F1 | Confusion Matrix | Missed Alerts | Notes |
|---|---|---:|---:|---:|---|---:|---|
| CPU Dry-Run Baseline | Local CPU (Naive Bayes) | `0.7333` | `0.7070` | `0.7568` | `[[31, 16], [0, 13]]` | `16` | Pipeline check only |
| **L1 Guardrail (`ModernBERT-large`)** | **Colab `NVIDIA L4` (`bf16`, no FP8)** | **`0.9667`** | **`0.9479`** | **`0.9656`** | **`[[47, 0], [2, 11]]`** | **`0`** | Epoch 1 best `val` loss; `4m 30s` session (`270s`); `128.03` CU balance remaining; `0` active runtimes |
| **L2 Triage (`Qwen/Qwen3-8B`, L4 Smoke Run)** | **Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`)** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`[[47, 0], [0, 13]]`** | **`0`** | `60/60` valid JSON (`1.0000` schema/escalate/source match); `1` epoch, `max_seq_len=1024`; **`0.72` CU spent** (`127.31` CU remaining); `0` active runtimes |

> **Caveat:** Clean public CISA KEV + SigmaHQ smoke splits (`600` rows, `locked_test n=60`) allow **source-format shortcuts** (e.g., advisory structure vs. YAML rule metadata), so the L1 and L2 smoke scores above are **NOT production proof** and do not establish robustness against realistic same-format telemetry or prompt injection. Use `evals/hard_soc_benchmark.py` for same-format OCSF + prompt-injection resistance evaluation. This repo is not cleared for live SOC deployment without representative validation, independent security review, and hardening.

## CLI Usage (Local)

```bash
# 1. Deterministic SHA-256 grouped 80/10/10 splits
python3 -m data.build_splits --input records.jsonl --output-dir data/splits --group-key group_id

# 2. Normalize Sysmon, Zeek, or Suricata JSON/JSONL -> minimal OCSF JSONL
python3 -m telemetry.ocsf_normalizer --input events.jsonl --output ocsf.jsonl

# 3. Correlate OCSF events into a DuckDB time-window entity subgraph JSON
python3 -m telemetry.correlate_graph --input ocsf.jsonl --window-seconds 300 --seed 192.0.2.10 --output subgraph.json

# 4. Extract source-to-sink slices from semgrep --json output
python3 -m analysis.static_slice --input semgrep.json --repo-root . --output slices.json

# 5. Run the end-to-end v10.2 Rev C offline synthetic demo
python3 -m pipeline.offline_runner --demo

# 6. Run the hard same-format OCSF + prompt-injection dry-run benchmark
python3 -m evals.hard_soc_benchmark --dry-run --output logs/hard_soc_eval/dry_run_report.json

# 7. Run stateful gateway red-team --selftest (13 planted holes on temp copy)
python3 -m evals.gateway_redteam --selftest --seed 42

# 8. Run 6-stage offline self-hardening loop (writes logs/self_hardening/report.json)
python3 -m evals.self_hardening_loop --seed 42

# 9. Run stdlib-only defense_ops operational add-ons (exit codes: 0 ok, 1 problem, 2 error)
python3 -m defense_ops --help
python3 -m defense_ops.heartbeat --emit-canary hb-demo-1
```

## Local Verification

Requires Python 3.12+ with `cryptography`, `duckdb`, `pytest`, and `ruff` (currently **121/121 tests passing**):

```bash
find . -name '*.py' -not -path './.venv/*' -print0 | xargs -0 python3 -m py_compile
ruff check .
pytest -v
```
