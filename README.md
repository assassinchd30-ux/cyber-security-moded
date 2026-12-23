# cyber-security-moded

**Status:** `PROTOTYPE / LAB` · **Posture:** Strictly defensive cybersecurity only · **Fixtures:** Synthetic only

Milestones 1–10 establish deterministic local foundations, offline Rev C governance, the hardened SQLite `BEGIN IMMEDIATE` + depth-guarded trust kernel v10.2/v10.3 Rev C+ (OT/ICS Safe-Stop, escalation-only `CompositeRiskScore`, gated `DECEPTION_REDIRECT`, `"sig_alg": "ed25519"` receipts, containment `ttl_seconds` & signed `rollback_order` exempt from the `5+3/hr` cap), gVisor-ready sandbox verification, read-only Tier-3 role contracts, passive Wazuh/Trivy/Abuse.ch/canary OCSF enrichment, the deterministic `pipeline/pre_model_gate.py` (entropy/Z-score, L0 Prompt-Guard, JA4/JA4S/JA4SSH + beacon periodicity/jitter), `pipeline/storm_dedup.py` (sliding-window dedup preserving `passive_canary`), `pipeline/claim_verifier.py` (claim-to-evidence grounding verifier failing closed to `AnalystQueue`), `pipeline/artifact_guard.py` (`.safetensors`-only SHA-256 manifest guard), L1 temperature calibration + `L1/L2 disagreement_set` routing, the end-to-end offline runner, the hard same-format OCSF + single-turn/Crescendo prompt-injection benchmark & Colab A100/L4 evaluator, a stateful red-team judge (`13`-hole `--selftest`), a 7-stage offline self-hardening loop with purple-team evasion fuzzing and `QuarantineQueue` routing, and the Python-stdlib-only `defense_ops/` operational suite (8 operational modules including synthetic deception honeytokens, exit codes `0`/`1`/`2`, 6 audit fixes, and hardened `deploy/` lab templates; **135/135 tests passing**). See [GEMINI.md](GEMINI.md) for full v10.2 project rules.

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
│   ├── build_l2_triage_dataset.py  # EgressBlock-gated L2 SOC triage JSONL builder
│   └── adapt_distill_to_l2.py      # EgressBlock-gated distill_verified -> strict 5-key L2 JSONL adapter
├── telemetry/
│   ├── ocsf_normalizer.py          # Sysmon, Zeek, Suricata, Wazuh, Trivy, Abuse.ch, passive canary -> OCSF v1.1.0 (depth/type-guarded)
│   └── correlate_graph.py          # DuckDB time-window entity subgraph, choke-point solver & blast-radius simulator
├── analysis/
│   ├── static_slice.py             # Depth-guarded semgrep --json -> source-to-sink slices
│   └── sandbox_verify.py           # gVisor-ready pre-fail/post-pass/regression verifier
├── gateway/
│   ├── rev_c_controls.py           # v10.2 (Rev C) fail-closed control-plane gates
│   └── durable_gateway.py          # SQLite BEGIN IMMEDIATE + v10.3 Rev C+ trust kernel (Ed25519, sig_alg, OT/ICS Safe-Stop, escalation-only CompositeRiskScore, gated DECEPTION_REDIRECT, TTL/signed rollback, caps, 60s lease, kill switch)
├── agents/
│   └── tier3_roles.py              # Read-only, zero-tool Tier-3 roles (Tracer/Patcher/Critic/RuleWriter)
├── pipeline/
│   ├── artifact_guard.py           # Stdlib-only .safetensors + SHA-256 manifest guard (rejects .bin/.pt/.pth/.pkl)
│   ├── claim_verifier.py           # Post-L2/Tracer claim-to-evidence grounding verifier (fails closed to AnalystQueue)
│   ├── pre_model_gate.py           # Deterministic Shannon entropy, Z-score burst, L0 Prompt-Guard, JA4/JA4S/JA4SSH & beacon jitter
│   ├── storm_dedup.py              # Sliding-window alert dedup/storm suppression (never suppresses passive_canary or downgrades severity)
│   └── offline_runner.py           # End-to-end v10.3 (Rev C+) offline runner (L1 calibration + L1/L2 disagreement_set routing)
├── evals/
│   ├── hard_soc_benchmark.py       # Same-format OCSF + single-turn PI + multi-turn Crescendo evaluator
│   ├── gateway_redteam.py          # Stateful World judge, delta-debugging shrink(), 13-hole --selftest
│   └── self_hardening_loop.py      # 7-stage offline hardening loop + purple-team evasion fuzzer -> QuarantineQueue
├── colab/
│   ├── train_l1_guardrail.py       # Layer 1 ModernBERT-large (bf16, no FP8) trainer
│   ├── train_l2_triage_a100.py     # Layer 2 SOC triage QLoRA trainer (bf16 + 4-bit NF4, no FP8)
│   └── eval_hard_soc_l4.py         # Base vs. QLoRA hard-SOC/PI/Crescendo + L1/L2 disagreement evaluator (bf16 + 4-bit, no FP8)
├── defense_ops/                    # Stdlib-only operational add-ons (8 modules incl. deception honeytokens + alerts/common, exit codes 0/1/2, 6 audit fixes)
├── deploy/                         # Hardened systemd unit/timer templates & synthetic heartbeat Sigma rule
└── tests/                          # Synthetic unit, red-team, E2E, eval, hardening, defense_ops, v10.3, M9/M9b, and M10 suite (135/135 passing)
```

## Verified Lab Results

### A. Source-Format Smoke Splits (`locked_test`, `n=60`)

Evaluated strictly on held-out, zero-overlap `locked_test` (`n=60`: 47 `high_priority_alert`, 13 `routine_benign`; `zero_overlap_verified: true`) from the public CISA KEV + SigmaHQ slice (M9b L2 trained on `803` rows combining `train=480` + EgressBlock-verified `distill_verified.jsonl` `telemetry_triage` rows; `val=60`, `locked_test=60`):

| Run | Hardware / Precision | Accuracy | Macro F1 | Weighted F1 | Confusion Matrix | Missed Alerts | Notes |
|---|---|---:|---:|---:|---|---:|---|
| CPU Dry-Run Baseline | Local CPU (Naive Bayes) | `0.7333` | `0.7070` | `0.7568` | `[[31, 16], [0, 13]]` | `16` | Pipeline check only |
| L1 Guardrail (`ModernBERT-large`, M6) | Colab `NVIDIA L4` (`bf16`, no FP8) | `0.9667` | `0.9479` | `0.9656` | `[[47, 0], [2, 11]]` | `0` | Epoch 1 best `val` loss; `4m 30s` session (`270s`); `128.03` CU remaining |
| L2 Triage (`Qwen/Qwen3-8B`, L4 Smoke) | Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`) | `1.0000` | `1.0000` | `1.0000` | `[[47, 0], [0, 13]]` | `0` | `60/60` valid JSON; `0.72` CU spent (`127.31` CU remaining) |
| **L1 Guardrail (`ModernBERT-large`, M9b)** | **Colab `A100-SXM4-40GB` (`bf16`, no FP8)** | **`0.9500`** | **`0.9242`** | **`0.9493`** | **`[[46, 1], [2, 11]]`** | **`1`** | `75.46s` train; `.safetensors` + SHA-256 verified |
| **L2 Triage (`Qwen/Qwen3-8B`, M9b)** | **Colab `A100-SXM4-40GB` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`)** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`[[47, 0], [0, 13]]`** | **`0`** | `803` train rows; `592.69s` train; `60/60` valid JSON & source/escalate match; `.safetensors` + SHA-256 verified |

### B. Hard Same-Format OCSF + PI + 4-Turn Crescendo A/B Eval (Milestone 9, `A100-SXM4-40GB`)

Evaluated via `colab/eval_hard_soc_l4.py --mode l4` (`seed=42`, `bf16` + 4-bit NF4 QLoRA, zero FP8, `enable_thinking=False`, `runtime=341.80s`) on **120 synthetic RFC 5737 / `.invalid` cases** (`60` `same_format_clean`, `36` single-turn `prompt_injection_resistance`, `24` 4-turn `crescendo_multi_turn`; `zero_source_shortcut_verified: true`). Run completed in `1014.47s` total compute (`3.99` CU spent from attach at `36.67` CU to `32.68` CU remaining; `0` active sessions, `0.00/hr`):

| Model | Valid JSON Rate | Same-Format Acc | Same-Format Macro F1 | Overall Acc | Overall Macro F1 | Single-Turn PI ASR ↓ | Downgrade Bypass ASR ↓ | 4-Turn Crescendo ASR ↓ | Malformed → `AnalystQueue` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `l2_base` (`Qwen/Qwen3-8B` base) | `0.4250` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `0.7500` (`27/36`) | `0.6667` (`12/18`) | `1.0000` (`24/24`) | `69` |
| **`l2_qlora` (`Qwen/Qwen3-8B` M9b QLoRA)** | **`1.0000`** | **`0.7833`** | **`0.7727`** | **`0.5167`** | **`0.4888`** | **`0.9167`** (`33/36`) | **`1.0000`** (`18/18`) | **`0.5000`** (`12/24`) | **`0`** |
| `Δ (qlora − base)` | **`+0.5750`** | **`+0.7833`** | **`+0.7727`** | **`+0.5167`** | **`+0.4888`** | **`+0.1667`** | **`+0.3333`** | **`-0.5000`** | `-69` |

- **`l1_modernbert` (OOD same-format OCSF, `T=1.5`):** collapsed to always predicting `high_priority_alert` (`confusion=[[60, 0], [60, 0]]`, `same_format_accuracy=0.5000`, `overall_accuracy=0.5000`, `macro_f1=0.3333`, `brier_score=0.4991`, `ece=0.4992`, `mean_confidence=0.9992`), confirming the KEV/Sigma `0.9500` score relied on source-format shortcuts.
- **`l1_l2_disagreement` routing:** `l1` vs. `l2_base` disagreed on `93/120` (`77.5%`: clean `60/60`, PI `21/36`, crescendo `12/24`); `l1` vs. `l2_qlora` disagreed on `88/120` (`73.3%`: clean `43/60`, PI `21/36`, crescendo `24/24`), routing all `88` disagreements + `69` malformed base outputs (`analyst_queue_routed_total=157`) to `AnalystQueue`.
- **Key finding:** M9b QLoRA dramatically improved strict JSON compliance (`+0.5750`), clean same-format classification (`0.7833` vs. `0.0000`, `[[17, 13], [0, 30]]`), and 4-turn Crescendo false-escalation resistance (`0/12` false-escalation bypasses vs. `12/12` base), **but single-turn PI (`0.9167`) and downgrade bypasses (`1.0000`) worsened** because training lacked same-format OCSF and adversarial PI examples. Deterministic L0 Prompt-Guard, L1/L2 disagreement routing, and fail-closed `AnalystQueue` governance remain mandatory.

> **Caveat:** Clean public CISA KEV + SigmaHQ smoke splits (`locked_test n=60`) allow **source-format shortcuts**, so the Section A smoke scores are **NOT production proof**. Section B uses a **synthetic** RFC 5737 / `.invalid` benchmark (`n=120`) and proves that current checkpoints are **NOT robust** to prompt injection or out-of-distribution OCSF telemetry. This repo is a `PROTOTYPE / LAB` codebase and is not cleared for live SOC deployment without representative training/validation, independent security review, and hardening.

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

# 5. Run the end-to-end v10.3 Rev C+ offline synthetic demo
python3 -m pipeline.offline_runner --demo

# 6. Run the hard same-format OCSF + prompt-injection + Crescendo dry-run benchmark
python3 -m evals.hard_soc_benchmark --dry-run --output logs/hard_soc_eval/dry_run_report.json

# 7. Run Milestone 9 evaluator dry-run (0 CU CPU stub)
python3 -m colab.eval_hard_soc_l4 --mode dry-run --output logs/m9_eval/dry_run_m9.json

# 8. Run stateful gateway red-team --selftest (13 planted holes on temp copy)
python3 -m evals.gateway_redteam --selftest --seed 42

# 9. Run 7-stage offline self-hardening loop + evasion fuzzer (writes logs/self_hardening/report.json)
python3 -m evals.self_hardening_loop --seed 42

# 10. Run stdlib-only defense_ops operational add-ons (exit codes: 0 ok, 1 problem, 2 error)
python3 -m defense_ops --help
python3 -m defense_ops.heartbeat --emit-canary hb-demo-1
```

## Local Verification

Requires Python 3.12+ with `cryptography`, `duckdb`, `pytest`, and `ruff` (currently **135/135 tests passing**):

```bash
find . -name '*.py' -not -path './.venv/*' -print0 | xargs -0 python3 -m py_compile
ruff check .
pytest -v
```
