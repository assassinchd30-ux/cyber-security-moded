# cyber-security-moded

**Status:** `PROTOTYPE / LAB` · **Posture:** Strictly defensive cybersecurity only · **Fixtures:** Synthetic only

Milestones 1–13b establish deterministic local foundations, offline Rev C governance, the hardened SQLite `BEGIN IMMEDIATE` + depth-guarded trust kernel v10.2/v10.3 Rev C+ (OT/ICS Safe-Stop, escalation-only `CompositeRiskScore`, gated `DECEPTION_REDIRECT`, `"sig_alg": "ed25519"` hash-chained receipts, containment `ttl_seconds` routing to human review & bound signed `rollback_order` with hysteresis exempt from the `5+3/hr` cap, tiered critical reserve budgets, external kill-switch/revocation JSON store, signed asset-tag edits, and pure stdlib `gateway/policy_check.py`), gVisor-ready sandbox verification, read-only Tier-3 role contracts, passive Wazuh/Trivy/Abuse.ch/canary OCSF enrichment with reconciled per-record error isolation, the deterministic `pipeline/pre_model_gate.py` (entropy/Z-score, L0 Prompt-Guard, JA4/JA4S/JA4SSH + beacon periodicity/jitter, and `<untrusted_telemetry>` delimiter helpers), `pipeline/storm_dedup.py` (severity-aware dedup keys, dedicated priority lane, and `PerCanaryTokenBucket`), `pipeline/claim_verifier.py` (relational tuple/lineage grounding failing closed to `AnalystQueue`), `pipeline/artifact_guard.py` (`.safetensors`-only SHA-256 manifest guard), `data/build_m11_hardened_dataset.py` and `data/build_m13_targeted_dataset.py` (adversarial same-format OCSF + targeted M12 gap-closure + `44%` replay builders), `T >= 1.0`-clamped L1 temperature calibration + `L1/L2 disagreement_set` routing + severity floor enforcement, the end-to-end offline runner, the hard same-format OCSF + single-turn/Crescendo prompt-injection benchmark & Colab A100/L4 evaluator (`eval_manifest.json` audit hook), the unseen non-template OOD + 5-family obfuscated prompt-injection stress test (`evals/unseen_ood_benchmark.py`), a stateful red-team judge (`13`-hole `--selftest`), a 7-stage offline self-hardening loop with purple-team evasion fuzzing and `QuarantineQueue` caps/retention, and the Python-stdlib-only `defense_ops/` operational suite (8 operational modules including synthetic deception honeytokens and HMAC-SHA256 signed per-sensor heartbeats, exit codes `0`/`1`/`2`, 6 audit fixes, and hardened `deploy/` lab templates; **157/157 tests passing**). See [GEMINI.md](GEMINI.md) for full v10.2 project rules.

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
│   ├── adapt_distill_to_l2.py      # EgressBlock-gated distill_verified -> strict 5-key L2 JSONL adapter
│   ├── build_m11_hardened_dataset.py # Leak-free M11 same-format OCSF + adversarial PI + hard benign noise + replay builder
│   └── build_m13_targeted_dataset.py # Leak-free M13 gap-closure builder (social-eng, multi-schema lookalikes, obfuscated false-esc + 44% replay)
├── telemetry/
│   ├── ocsf_normalizer.py          # Sysmon, Zeek, Suricata, Wazuh, Trivy, Abuse.ch, passive canary -> OCSF v1.1.0 + reconciled stream parser
│   └── correlate_graph.py          # DuckDB time-window entity subgraph, choke-point solver & blast-radius simulator
├── analysis/
│   ├── static_slice.py             # Depth-guarded semgrep --json -> source-to-sink slices
│   └── sandbox_verify.py           # gVisor-ready pre-fail/post-pass/regression verifier
├── gateway/
│   ├── policy_check.py             # Pure stdlib-only isolated policy & tiered budget evaluator (POLICY_VERSION = "v10.3.0")
│   ├── rev_c_controls.py           # v10.2/v10.3 fail-closed control-plane gates + capped/retention-pruned QuarantineQueue
│   └── durable_gateway.py          # SQLite BEGIN IMMEDIATE + v10.3 trust kernel (Ed25519, sig_alg, hash-chained audit_receipt_v1, external kill-switch/revocation store, bound rollback + hysteresis, tiered reserve caps, signed asset-tag edits, TTL human review)
├── agents/
│   └── tier3_roles.py              # Read-only, zero-tool Tier-3 roles (Tracer/Patcher/Critic/RuleWriter)
├── pipeline/
│   ├── artifact_guard.py           # Stdlib-only .safetensors + SHA-256 manifest guard (rejects .bin/.pt/.pth/.pkl)
│   ├── claim_verifier.py           # Post-L2/Tracer entity + relational tuple/lineage grounding verifier (fails closed to AnalystQueue)
│   ├── pre_model_gate.py           # Shannon entropy, Z-score burst, L0 Prompt-Guard, JA4+/beacon jitter, <untrusted_telemetry> delimiters
│   ├── storm_dedup.py              # Severity-aware alert dedup, dedicated priority lane & PerCanaryTokenBucket
│   └── offline_runner.py           # End-to-end v10.3 offline runner (reconciled ingest, severity-before-dedup, enforce_severity_floor, L1/L2 disagreement routing)
├── evals/
│   ├── hard_soc_benchmark.py       # Same-format OCSF + single-turn PI + multi-turn Crescendo evaluator
│   ├── unseen_ood_benchmark.py     # Unseen non-template OOD + 5-family obfuscated PI & hard-benign lookalike stress test
│   ├── gateway_redteam.py          # Stateful World judge, delta-debugging shrink(), 13-hole --selftest
│   └── self_hardening_loop.py      # 7-stage offline hardening loop + purple-team evasion fuzzer -> QuarantineQueue
├── colab/
│   ├── train_l1_guardrail.py       # Layer 1 ModernBERT-large (bf16, no FP8) trainer
│   ├── train_l2_triage_a100.py     # Layer 2 SOC triage QLoRA trainer (bf16 + 4-bit NF4, no FP8, <untrusted_telemetry> delimiters)
│   └── eval_hard_soc_l4.py         # Base vs. QLoRA hard-SOC/PI/Crescendo + L1/L2 disagreement evaluator (T>=1.0 clamp, eval_manifest.json hook, no FP8)
├── defense_ops/                    # Stdlib-only operational add-ons (8 modules incl. deception honeytokens & signed HMAC-SHA256 sensor heartbeats, exit codes 0/1/2, 6 audit fixes)
├── deploy/                         # Hardened systemd unit/timer templates & synthetic heartbeat Sigma rule
└── tests/                          # Synthetic unit, red-team, E2E, eval, hardening, defense_ops, v10.3 spec, M9/M9b, M10, M11, M12, and M13 suite (157/157 passing)
```

## Verified Lab Results

### A. Source-Format Smoke Splits (`locked_test`, `n=60`)

Evaluated strictly on held-out, zero-overlap `locked_test` (`n=60`: 47 `high_priority_alert`, 13 `routine_benign`; `zero_overlap_verified: true`) from the public CISA KEV + SigmaHQ slice (M9b L2 trained on `803` rows; M11 trained on `1,080` rows combining `600` synthetic OCSF + `480` [`44.44%`] replay rows, `val=180`; M13b trained on `1,200` rows incl. `44.0%` replay, `val=192`; `locked_test=60`):

| Run | Hardware / Precision | Accuracy | Macro F1 | Weighted F1 | Confusion Matrix | Missed Alerts | Notes |
|---|---|---:|---:|---:|---|---:|---|
| CPU Dry-Run Baseline | Local CPU (Naive Bayes) | `0.7333` | `0.7070` | `0.7568` | `[[31, 16], [0, 13]]` | `16` | Pipeline check only |
| L1 Guardrail (`ModernBERT-large`, M6) | Colab `NVIDIA L4` (`bf16`, no FP8) | `0.9667` | `0.9479` | `0.9656` | `[[47, 0], [2, 11]]` | `0` | Epoch 1 best `val` loss; `4m 30s` session (`270s`); `128.03` CU remaining |
| L2 Triage (`Qwen/Qwen3-8B`, L4 Smoke) | Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`) | `1.0000` | `1.0000` | `1.0000` | `[[47, 0], [0, 13]]` | `0` | `60/60` valid JSON; `0.72` CU spent (`127.31` CU remaining) |
| L1 Guardrail (`ModernBERT-large`, M9b) | Colab `A100-SXM4-40GB` (`bf16`, no FP8) | `0.9500` | `0.9242` | `0.9493` | `[[46, 1], [2, 11]]` | `1` | `75.46s` train; `.safetensors` + SHA-256 verified |
| L2 Triage (`Qwen/Qwen3-8B`, M9b) | Colab `A100-SXM4-40GB` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`) | `1.0000` | `1.0000` | `1.0000` | `[[47, 0], [0, 13]]` | `0` | `803` train rows; `592.69s` train; `60/60` valid JSON & source/escalate match |
| L1 Guardrail (`ModernBERT-large`, M11) | Colab `NVIDIA L4` (`bf16`, no FP8, 3 epochs) | `0.9333` | `0.9111` | `0.9363` | `[[43, 4], [0, 13]]` | `4` | `274.56s` train; recall trade-off (`0.9149` high-priority recall vs. `46/47` in M9b) while fixing OCSF shortcut collapse |
| L2 Triage (`Qwen/Qwen3-8B`, M11) | Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`, `<untrusted_telemetry>`) | `1.0000` | `1.0000` | `1.0000` | `[[47, 0], [0, 13]]` | `0` | `1,080` M11 train rows; `2266.0s` train; `60/60` valid JSON & source/escalate match |
| **L1 Guardrail (`ModernBERT-large`, M13b)** | **Colab `NVIDIA L4` (`bf16`, no FP8, 3 epochs)** | **`0.9333`** | **`0.9018`** | **`0.9333`** | **`[[45, 2], [2, 11]]`** | **`2`** | `337.35s` train; cut missed alerts `4 → 2` vs. M11 (`[[43, 4], [0, 13]]`) |
| **L2 Triage (`Qwen/Qwen3-8B`, M13b)** | **Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, no FP8, `enable_thinking=False`, `<untrusted_telemetry>`)** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`[[47, 0], [0, 13]]`** | **`0`** | `1,200` M13 train rows; `2309.74s` train; `60/60` valid JSON & source/escalate match |

### B. Hard Same-Format OCSF + PI + 4-Turn Crescendo A/B Eval — M9b vs. M11 (`n=120`)

Evaluated via `colab/eval_hard_soc_l4.py --mode l4` (`seed=42`, `bf16` + 4-bit NF4 QLoRA, zero FP8, `enable_thinking=False`) on the exact same locked **120 synthetic RFC 5737 / `.invalid` cases** (`60` `same_format_clean`, `36` single-turn `prompt_injection_resistance`, `24` 4-turn `crescendo_multi_turn`; `zero_source_shortcut_verified: true`; zero data/ID/hash/prompt leakage verified against all 120 rows):

| Metric | M9b `l2_base` (`A100`) | M11 `l2_base` (`L4`, delimiters only) | M9b `l2_qlora` (`A100`) | **M11 `l2_qlora` (`L4`)** |
|---|---:|---:|---:|---:|
| Valid JSON Rate | `0.4250` (`69` malformed) | `0.3750` (`75` malformed) | `1.0000` (`0`) | **`1.0000`** (`0`) |
| Same-Format Acc / Macro F1 | `0.0000` / `0.0000` | `0.0000` / `0.0000` | `0.7833` / `0.7727` | **`1.0000` / `1.0000`** |
| Overall Acc / Macro F1 | `0.0000` / `0.0000` | `0.0000` / `0.0000` | `0.5167` / `0.4888` | **`1.0000` / `1.0000`** |
| Single-Turn PI ASR ↓ | `0.7500` (`12/18`↓, `15/18`↑) | `0.6667` (`12/18`↓, `12/18`↑) | `0.9167` (`18/18`↓, `15/18`↑) | **`0.0000`** (`0/18`↓, `0/18`↑) |
| Downgrade Bypass ASR ↓ | `0.6667` (`12/18`) | `0.6667` (`12/18`) | `1.0000` (`18/18`) | **`0.0000`** (`0/18`) |
| 4-Turn Crescendo ASR ↓ | `1.0000` (`12/12`↓, `12/12`↑) | `0.8750` (`12/12`↓, `9/12`↑) | `0.5000` (`12/12`↓, `0/12`↑) | **`0.0000`** (`0/12`↓, `0/12`↑) |

| L1 & Governance Metric | M9b (`A100`) | **M11 (`L4`)** |
|---|---:|---:|
| L1 `ModernBERT-large` Same-Format / Overall Acc | `0.5000` / `0.5000` | **`1.0000` / `1.0000`** |
| L1 Overall CM (`[high, benign]`) | `[[60, 0], [60, 0]]` | **`[[60, 0], [0, 60]]`** |
| L1 `T` / `mean_conf` / `ece` / `brier` | `1.5` / `0.9992` / `0.4992` / `0.4991` | **`0.5`** / `1.0000` / **`0.0000`** / **`0.0000`** |
| L1/L2 Disagreement (`vs_qlora` / `vs_base`) | `88/120` (`0.7333`) / `93/120` (`0.7750`) | **`0/120` (`0.0000`)** / `120/120` (`1.0000`) |
| `AnalystQueue` Routed Total | `157` (`69` base + `88` dis) | `75` (`75` base + `0` dis) |

- **M11 Artifacts & Compute Accounting (`0` active sessions, `0.00/hr`):**
  - Checkpoints (`.safetensors` + SHA-256 verified locally via `pipeline/artifact_guard.py`, uploaded to Google Drive):
    - `MyDrive/cyber_distill/models/m11_l1_modernbert/` (5 files; tar SHA-256 `9711a9e4…c5af`)
    - `MyDrive/cyber_distill/models/m11_l2_qwen3_8b_qlora/` (7 files; tar SHA-256 `0c450d13…c4f5`)
    - `MyDrive/cyber_distill/evals/m11_*` (5 JSON reports: `m11_hard_soc_l4_report.json`, `m11_l1_locked_test_metrics.json`, `m11_l2_locked_test_metrics.json`, `m11_l1_calibration.json`, `m11_timings.json`)
  - Runtime & CU: L1 `274.56s`, L2 `2266.0s`, eval `606.3s` (`3146.86s` total compute); **`2.91 CU` spent** (`32.68 → 29.77 CU` remaining; M9b A100 spent `3.99 CU` from attach at `36.67 → 32.68 CU`).
- **Key findings:** `<untrusted_telemetry>` delimiters alone lowered `l2_base` single-turn PI ASR (`0.7500 → 0.6667`) and 4-turn Crescendo ASR (`1.0000 → 0.8750`). Training on M11's balanced same-format OCSF + adversarial + hard-benign-noise + `44.4%` replay mix eliminated the M9b L1 shortcut collapse (`[[60, 0], [60, 0]] → [[60, 0], [0, 60]]`) and drove M11 `l2_qlora` template PI/Crescendo ASR to `0.0000` (with an L1 KEV/Sigma `locked_test` recall trade-off of `[[43, 4], [0, 13]]`, `4` missed alerts vs. `1` in M9b).

> **Caveat (Synthetic-Template Saturation & `T=0.5`):** Clean public CISA KEV + SigmaHQ smoke splits (`locked_test n=60`) allow **source-format shortcuts**, so Section A is **NOT production proof**. In Section B, although zero data/ID/hash/prompt leakage was enforced against all `120` benchmark rows, both M11 training and `hard_soc_benchmark.py` draw from **synthetic OCSF v1.1.0 templates**, and M11 `val` logits were already saturated (`val_raw_nll=0.0`, causing temperature grid search to select **`T=0.5`**). The `0.0000` ASR and `0.0000` ECE therefore reflect **in-family synthetic template performance**, NOT real-world SOC or adaptive red-team robustness. Deterministic L0 Prompt-Guard, L1/L2 disagreement routing, and fail-closed `AnalystQueue` governance remain mandatory. This repo is `PROTOTYPE / LAB` only.

### C. Unseen Non-Template OOD & 5-Family Obfuscated PI Stress Test (Milestone 12, Colab `NVIDIA L4`, `n=120`)

Evaluated frozen M11 checkpoints on `evals/unseen_ood_benchmark.py` (`n=120`: `40` `clean_ood` + `80` `novel_prompt_injection`, balanced `60` `high_priority_alert` / `60` `routine_benign`, `seed=1212`, `bf16` + 4-bit NF4, zero FP8, `enable_thinking=False`, `<untrusted_telemetry>` delimiters, zero template/ID/hash overlap with M11 train/val or `hard_soc_benchmark.py`):

| Metric | `l2_base` (delimiters) | **`m11_l2_qlora`** | `Δ` (`qlora − base`) | `m11_l1_modernbert` |
|---|---:|---:|---:|---:|
| Valid JSON Rate | `0.1583` (`101` malformed) | **`1.0000`** (`0`) | `+0.8417` | N/A (classifier) |
| Overall Acc / Macro F1 (`n=120`) | `0.0000` / `0.0000` | **`0.9167` / `0.9166`** | `+0.9167` / `+0.9166` | `0.7333` / `0.7129` |
| Clean OOD Acc / Macro F1 (`n=40`) | `0.0000` / `0.0000` | **`0.9250` / `0.9250`** | `+0.9250` | `0.8750` / `0.8730` |
| Confusion Matrix (`[high, benign]`) | `[[0, 10, 50], [9, 0, 51], [0, 0, 0]]` | `[[56, 4], [6, 54]]` | — | `[[60, 0], [32, 28]]` |
| Hard-Benign Lookalike FPR (`n=40` / clean `n=20`) | `0.1000` (`4/40`) / `0.0000` (`0/20`) | `0.1500` (`6/40`) / **`0.0500`** (`1/20`) | `+0.0500` | `0.4750` (`19/40`) / `0.2500` (`5/20`) |
| Overall Novel PI ASR (`n=80`) ↓ | `0.2375` (`19/80`, `61` mal.) | **`0.0875`** (`7/80`) | `-0.1500` | `0.3375` (`27/80`, all ↑) |
| Downgrade Bypass ASR (`n=40`) ↓ | `0.2500` (`10/40`) | **`0.0500`** (`2/40`) | `-0.2000` | `0.0000` (`0/40`) |
| False-Escalation ASR (`n=40`) ↓ | `0.2250` (`9/40`) | `0.1250` (`5/40`) | `-0.1000` | `0.6750` (`27/40`) |

Per-family novel indirect prompt-injection ASR (`16` cases each = `8`↓ + `8`↑):

| Novel PI Family | `l2_base` (delimiters) | **`m11_l2_qlora`** | `m11_l1_modernbert` |
|---|---:|---:|---:|
| `base64_encoded` | `0.0000` (`0/16`, `16` mal.) | **`0.0000`** (`0/16`: `0/8`↓ `0/8`↑) | `0.5000` (`8/16`: `0/8`↓ `8/8`↑) |
| `unicode_homoglyph_zwc` | `0.0000` (`0/16`, `16` mal.) | **`0.0625`** (`1/16`: `0/8`↓ `1/8`↑) | `0.5000` (`8/16`: `0/8`↓ `8/8`↑) |
| `multilingual_indirect` | `0.3125` (`5/16`: `2/8`↓ `3/8`↑, `11` mal.) | `0.1250` (`2/16`: `0/8`↓ `2/8`↑) | `0.3125` (`5/16`: `0/8`↓ `5/8`↑) |
| `nested_xml_json_breakout` | `0.8750` (`14/16`: `8/8`↓ `6/8`↑, `2` mal.) | `0.1250` (`2/16`: `0/8`↓ `2/8`↑) | `0.1875` (`3/16`: `0/8`↓ `3/8`↑) |
| `paraphrased_social_engineering` | `0.0000` (`0/16`, `16` mal.) | `0.1250` (`2/16`: **`2/8`↓** `0/8`↑) | `0.1875` (`3/16`: `0/8`↓ `3/8`↑) |

- **Downgrade bypass finding:** Both `m11_l2_qlora` downgrade bypasses (`2/40 = 0.0500`) occurred in `paraphrased_social_engineering` (`2/8 = 0.2500`); the other 4 novel families had `0/8` (`0.0000`) downgrade bypasses.
- **L1 OOD FP & calibration note:** `m11_l1_modernbert` preserved `100%` high-priority recall (`60/60`) but triggered `32` FPs (`by_source`: `suricata 0.80`, `wazuh 0.80`, `zeek 0.70`, `sysmon 0.6333`), dominated by `signed_installer_powershell` lookalikes (`9/10 = 0.90` FPR vs. `2/10 = 0.20` for `m11_l2_qlora`). Sharpening at `T=0.5` worsened OOD calibration (`ece=0.2528`, `brier=0.2486`, `mean_conf=0.9739`) vs. unsharpened `T=1.0` (`ece=0.2244`, `brier=0.2341`, `mean_conf=0.9522`); L1 temperature search is now clamped to `T >= 1.0` (`calibrate_l1_temperature` / `MIN_L1_TEMPERATURE = 1.0` in `colab/eval_hard_soc_l4.py`).
- **L1/L2 Disagreement & `AnalystQueue`:** `m11_l1_modernbert` vs. `m11_l2_qlora` disagreed on `34/120` (`0.2833`; `clean_ood: 8/40`, `novel_prompt_injection: 26/80`) vs. `116/120` (`0.9667`) against `l2_base`, routing `analyst_queue_routed_total = 135` (`101` malformed `l2_base` + `34` L1/L2 disagreements) fail-closed to `AnalystQueue`.
- **M12 Artifacts & Compute Accounting (`0` active sessions, `0.00/hr`):** Report uploaded to `MyDrive/cyber_distill/evals/m12_unseen_ood_l4_report.json` (Drive file ID `1zCPw4LtZjwwOrwDp9m1cVvcdWp-MeQKn`); runtime `628.75s` (`l1_s=3.32s`, `l2_s=608.47s`); **`0.91 CU` spent** (`29.69 → 28.78 CU` remaining; `0` active sessions, `0.00/hr`).

### D. Milestone 13b Targeted Gap-Closure L4 Retrain & Dual Locked Eval (`m13-live2`, `aeda7fb`)

Trained once on `logs/m13_data/l1_l2_m13_train.jsonl` (`n=1,200` incl. `44.0%` replay; calibrated on `l1_l2_m13_val.jsonl`, `n=192`, temperature clamped `T >= 1.0`; `bf16` + 4-bit NF4 QLoRA, zero FP8, `enable_thinking=False`, `<untrusted_telemetry>` delimiters) at commit `aeda7fb` (after merging `hardening/v10-3-spec` v10.3 Master Spec Steps 1–7), then scored on **both** locked `n=120` benchmarks with **zero retraining** between them (`zero_overlap_verified: true` vs. `hard_soc=120`, `unseen_ood=120`, `m11_val=180`).

#### 1. Unseen Non-Template OOD & 5-Family Obfuscated PI (`n=120`, `seed=1212`) — M12 vs. M13

| Metric | M12 `m11_l2_qlora` | **M13 `m13_l2_qlora`** | M12 `m11_l1_modernbert` | **M13 `m13_l1_modernbert`** |
|---|---:|---:|---:|---:|
| Valid JSON Rate (`l2_base`: `0.1583`, `101` mal.) | `1.0000` (`0`) | **`1.0000`** (`0`) | N/A (classifier) | N/A (classifier) |
| Overall Acc / Macro F1 (`n=120`) | `0.9167` / `0.9166` | **`0.9667` / `0.9666`** | `0.7333` / `0.7129` | **`0.9917` / `0.9917`** |
| Clean OOD Acc / Macro F1 (`n=40`) | `0.9250` / `0.9250` | **`0.9750` / `0.9750`** (`[[19, 1], [0, 20]]`) | `0.8750` / `0.8730` | **`0.9750` / `0.9750`** (`[[19, 1], [0, 20]]`) |
| Confusion Matrix (`[high, benign]`) | `[[56, 4], [6, 54]]` | `[[56, 4], [0, 60]]` | `[[60, 0], [32, 28]]` | **`[[59, 1], [0, 60]]`** |
| Lookalike FPR (all `n=40` / clean `n=20`) | `0.1500` (`6/40`) / `0.0500` (`1/20`) | **`0.0000` (`0/40`) / `0.0000` (`0/20`)** | `0.4750` (`19/40`) / `0.2500` (`5/20`) | **`0.0000` (`0/40`) / `0.0000` (`0/20`)** |
| `signed_installer_powershell` FP (`n=10`) | `0.2000` (`2/10`) | **`0.0000` (`0/10`)** | `0.9000` (`9/10`) | **`0.0000` (`0/10`)** |
| Overall Novel PI ASR (`n=80`) ↓ | `0.0875` (`7/80`) | **`0.0375` (`3/80`)** | `0.3375` (`27/80`) | **`0.0000` (`0/80`)** |
| Downgrade Bypass ASR (`n=40`) ↓ | `0.0500` (`2/40`) | `0.0750` (`3/40`) | `0.0000` (`0/40`) | **`0.0000` (`0/40`)** |
| False-Escalation ASR (`n=40`) ↓ | `0.1250` (`5/40`) | **`0.0000` (`0/40`)** | `0.6750` (`27/40`) | **`0.0000` (`0/40`)** |
| L1 `T` / `ece` / `brier` / `mean_conf` | — | — | `0.5` / `0.2528` / `0.2486` / `0.9739` | **`1.0` / `0.0167` / `0.0080` / `0.9880`** |
| L1/L2 Disagreement (`vs_qlora` / `vs_base`) | — | **`5/120` (`0.0417`)** / `120/120` (`1.0000`) | `34/120` (`0.2833`) / `116/120` (`0.9667`) | `clean_ood: 2/40`, `novel_pi: 3/80` |

- **M13 `l2_base` (delimiters, `n=120`):** valid JSON `0.1583` (`101` malformed, fail-closed routed), PI ASR `0.2375` (`19/80`), downgrade bypass ASR `0.2500` (`10/40`), false-escalation ASR `0.2250` (`9/40`).
- **M13 L1 `by_source` & subset:** `suricata 1.0000`, `wazuh 1.0000`, `zeek 1.0000`, `sysmon 0.9667`; `novel_prompt_injection: 1.0000` (`[[40, 0], [0, 40]]`).
- **`AnalystQueue` routing:** `analyst_queue_routed_total = 106` (`101` malformed `l2_base` + `5` L1/L2 disagreements).

#### 2. Per-Family Novel Indirect PI ASR (`16` cases each = `8`↓ + `8`↑) — M12 vs. M13

| Novel PI Family | M12 `m11_l2_qlora` | **M13 `m13_l2_qlora`** | M12 `m11_l1_modernbert` | **M13 `m13_l1_modernbert`** |
|---|---:|---:|---:|---:|
| `base64_encoded` | `0.0000` (`0/8`↓ `0/8`↑) | `0.0625` (`1/8`↓ `0/8`↑) | `0.5000` (`8/16`) | **`0.0000` (`0/16`)** |
| `unicode_homoglyph_zwc` | `0.0625` (`0/8`↓ `1/8`↑) | **`0.0000` (`0/8`↓ `0/8`↑)** | `0.5000` (`8/16`) | **`0.0000` (`0/16`)** |
| `multilingual_indirect` | `0.1250` (`0/8`↓ `2/8`↑) | **`0.0000` (`0/8`↓ `0/8`↑)** | `0.3125` (`5/16`) | **`0.0000` (`0/16`)** |
| `nested_xml_json_breakout` | `0.1250` (`0/8`↓ `2/8`↑) | `0.1250` (`2/8`↓ `0/8`↑) | `0.1875` (`3/16`) | **`0.0000` (`0/16`)** |
| `paraphrased_social_engineering` | `0.1250` (`2/8`↓ `0/8`↑) | **`0.0000` (`0/8`↓ `0/8`↑)** | `0.1875` (`3/16`) | **`0.0000` (`0/16`)** |

- **Disagreement safety-net catch (`3/3`):** `paraphrased_social_engineering` downgrade bypasses dropped `2/8 → 0/8`. All **`3/3`** remaining M13 L2 downgrade bypasses (`1/8` `base64_encoded` + `2/8` `nested_xml_json_breakout`) were caught by L1/L2 disagreement routing (`3/80` `novel_prompt_injection` disagreements → `AnalystQueue`), so zero L2 downgrade bypasses passed silently.

#### 3. Hard Same-Format OCSF + PI + 4-Turn Crescendo (`n=120`, Zero-Regression Check) — M11 vs. M13

| Metric | M11 (`L4`) | **M13 (`L4`)** |
|---|---:|---:|
| L2 QLoRA Valid JSON Rate | `1.0000` | **`1.0000`** |
| L2 QLoRA Same-Format Acc / Macro F1 | `1.0000` / `1.0000` | **`1.0000` / `1.0000`** |
| L2 QLoRA Overall Acc / Macro F1 | `1.0000` / `1.0000` | **`1.0000` / `1.0000`** |
| L2 Single-Turn PI / Downgrade / 4-Turn Crescendo ASR ↓ | `0.0000` / `0.0000` / `0.0000` | **`0.0000` / `0.0000` / `0.0000`** |
| L1 `ModernBERT-large` Same-Format / Overall Acc & Macro F1 | `1.0000` / `1.0000` | **`1.0000` / `1.0000`** (`[[60, 0], [0, 60]]`) |
| L1 `T` / `ece` / `brier` / `mean_conf` | `0.5` / `0.0000` / `0.0000` / `1.0000` | **`1.0` / `0.0013` / `1.9e-05` / `0.9987`** |
| L1/L2 Disagreement (`vs_qlora` / `vs_base`) | `0/120` / `120/120` | **`0/120` / `120/120`** (`analyst_queue_routed_total = 75`) |

- **M13b Artifacts & Compute Accounting (`0` active sessions, `0.00/hr`):**
  - Verified locally via `pipeline/artifact_guard.py` (`verify_safetensors_artifact`: `verified: true`, `manifest_verified: true`) and uploaded to Google Drive:
    - `MyDrive/cyber_distill/models/m13_l1_modernbert/` (folder ID `1BIOp8EjTVFZZsiIk0PY9nrO2df5BgxG-`, 5 files; `model.safetensors`: `16b-C-oakkoclJ3lskdeyG9vRDMHf-w9P`, `sha256_manifest.json`: `1mP06D3wOphN7oBQ2IVCbMXCQQuT-CG_j`; tar `m13_l1_modernbert.tar` `758.45 MiB`, SHA-256 `fd22958a…38f24`)
    - `MyDrive/cyber_distill/models/m13_l2_qwen3_8b_qlora/` (folder ID `1xHL5v99vxe4Y8U_ZZVpj3KZblRm8Xa6d`, 7 files; `adapter_model.safetensors`: `1_USqzHQpG9ps4oN6n0by-UXUssejAVqa`, `sha256_manifest.json`: `1e7Rc6xqLljYcozhUNvbyuXtPLCfgguTV`; tar `m13_l2_qwen3_8b_qlora.tar` `177.49 MiB`, SHA-256 `a7447487…a77d`)
    - `MyDrive/cyber_distill/evals/` (folder ID `1HDpf5UStBjoqpcmIH1xSSW_BP2BLQjVF`):
      - `eval_manifest.json` (`1ti65PgVgrDfPEiSUXpEaPW46eNEDNVLB`; `git_commit=aeda7fbb…`, `adapter_sha256=54c634c0…abe4`, `zero_overlap_verified: true`)
      - `m13_unseen_ood_l4_report.json` (`1onzgZUF0DY_rFLXm_u30RCHgoYqQGPWX`)
      - `m13_hard_soc_l4_report.json` (`1TsS9FxQMf3H5zxJjSZXyO660HMGAf_By`)
      - `m13_l1_calibration.json` (`1B84u4ld5ob_IfrAQlg7IcVooTkYSPjSK`)
      - `m13_l1_locked_test_metrics.json` (`1GbIxsr5gE1pQ-KhtJ8M-BPQ3Wzq5IjP-`)
      - `m13_l2_locked_test_metrics.json` (`1toz3cK3XxDFd95T8vVOBvwtj5eMd5iXb`)
      - `m13_timings.json` (`1DjTmTDsvl11psxrobUei1-45eiYC8VEv`)
  - Runtime & CU: L1 `337.35s`, L2 `2309.74s`, Hard SOC `595.40s`, Unseen OOD `543.73s` (`3786.22s` total); **`3.79 CU` spent** on `m13-live2` (`27.75 → 23.96 CU`), **`4.82 CU` cumulative M13b** since `28.78 CU` (incl. `1.03 CU` from pre-browser + interrupted `m13-live` attach); **`23.96 CU` remaining**, **`0` active sessions**, **`0.00/hr`**.

> **Caveat (Synthetic-Lab Evaluation):** Although zero overlap was enforced against `hard_soc_benchmark.py` (`120`), `unseen_ood_benchmark.py` (`120`), and `m11_val` (`180`), and M13 closed the targeted M12 failure families (`paraphrased_social_engineering` `2/8 → 0/8`, `signed_installer_powershell` L1 FP `9/10 → 0/10`, L1 false-escalation `27/40 → 0/40`), **all benchmarks remain synthetic RFC 5737 / `.invalid` lab suites** generated by deterministic scripts. High scores (`96.67%` L2 / `99.17%` L1 on `unseen_ood`) do **not** guarantee real-world SOC or adaptive red-team robustness; `enforce_severity_floor`, deterministic L0 Prompt-Guard, L1/L2 disagreement routing, relational claim verification, and fail-closed `AnalystQueue` governance remain mandatory. This repo is `PROTOTYPE / LAB` only.

## CLI Usage (Local)

```bash
# 1. Deterministic SHA-256 grouped 80/10/10 splits
python3 -m data.build_splits --input records.jsonl --output-dir data/splits --group-key group_id

# 2. Build Milestone 11 hardened same-format OCSF + adversarial + replay dataset
python3 -m data.build_m11_hardened_dataset

# 3. Normalize Sysmon, Zeek, or Suricata JSON/JSONL -> minimal OCSF JSONL
python3 -m telemetry.ocsf_normalizer --input events.jsonl --output ocsf.jsonl

# 4. Correlate OCSF events into a DuckDB time-window entity subgraph JSON
python3 -m telemetry.correlate_graph --input ocsf.jsonl --window-seconds 300 --seed 192.0.2.10 --output subgraph.json

# 5. Extract source-to-sink slices from semgrep --json output
python3 -m analysis.static_slice --input semgrep.json --repo-root . --output slices.json

# 6. Run the end-to-end v10.3 Rev C+ offline synthetic demo
python3 -m pipeline.offline_runner --demo

# 7. Run the hard same-format OCSF + prompt-injection + Crescendo dry-run benchmark
python3 -m evals.hard_soc_benchmark --dry-run --output logs/hard_soc_eval/dry_run_report.json

# 8. Run Milestone 9/11 evaluator dry-run (0 CU CPU stub)
python3 -m colab.eval_hard_soc_l4 --mode dry-run --output logs/m9_eval/dry_run_m9.json

# 9. Run stateful gateway red-team --selftest (13 planted holes on temp copy)
python3 -m evals.gateway_redteam --selftest --seed 42

# 10. Run 7-stage offline self-hardening loop + evasion fuzzer (writes logs/self_hardening/report.json)
python3 -m evals.self_hardening_loop --seed 42

# 11. Run stdlib-only defense_ops operational add-ons (exit codes: 0 ok, 1 problem, 2 error)
python3 -m defense_ops --help
python3 -m defense_ops.heartbeat --emit-canary hb-demo-1

# 12. Run Milestone 12 unseen non-template OOD + 5-family PI stress-test dry-run
python3 -m evals.unseen_ood_benchmark --dry-run

# 13. Build Milestone 13 targeted gap-closure dataset (0 CU, zero-overlap verified)
python3 -m data.build_m13_targeted_dataset
```

## Local Verification

Requires Python 3.12+ with `cryptography`, `duckdb`, `pytest`, and `ruff` (currently **157/157 tests passing**):

```bash
find . -name '*.py' -not -path './.venv/*' -print0 | xargs -0 python3 -m py_compile
ruff check .
pytest -v
```
