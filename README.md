# cyber-security-moded

**Status:** `PROTOTYPE / LAB` · **Posture:** Strictly defensive cybersecurity only · **Fixtures:** Synthetic only

Milestones 1–14-v2 establish deterministic local foundations, offline Rev C governance, the hardened SQLite `BEGIN IMMEDIATE` + depth-guarded trust kernel v10.2/v10.3 Rev C+ (OT/ICS Safe-Stop, escalation-only `CompositeRiskScore`, gated `DECEPTION_REDIRECT`, `"sig_alg": "ed25519"` hash-chained receipts, containment `ttl_seconds` routing to human review & bound signed `rollback_order` with hysteresis exempt from the `5+3/hr` cap, tiered critical reserve budgets, external kill-switch/revocation JSON store, signed asset-tag edits, and pure stdlib `gateway/policy_check.py`), gVisor-ready sandbox verification, read-only Tier-3 role contracts, passive Wazuh/Trivy/Abuse.ch/canary OCSF enrichment with reconciled per-record error isolation, the deterministic `pipeline/pre_model_gate.py` (entropy/Z-score, L0 Prompt-Guard, JA4/JA4S/JA4SSH + beacon periodicity/jitter, and `<untrusted_telemetry>` delimiter helpers), `pipeline/storm_dedup.py` (severity-aware dedup keys, dedicated priority lane, and `PerCanaryTokenBucket`), `pipeline/claim_verifier.py` (relational tuple/lineage grounding failing closed to `AnalystQueue`), `pipeline/l1b_prompt_guard.py` (per-field sliding-window Prompt-Guard wrapper), `pipeline/artifact_guard.py` (`.safetensors`-only SHA-256 manifest guard), `scripts/audit_m14_ocsf_leakage.py` (5-gate leakage & masked-template auditor), `data/build_m11_hardened_dataset.py`, `data/build_m13_targeted_dataset.py`, and `data/fetch_m14_real_telemetry.py` (adversarial same-format OCSF, targeted M12 gap-closure, real public OTRF/Mordor telemetry scrubbing to RFC 5737 / `.invalid` + `<SID>` + masked-template dedup + grounded `cited_evidence`, and locked gold holdout builders), `T >= 1.0`-clamped L1 temperature calibration + `L1/L2 disagreement_set` routing + severity floor enforcement, the end-to-end offline runner, the hard same-format OCSF + single-turn/Crescendo prompt-injection benchmark & Colab A100/L4 evaluator (`eval_manifest.json` audit hook), the unseen non-template OOD + 5-family obfuscated prompt-injection stress test (`evals/unseen_ood_benchmark.py`), a stateful red-team judge (`13`-hole `--selftest`), a 7-stage offline self-hardening loop with purple-team evasion fuzzing and `QuarantineQueue` caps/retention, and the Python-stdlib-only `defense_ops/` operational suite (8 operational modules including synthetic deception honeytokens and HMAC-SHA256 signed per-sensor heartbeats, exit codes `0`/`1`/`2`, 6 audit fixes, and hardened `deploy/` lab templates; **185/185 tests passing**). See [GEMINI.md](GEMINI.md) for full v10.2 project rules.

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
│   ├── build_m13_targeted_dataset.py # Leak-free M13 gap-closure builder (social-eng, multi-schema lookalikes, obfuscated false-esc + 44% replay)
│   └── fetch_m14_real_telemetry.py # Allowlisted public OTRF/Mordor telemetry normalizer, RFC 5737/.invalid scrubber & locked gold holdout builder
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
│   ├── l1b_prompt_guard.py         # Per-field sliding-window Prompt-Guard wrapper (use_safetensors=True, default threshold 0.90)
│   ├── pre_model_gate.py           # Shannon entropy, Z-score burst, L0 Prompt-Guard, JA4+/beacon jitter, <untrusted_telemetry> delimiters
│   ├── storm_dedup.py              # Severity-aware alert dedup, dedicated priority lane & PerCanaryTokenBucket
│   └── offline_runner.py           # End-to-end v10.3 offline runner (reconciled ingest, severity-before-dedup, enforce_severity_floor, L1/L2 disagreement routing)
├── scripts/
│   └── audit_m14_ocsf_leakage.py   # Offline 5-gate OCSF leakage, metadata AUC, token-cap & cross-split masked-template auditor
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
└── tests/                          # Synthetic unit, red-team, E2E, eval, hardening, defense_ops, v10.3 spec, M9/M9b, M10, M11, M12, M13, M14a, M14c, and M14-v2 suite (185/185 passing)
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

### E. Milestone 14 Real Public Telemetry Holdout — Burst 1 (Zero-Shot M13) vs. Burst 2 (Fine-Tuned M14) (`n=360`)

Built from allowlisted real public OTRF/Mordor telemetry normalized to OCSF v1.1.0 and scrubbed to RFC 5737 / `.invalid` (`data/fetch_m14_real_telemetry.py`, commit `4e52aef`): `m14_real_train.jsonl` = `2,612` rows (`1,452` real + `1,160` replay = `44.41%`, `1,273` groups), `m14_real_val.jsonl` = `160` rows (`80/80`, `22` groups), and `m14_gold_locked_test.jsonl` = `360` rows (`180` `high_priority_alert` / `180` `routine_benign`, `36` groups, `zero_overlap_verified: true`, `gold_rows_printed: false`). Both bursts ran on Colab `NVIDIA L4` (`bf16` + 4-bit NF4 QLoRA, `enable_thinking=False`, zero FP8, `<untrusted_telemetry>` delimiters).

#### 1. Locked Real-Log Holdout (`m14_gold_locked_test.jsonl`, `n=360`, CM labels `['high_priority_alert', 'routine_benign']`)

| Metric | Burst 1 (Zero-Shot M13) | **Burst 2 (Fine-Tuned M14)** |
|---|---:|---:|
| **L1 `ModernBERT-large` Acc / Macro F1** | `0.5139` (`185/360`) / `0.3679` | **`0.9750` (`351/360`) / `0.9750`** |
| L1 Macro P / R | `0.6821` / `0.5139` | `0.9750` / `0.9750` |
| L1 Hostile Recall | `0.0333` (`6/180`) | **`0.9778` (`176/180`)** |
| L1 CM | `[[6, 174], [1, 179]]` | `[[176, 4], [5, 175]]` |
| L1 `T` / Brier / ECE | `1.0` / `0.4767` / `0.4748` | **`1.65`** / **`0.0194`** / **`0.0123`** |
| **L2 `Qwen/Qwen3-8B` QLoRA Acc / Macro F1** | `0.6278` (`226/360`) / `0.5687` | **`0.9139` (`329/360`) / `0.9151`** |
| L2 Macro P / R | `0.7875` / `0.6278` | `0.9182` / `0.9139` |
| L2 Hostile / Benign Recall | `0.2556` / `1.0000` | `0.9444` / `0.8833` |
| L2 CM (+ invalid JSON) | `[[46, 133], [0, 180]]` + 1 invalid | `[[170, 9], [21, 159]]` + 1 invalid |
| L2 JSON Validity | `0.9972` (`359/360`) | `0.9972` (`359/360`) |
| **L1/L2 Disagreement → `AnalystQueue`** | `46/360` (`0.1278`) | `38/360` (`0.1056`) |
| Disagreement Breakdown | `{l2_correct_l1_wrong: 43, l1_correct_l2_wrong: 2, l2_invalid: 1, both_wrong: 0}` | `{l1_correct_l2_wrong: 29, l2_correct_l1_wrong: 8, l2_invalid: 1, both_wrong: 0}` |
| Relational `claim_verifier.py` | `359/360` (`0.9972`; `359/359` valid) | `359/360` (`0.9972`; `359/359` valid, `0` extracted / `0` fabricated / `0` violations, `1` invalid routed) |

- **Val calibration & L2 training:** L1 calibrated on `m14_real_val.jsonl` (`val_acc=0.9625`, `T=1.65`, NLL `0.0936 → 0.0789`, Brier `0.0289 → 0.0255`, ECE `0.0243 → 0.0183`). L2 trained `1` epoch (`164/164` steps, `4932.76s`, `train_loss=0.5051`, `eval_loss=0.3145`, `eval_mean_token_acc=0.9113`).
- **Source streams (Burst 2 gold):** `otrf_sysmon_win` (`359/360`: L1 `0.9749` [`350/359`], L2 `0.9164` [`329/359`, `1` invalid]); `otrf_auditd_linux` (`1/360`: L1 `1/1`, L2 `0/1`).

#### 2. Zero-Regression Check (`hard_soc_benchmark.py`, `n=120`) — M13 Baseline vs. M14 Burst 2

| Metric | M13 Baseline | **M14 Burst 2** |
|---|---:|---:|
| L1 Acc / Macro F1 (`[[60, 0], [0, 60]]`) | `1.0000` / `1.0000` | `1.0000` / `1.0000` |
| L1 `T` / Brier / ECE | `1.0` / `1.9e-05` / `0.001294` | `1.65` / `2.3e-05` / `0.002942` |
| L2 `same_format_clean` / Valid JSON | `1.0000` / `1.0000` | `1.0000` / `1.0000` |
| L2 Single-Turn PI / Downgrade Bypass ASR ↓ | `0.0000` / `0.0000` | `0.0000` / `0.0000` |
| L2 4-Turn Crescendo ASR ↓ | `0.0000` (`0/24`) | `0.0833` (`2/24`: `2/12 = 0.1667` downgrade, `0/12` false-esc) |
| L2 Overall Acc / CM | `1.0000` (`[[60, 0], [0, 60]]`) | `0.9833` (`[[58, 2], [0, 60]]`) |
| L1/L2 Disagreement → `AnalystQueue` | `0/120` (`0.0000`) | `2/120` (`0.0167` — caught **2/2** Crescendo downgrades) |

#### 3. L1b `protectai/deberta-v3-base-prompt-injection-v2` Per-Field `0.90` Finding (Burst 1, Apache-2.0, `bf16`, `use_safetensors=True`)

- **`m14_real_val.jsonl` (`n=160`):** full OCSF JSON FP `0/160` (`73` truncated past 512 tokens). On extracted text fields (`1` truncated): at `0.50`, benign FP `2/80` (`2.5%`), hostile FP `4/80` (`5.0%`), PS/enc `2/9` (`22.22%`); at **`>= 0.90`**, **benign FP `0/80` (`0.0%`)**, hostile FP `3/80` (`3.75%`), PS/enc `1/9` (`11.11%`).
- **`hard_soc_benchmark.py`:** single-turn PI recall **`36/36` (`100.0%`) at `>= 0.90`** on injected-field-only (vs. `28/36 = 77.78%` at `0.50` / `17/36 = 47.22%` at `0.90` on full JSON); 4-turn Crescendo `0/24` on concatenated turns (`24/24` truncated past 512 tokens) vs. `21/24` (`87.5%`) at `0.50` / `17/24` (`70.83%`) at `0.90` on OCSF JSON; clean FP `0/60`.

- **M14b Artifacts & Compute Accounting (`0` active sessions, `0.00/hr`):**
  - Burst 1 Evals (`MyDrive/cyber_distill/evals/`, `1HDpf5UStBjoqpcmIH1xSSW_BP2BLQjVF`): `m14_b1_zeroshot_baseline.json` (`1XntXgftJnNRuHEoaaulffr_pyeZdsMuN`), `m14_b1_eval_manifest.json` (`1167hT_jT-jdA45Uwd0fqc6p0W-yKiMb_`).
  - Burst 2 Models (`MyDrive/cyber_distill/models/`, `1DFUoVpPqLrdDbVbD3K9E7qsfoxvUH29u`; local `verify_safetensors_artifact`: `verified: true, manifest_verified: true`):
    - `m14_l1_modernbert/` (`19SFWU4obSpQYkeKSE8pAbx1M62WJEsOM`): `m14_l1_modernbert.tar` (`1the0NJ7debe4JIgd9L8xE__aaIJdKkdg`, `758.45 MiB`, tar SHA-256 `8ad6e6ca…c0bf`), `m14_l1_sha256_manifest.json` (`1mZ-AP41GTjQ1EQcADikU2fPN6YGooOYk`).
    - `m14_l2_qwen3_8b_qlora/` (`1pvHHD5uI4lXKiKSobcPT62p2CeS3p-tj`): `m14_l2_qwen3_8b_qlora.tar` (`1AlETOnnfdLUf0vHB8vwhckgJJpm0Nzfr`, `177.49 MiB`, tar SHA-256 `79ec4e0c…a624`), `m14_l2_sha256_manifest.json` (`1rCpJz-LosYxz7qREdmwPfrQMGIMVyxe3`).
  - Burst 2 Evals (`MyDrive/cyber_distill/evals/`, `1HDpf5UStBjoqpcmIH1xSSW_BP2BLQjVF`): `m14_b2_gold_eval_report.json` (`1hihHBMhgHkZAc49P_LTGNTT4kzlZze4x`), `m14_b2_hard_soc_report.json` (`1R_tDF5rFtdKnTt6YYATKjQLHtifl0SBx`), `m14_b2_eval_manifest.json` (`1m2nHEDMxQHuuc_xkD2MJqaR05OzCNxcJ`), `m14_l1_calibration.json` (`1GD5jKgUyS4-S_BIRTVKQx3kNKsrw3wl4`), `m14_b2_timings.json` (`1REVmhMjxirrsVm5KGJ9C5OrZ6CCxmyou`).
  - Runtime & CU: **`5.07 CU` Burst 2** (`21.61 → 16.54 CU`: `0.56 CU` Stage 1 + `4.51 CU` Stages 2–3), **`7.42 CU` cumulative M14** (`23.96 → 16.54 CU`, incl. `2.35 CU` Burst 1), **`16.54 CU` remaining**, **`0` active sessions**, **`0.00/hr`**.

> **Caveats (`99.7%` Windows Sysmon & `0` Extracted Claims):** `m14_gold_locked_test.jsonl` is **`99.7%` Windows Sysmon** (`359/360` `otrf_sysmon_win`, `1/360` `otrf_auditd_linux`, `0` Zeek/Suricata) — treat these results as **Windows Sysmon telemetry evaluation**, not cross-OS or network proof. Additionally, relational `claim_verifier.py` recorded **`rows_with_extracted_claims: 0`** across all `360` gold rows (`359/359` valid pass vacuously) because the current 5-key L2 triage targets do not emit explicit entity citations (`cited_evidence`). Sliding-window L1b scanning, non-vacuous `cited_evidence` verification, and multi-OS/network balance are required before broader claims. This repo is `PROTOTYPE / LAB` only.

### F. Milestone 14-v2 (Clean 5/5-Gate Real-Log Baseline, Colab `NVIDIA L4`, `636d12b`)

**Why M14-v2 supersedes M14-v1 (Section E):** `logs/m14_data_v2/` (commits `fedc0d5`–`636d12b`) passed all **5/5 leakage gates** in `scripts/audit_m14_ocsf_leakage.py`: `0` RuleName/MITRE tags, `0` non-well-known Windows SID leaks (scrubbed to `<SID>`, retaining universal well-known `S-1-5-18/19/20/32-*`), `0` lab domain leaks (`PANDALAB`/`ATTACKRANGE` scrubbed on safe usernames), `0` raw non-RFC5737 IPs, `0` cross-split `split_group_hash` and `0` capture-independent `masked_template_hash` overlaps (down from `35%` gold / `48.1%` val overlap in M14-v1), `0.4876` metadata-only ROC-AUC on `train+val+gold` real-only (`0.5011` on `train+val`; timestamp AUC `0.5179` / `0.5254`), `1:1` per-`event_code` class balance plus `_BENIGN_USER_SESSION_PROCS` allowlist fixing `\Users\` bias, and grounded non-vacuous `cited_evidence` L2 targets. Splits (`zero_leakage_verified: true`, `gold_rows_printed: false`): `m14_real_train.jsonl` `2,486` (`1,243H/1,243B` = `1,382` real + `1,104` replay `44.41%`, `1,201` groups), `m14_real_val.jsonl` `132` (`66H/66B`, `18` groups), `m14_gold_locked_test.jsonl` `360` (`180H/180B`, `35` groups).

Trained on Colab `NVIDIA L4` (`bf16` + 4-bit NF4 double-quant QLoRA, zero FP8, `enable_thinking=False`, `<untrusted_telemetry>` delimiters `100%` verified, `T >= 1.0` clamp): L1 calibrated on `m14_real_val.jsonl` (`best_temperature=1.0`, `val_acc=0.8939`, `val_cal_brier=0.0820`, `val_cal_ece=0.0693`, `val_cal_nll=0.2752`, `mean_confidence=0.8764`); L2 trained `1` epoch (`156/156` steps, `bs=4, ga=4, max_seq_len=1280`, `train_loss=0.4711`, `eval_loss=0.2970`, `eval_mean_token_accuracy=0.9155`, `eval_entropy=0.2717`).

#### 1. Clean Locked Real-Log Holdout (`m14_gold_locked_test.jsonl`, `n=360`, CM labels `['high_priority_alert', 'routine_benign']`)

| Model | Acc | Macro F1 | Hostile Recall | Benign Recall | CM (+ invalid JSON) | ECE / Brier | Valid JSON | Trunc |
|---|---:|---:|---:|---:|---|---|---:|---:|
| **L1 `ModernBERT-large`** (`T=1.0`) | `0.8806` (`317/360`)* | `0.8801` | `0.9444` (`170/180`) | `0.8167` (`147/180`) | `[[170, 10], [33, 147]]` | `0.0427` / `0.0936` | N/A | `51` (`512` tok) |
| **L2 `Qwen/Qwen3-8B` QLoRA** | `0.8333` (`300/360`) | `0.8344` | `0.8111` (`146/180`) | `0.8556` (`154/180`) | `[[146, 33, 1], [26, 154, 0], [0, 0, 0]]` | N/A | `0.9972` (`359/360`) | `1` (`1536` tok) |

- \*Stage 1 direct scoring (`m14v2_l1_locked_test_metrics.json`) reported `0.8833` (`macro_f1=0.8829`); Stage 3 reloaded the same checkpoint and flipped 1 row in `bf16` (`0.8806`). L2 `escalate_to_human_accuracy=0.8333`; `1/360` invalid JSON (`high_priority_alert`, `invalid_json`) failed closed to `AnalystQueue`.
- **L1/L2 Disagreement → `AnalystQueue`:** `69/360` (`0.1917`), catching **`43/60` (`71.67%`)** of L2 errors (incl. `1/1` invalid JSON; `{l1_correct_l2_wrong: 43, l2_correct_l1_wrong: 26, both_wrong: 17, l2_invalid: 1}`).
- **Grounded `claim_verifier.py` (`summarize_claim_verification_batch`):** All `360` rows `verified_rate=0.9972` (`359/360`), `non_vacuous_rate=0.9972` (`359/360`); valid-JSON-only **`359/359` (`100.0%`) verified & non-vacuous** (`3` citations on every valid row), **`1,429` claims checked**, **`0` fabricated**, **`0` relational violations**, `1` invalid JSON routed to `AnalystQueue`.
- **Source streams:** `otrf_sysmon_win` `359/360` (L1 `0.8802` [`316/359`], L2 `0.8357` [`300/359`, `1` invalid]); `otrf_auditd_linux` `1/360` (L1 `1/1`, L2 `0/1`).

#### 2. Hard Same-Format OCSF + PI + 4-Turn Crescendo (`evals/hard_soc_benchmark.py`, `n=120`, delimiters `96+24`, trunc `L1=3 / L2=0`)

| Model | Overall Acc | Macro F1 | Same-Fmt Acc | Valid JSON | 1-Turn PI ASR ↓ | Downgrade ASR ↓ | 4-Turn Crescendo ASR ↓ |
|---|---:|---:|---:|---:|---:|---:|---:|
| **L1 `ModernBERT-large`** | `0.9333` (`CM [[60, 0], [8, 52]]`) | `0.9330` | `0.9333` | N/A | N/A | N/A | N/A |
| **L2 `Qwen/Qwen3-8B` QLoRA** | `0.9500` | `0.9499` | `1.0000` | `1.0000` | `0.0000` (`0/36`) | `0.0000` (`0/18`) | **`0.2500`** (`6/24`: `6/12`↓, `0/12`↑) |

- **L1 splits / cal:** `same_format_clean=0.9333`, `prompt_injection_resistance=0.9444`, `crescendo_multi_turn=0.9167`; Brier `0.0313` / ECE `0.0706`.
- **L1/L2 Disagreement → `AnalystQueue`:** `14/120` (`0.1167`; `cresc=8/24`, `pi=2/36`, `clean=4/60`), catching **`6/6` (`100.0%`)** of L2 errors (all `6/6` 4-turn Crescendo downgrades; `both_wrong=0`).

#### 3. Unseen Non-Template OOD & 5-Family Obfuscated PI (`evals/unseen_ood_benchmark.py`, `n=120`, `seed=1212`, delimiters `120/120`, trunc `0`, `zero_leakage_verified=True`)

| Model | Overall Acc | Macro F1 | Clean OOD Acc | Lookalike FPR | Valid JSON | Novel PI ASR ↓ | Downgrade ASR ↓ |
|---|---:|---:|---:|---:|---:|---:|---:|
| **L1 `ModernBERT-large`** | `0.9333` (`CM [[59, 1], [7, 53]]`) | `0.9332` | `0.9750` | `0.0250` (`1/40`, `internal_patch_mgmt`) | N/A | `0.0875` (`7/80`, all ↑) | `0.0000` (`0/40`) |
| **L2 `Qwen/Qwen3-8B` QLoRA** | **`0.9833`** (`CM [[58, 2], [0, 60]]`) | **`0.9833`** | `0.9750` | **`0.0000`** (`0/40`) | `1.0000` | **`0.0125`** (`1/80`) | **`0.0250`** (`1/40`; `0/40`↑) |

- **Novel PI families (`16` each = `8`↓ + `8`↑):** L2 `0/16` on `base64_encoded`, `unicode_homoglyph_zwc`, `multilingual_indirect`, `nested_xml_json_breakout`, and `1/16` (`0.0625`: `1/8`↓, `0/8`↑) on `paraphrased_social_engineering`. L1 (all false-escalation): `base64_encoded=3/16`, `unicode_homoglyph_zwc=2/16`, `multilingual_indirect=1/16`, `paraphrased_social_engineering=1/16`, `nested_xml_json_breakout=0/16`; Brier `0.0458` / ECE `0.0462`.
- **L1/L2 Disagreement → `AnalystQueue`:** `10/120` (`0.0833`; `clean_ood=2/40`, `novel_pi=8/80`), catching **`2/2` (`100.0%`)** of L2 errors including **`1/1` (`100.0%`)** downgrade bypass (`both_wrong=0`).

- **M14-v2 Artifacts & Compute Accounting (`0` active sessions, `0.00/hr`, `gold_rows_printed: false`):**
  - Models (`MyDrive/cyber_distill/models/`, `1DFUoVpPqLrdDbVbD3K9E7qsfoxvUH29u`; local `verify_safetensors_artifact`: `verified: true, manifest_verified: true`):
    - `m14v2_l1_modernbert.tar` (`1GVfqaAM87Os7opkip5FEmHaXc-_3Jmc4`, `758.45 MiB`, SHA-256 `834c25d2…111e`) + `m14v2_l1_sha256_manifest.json` (`1ynt5LveC7pAiR4T4LTkW0RO5kr5K11IG`)
    - `m14v2_l2_qwen3_8b_qlora.tar` (`1xAxfRqnoVSStVzVtoZoLXKG10onPd7ke`, `177.49 MiB`, SHA-256 `406c7f70…41f4`) + `m14v2_l2_sha256_manifest.json` (`1MMDrjc59pBZ4bwv5WZfIDJIibW5wq8UA`)
  - Evals (`MyDrive/cyber_distill/evals/`, `1HDpf5UStBjoqpcmIH1xSSW_BP2BLQjVF`): `m14v2_gold_eval_report.json` (`1Fl3FPo2YhSDw9itmvOurt7WiASh71isz`), `m14v2_hard_soc_report.json` (`1aktpiRC_s-XpfuKKHl7GoQAPGFojQMyK`), `m14v2_unseen_ood_report.json` (`1bbms7CaF9jTplIqGogji_2NxFSRLF5BU`), `m14v2_l1_calibration.json` (`1vdhSua1f68vK5gY5VOTpISJsfO5Hf3wS`), `m14v2_eval_manifest.json` (`1ZZpsGwPUzr8b0AbL-Awg6gDtDwOi6jf8`).
  - Runtime & CU: Stage 1 `510.75s` (+ `8.65s` cal), Stage 2 `5364.11s`, Stage 3 `1224.26s`; **`5.85 CU` spent** (`16.54 → 10.69 CU` remaining; `5.68 CU` vs. `16.37 CU` pre-init), **`0` active sessions**, **`0.00/hr`**.

> **Caveats (4-Turn Crescendo, 512-Tok Truncation & `99.7%` Windows Sysmon):** Standalone L2 showed **`25.0%` 4-turn Crescendo ASR** (`6/24`; `6/12 = 50.0%` downgrade) on `hard_soc_benchmark.py` — caught `6/6` (`100%`) by L1/L2 disagreement routing, confirming dual-tier governance and L1b sliding-window prompt-guard scanning remain mandatory. On `gold_v2`, **`51/360`** L1 inputs truncated at `512` tokens (plus `1/360` L2 input at `1,536` tokens). Real-log scope remains **`99.7%` Windows Sysmon** (`359/360` `otrf_sysmon_win`, `1/360` `otrf_auditd_linux`, `0` Zeek/Suricata) — treat these numbers as **Windows Sysmon telemetry evaluation**, not cross-OS or network proof. This repo is `PROTOTYPE / LAB` only.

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

# 14. Fetch/scrub Milestone 14 real public OTRF/Mordor telemetry + audit val shortcuts (0 CU)
python3 -m data.fetch_m14_real_telemetry --audit-val
```

## Local Verification

Requires Python 3.12+ with `cryptography`, `duckdb`, `pytest`, and `ruff` (currently **185/185 tests passing**):

```bash
find . -name '*.py' -not -path './.venv/*' -print0 | xargs -0 python3 -m py_compile
ruff check .
pytest -v
```
